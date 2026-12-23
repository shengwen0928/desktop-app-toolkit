#!/usr/bin/env python3
"""Extract SSCE compressed lexicon sections and segment indexes from real files.

The parser is intentionally structural: it preserves opaque segment bytes and does
not implement spell-check, morphology, or compressed-word decoding.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MAGIC = b"W\x00\x05\x01"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def read_sections(data: bytes) -> list[dict[str, Any]]:
    if not data.startswith(MAGIC):
        raise ValueError("unrecognized SSCE compressed lexicon magic")
    offset = len(MAGIC)
    sections: list[dict[str, Any]] = []
    while offset < len(data):
        if len(data) - offset < 8:
            raise ValueError(f"trailing bytes cannot form a section header at offset {offset}")
        section_type, payload_size = struct.unpack_from(">II", data, offset)
        header_offset = offset
        payload_offset = offset + 8
        payload_end = payload_offset + payload_size
        if payload_end > len(data):
            raise ValueError(
                f"section {section_type} at {header_offset} declares {payload_size} bytes, "
                f"only {len(data) - payload_offset} remain"
            )
        payload = data[payload_offset:payload_end]
        sections.append({
            "type": section_type,
            "header_offset": header_offset,
            "payload_offset": payload_offset,
            "payload_size": payload_size,
            "payload": payload,
            "payload_sha256": sha256_bytes(payload),
        })
        offset = payload_end
    if offset != len(data):
        raise ValueError("section walk did not end at EOF")
    return sections


def parse_string_blocks(payload: bytes, mode: int) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    offset = 0
    unit = 1 if mode == 1 else 2
    while offset < len(payload):
        if len(payload) - offset < 4:
            raise ValueError(f"trailing bytes cannot form a string-block length at {offset}")
        byte_count = struct.unpack_from(">I", payload, offset)[0]
        start = offset + 4
        end = start + byte_count
        if end > len(payload):
            raise ValueError(f"string block declares {byte_count} bytes, only {len(payload) - start} remain")
        if byte_count % unit:
            raise ValueError(f"mode {mode} string block byte count is not aligned to {unit}-byte units")
        raw = payload[start:end]
        entries_raw, terminated = split_nul_entries(raw, mode)
        if not terminated:
            raise ValueError(f"mode {mode} string block does not end at a NUL boundary")
        if mode == 1:
            entry_records = [{"raw_hex": item.hex(), "latin1": item.decode("latin1")} for item in entries_raw]
        else:
            entry_records = [{"raw_hex": item.hex()} for item in entries_raw]
        blocks.append({
            "byte_count": byte_count,
            "raw": raw,
            "sha256": sha256_bytes(raw),
            "nul_terminated": terminated,
            "entries": entry_records,
        })
        offset = end
    return blocks


def split_nul_entries(raw: bytes, mode: int) -> tuple[list[bytes], bool]:
    if mode == 1:
        if not raw.endswith(b"\x00"):
            return [], False
        return raw[:-1].split(b"\x00"), True
    if len(raw) % 2 or not raw.endswith(b"\x00\x00"):
        return [], False
    units = [raw[i:i + 2] for i in range(0, len(raw), 2)]
    entries: list[bytes] = []
    current = bytearray()
    for unit in units:
        if unit == b"\x00\x00":
            entries.append(bytes(current))
            current.clear()
        else:
            current.extend(unit)
    if current:
        return [], False
    if entries and entries[-1] == b"":
        entries.pop()
    return entries, True


def decode_segment_words(segment: bytes, key: bytes, mode: int, suffixes: list[bytes], tokens: list[bytes]) -> list[bytes]:
    unit_width = 1 if mode == 1 else 2
    if mode == 1:
        key_units = list(key)
        suffix_units = [list(value) for value in suffixes]
        token_units = [list(value) for value in tokens]
    else:
        if len(key) != 6:
            raise ValueError("mode-2 segment key must contain three code units")
        key_units = [int.from_bytes(key[i:i + 2], "big") for i in range(0, 6, 2)]
        suffix_units = [[int.from_bytes(value[i:i + 2], "big") for i in range(0, len(value), 2)] for value in suffixes]
        token_units = [[int.from_bytes(value[i:i + 2], "big") for i in range(0, len(value), 2)] for value in tokens]
    if 0 in key_units:
        key_units = key_units[:key_units.index(0)]
    words: list[bytes] = []
    previous_suffix: list[int] = []
    offset = 0
    while offset < len(segment):
        prefix_size = segment[offset]
        offset += 1
        if prefix_size > len(previous_suffix):
            raise ValueError(f"prefix reuse length {prefix_size} exceeds prior suffix length {len(previous_suffix)}")
        current = previous_suffix[:prefix_size]
        while True:
            if offset + unit_width > len(segment):
                raise ValueError("truncated code unit before word terminator")
            code = segment[offset] if mode == 1 else int.from_bytes(segment[offset:offset + 2], "big")
            offset += unit_width
            if code >= 0x20:
                current.append(code)
                if len(current) > 84:
                    raise ValueError("decoded suffix exceeds the decompiled 85-code-unit word buffer")
                continue
            if code == 0:
                pass
            elif code == 1:
                if offset + unit_width > len(segment):
                    raise ValueError("truncated escaped token index")
                token_index = segment[offset] if mode == 1 else int.from_bytes(segment[offset:offset + 2], "big")
                offset += unit_width
                if token_index >= len(token_units):
                    raise ValueError(f"token index {token_index} exceeds token table count {len(token_units)}")
                current.extend(token_units[token_index])
            else:
                suffix_index = code - 2
                if suffix_index >= len(suffix_units):
                    raise ValueError(f"suffix token {code} exceeds suffix table count {len(suffix_units)}")
                current.extend(suffix_units[suffix_index])
            if len(current) > 84:
                raise ValueError("decoded suffix exceeds the decompiled 85-code-unit word buffer")
            word_units = key_units + current
            if mode == 1:
                words.append(bytes(word_units))
            else:
                words.append(b"".join(value.to_bytes(2, "big") for value in word_units))
            previous_suffix = current
            break
    return words


def parse_segment_index(payload: bytes, mode: int, lexicon_payload_size: int) -> list[dict[str, Any]]:
    if len(payload) < 4:
        raise ValueError("segment index is shorter than its count field")
    count = struct.unpack_from(">I", payload)[0]
    key_width = 3 if mode == 1 else 6
    record_width = key_width + 8
    expected_size = 4 + count * record_width
    if expected_size != len(payload):
        raise ValueError(
            f"segment table count {count} requires {expected_size} bytes, got {len(payload)}"
        )
    rows: list[dict[str, Any]] = []
    ranges: list[tuple[int, int, int]] = []
    keys: set[bytes] = set()
    for index in range(count):
        cursor = 4 + index * record_width
        key = payload[cursor:cursor + key_width]
        segment_offset, segment_size = struct.unpack_from(">II", payload, cursor + key_width)
        end = segment_offset + segment_size
        if end > lexicon_payload_size:
            raise ValueError(
                f"segment {index} range [{segment_offset}, {end}) exceeds payload size {lexicon_payload_size}"
            )
        if key in keys:
            raise ValueError(f"duplicate raw segment key at record {index}: {key.hex()}")
        keys.add(key)
        ranges.append((segment_offset, end, index))
        row: dict[str, Any] = {
            "record_index": index,
            "key_raw_hex": key.hex(),
            "offset": segment_offset,
            "size": segment_size,
            "end_offset": end,
        }
        if mode == 1:
            row["key_latin1"] = key.decode("latin1")
        else:
            row["key_utf16_code_units_be"] = [key[i:i + 2].hex() for i in range(0, 6, 2)]
        rows.append(row)
    ranges.sort()
    cursor = 0
    for start, end, index in ranges:
        if start != cursor:
            relation = "overlap" if start < cursor else "gap"
            raise ValueError(f"segment ranges contain a {relation} before record {index}: expected {cursor}, got {start}")
        cursor = end
    if cursor != lexicon_payload_size:
        raise ValueError(f"segment ranges end at {cursor}, payload ends at {lexicon_payload_size}")
    return rows


def parse_lexicon(data: bytes) -> dict[str, Any]:
    sections = read_sections(data)
    by_type: dict[int, list[dict[str, Any]]] = {}
    for section in sections:
        by_type.setdefault(section["type"], []).append(section)
    for required in (1, 2, 3, 4, 5):
        if len(by_type.get(required, [])) != 1:
            raise ValueError(f"expected exactly one type-{required} section, found {len(by_type.get(required, []))}")
    if [section["type"] for section in sections] != [1, 2, 3, 5, 4]:
        raise ValueError("section order differs from the observed AutoCAD SSCE layout [1,2,3,5,4]")
    for section_type in (1, 2):
        if len(by_type[section_type][0]["payload"]) != 4:
            raise ValueError(f"type-{section_type} scalar section must contain exactly 4 bytes")
    mode = struct.unpack(">I", by_type[2][0]["payload"])[0]
    if mode not in (1, 2):
        raise ValueError(f"unsupported string/segment key mode {mode}")
    blocks = parse_string_blocks(by_type[3][0]["payload"], mode)
    if len(blocks) != 2:
        raise ValueError(f"expected two type-3 string blocks, found {len(blocks)}")
    segments = parse_segment_index(by_type[4][0]["payload"], mode, by_type[5][0]["payload_size"])
    table_entries = [
        [bytes.fromhex(entry["raw_hex"]) for entry in block["entries"]]
        for block in blocks
    ]
    decoded: list[dict[str, Any]] = []
    type5_payload = by_type[5][0]["payload"]
    for segment_row in segments:
        segment_bytes = type5_payload[segment_row["offset"]:segment_row["end_offset"]]
        decoded_words = decode_segment_words(segment_bytes, bytes.fromhex(segment_row["key_raw_hex"]), mode, table_entries[0], table_entries[1])
        decoded.append({"segment_index": segment_row["record_index"], "key_raw_hex": segment_row["key_raw_hex"], "words": decoded_words})
    return {
        "format": "SSCE_compressed_lexicon_W_00_05_01",
        "magic_hex": MAGIC.hex(),
        "section_order": [section["type"] for section in sections],
        "type1_raw_hex": by_type[1][0]["payload"].hex(),
        "type1_u32_be": struct.unpack(">I", by_type[1][0]["payload"])[0],
        "mode": mode,
        "type3_string_blocks": blocks,
        "type5_payload": by_type[5][0]["payload"],
        "type4_segments": segments,
        "decoded_segments": decoded,
        "sections": sections,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real lexicon file or directory tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New JSON manifest path")
    parser.add_argument("--coverage-report", type=Path,
                        help="Limit extraction to real sources assigned ssce-compressed-lexicon-parser")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    out_dir = args.out_dir.resolve()
    manifest_path = args.manifest.resolve()
    if out_dir.exists():
        parser.error(f"output directory already exists: {out_dir}")
    if manifest_path.exists():
        parser.error(f"manifest already exists: {manifest_path}")
    if source.is_dir() and (out_dir == source or source in out_dir.parents):
        parser.error("output directory must be outside the source tree")
    if source.is_dir() and source in manifest_path.parents:
        parser.error("manifest must be outside the source tree")
    if out_dir in manifest_path.parents or manifest_path == out_dir:
        parser.error("manifest must be outside the output directory")
    coverage_rows: dict[str, dict[str, Any]] = {}
    if args.coverage_report:
        coverage_path = args.coverage_report.resolve(strict=True)
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1" or Path(coverage.get("source_root", "")).resolve() != source:
            parser.error("coverage report schema or source_root does not match --source")
        coverage_rows = {row["relative_path"]: row for row in coverage.get("files", [])
                         if "ssce-compressed-lexicon-parser" in row.get("available_routes", [])}
        if not coverage_rows:
            parser.error("coverage report has no ssce-compressed-lexicon-parser sources")
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest is not None and (run_manifest.exists() or run_manifest.is_relative_to(source)
                                     or run_manifest.is_relative_to(out_dir)
                                     or run_manifest == manifest_path):
        parser.error("--run-manifest must be distinct and outside source/output paths")
    candidates = [source] if source.is_file() else sorted(source.rglob("*.dct"))
    if coverage_rows:
        candidates = [path for path in candidates if path.relative_to(source).as_posix() in coverage_rows]
    rows: list[dict[str, Any]] = []
    out_dir.mkdir(parents=True)
    for path in candidates:
        data = path.read_bytes()
        rel = path.name if source.is_file() else path.relative_to(source).as_posix()
        row: dict[str, Any] = {
            "source_relative_path": rel,
            "source_size": len(data),
            "source_sha256": sha256_bytes(data),
        }
        expected = coverage_rows.get(rel)
        if expected and (len(data) != expected["size_bytes"]
                         or row["source_sha256"].casefold() != expected["source_sha256"].casefold()):
            row.update({"status": "source_identity_mismatch", "error": "source size/hash differs from coverage inventory"})
            rows.append(row)
            continue
        if not data.startswith(MAGIC):
            row.update({"status": "not_ssce_compressed_lexicon", "header_prefix_hex": data[:32].hex()})
            rows.append(row)
            continue
        try:
            parsed = parse_lexicon(data)
            base = Path(rel)
            output_base = Path("files") / base.parent / base.name
            source_copy_rel = output_base.with_suffix(output_base.suffix + ".source.bin")
            write_new(out_dir / source_copy_rel, data)
            section_rows = []
            for index, section in enumerate(parsed["sections"]):
                section_rel = output_base.with_suffix(output_base.suffix + f".section_{index:02d}_type_{section['type']}.bin")
                write_new(out_dir / section_rel, section["payload"])
                section_rows.append({
                    key: value for key, value in section.items() if key != "payload"
                } | {"payload_path": section_rel.as_posix()})
            type5 = parsed.pop("type5_payload")
            type3 = parsed.pop("type3_string_blocks")
            for index, block in enumerate(type3):
                block_rel = output_base.with_suffix(output_base.suffix + f".type3_block_{index:02d}.bin")
                write_new(out_dir / block_rel, block["raw"])
                block["path"] = block_rel.as_posix()
                block.pop("raw")
            parsed["type3_string_blocks"] = type3
            type5_rel = output_base.with_suffix(output_base.suffix + ".type5_payload.bin")
            write_new(out_dir / type5_rel, type5)
            parsed["type5_payload_path"] = type5_rel.as_posix()
            parsed["type5_payload_size"] = len(type5)
            parsed["type5_payload_sha256"] = sha256_bytes(type5)
            parsed["sections"] = section_rows
            decoded_segments = parsed.pop("decoded_segments")
            words_rel = output_base.with_suffix(output_base.suffix + ".words.tsv")
            word_lines = ["segment_index\tkey_raw_hex\tword_index\tword_raw_hex\tword_latin1_escaped"]
            total_words = 0
            for segment_row in decoded_segments:
                for word_index, word in enumerate(segment_row["words"]):
                    display = json.dumps(word.decode("latin1"), ensure_ascii=True)[1:-1] if parsed["mode"] == 1 else ""
                    word_lines.append(f"{segment_row['segment_index']}\t{segment_row['key_raw_hex']}\t{word_index}\t{word.hex()}\t{display}")
                    total_words += 1
            words_bytes = ("\n".join(word_lines) + "\n").encode("utf-8")
            write_new(out_dir / words_rel, words_bytes)
            structured = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            index_rel = output_base.with_suffix(output_base.suffix + ".index.json")
            write_new(out_dir / index_rel, structured)
            row.update({
                "status": "parsed_ssce_structure",
                "section_order": parsed["section_order"],
                "type3_string_block_count": len(type3),
                "type3_entries_per_block": [len(block["entries"]) for block in type3],
                "type4_segment_count": len(parsed["type4_segments"]),
                "decoded_word_count": total_words,
                "type5_payload_size": len(type5),
                "source_copy_path": source_copy_rel.as_posix(),
                "structured_index_path": index_rel.as_posix(),
                "structured_index_sha256": sha256_bytes(structured),
                "type5_payload_path": type5_rel.as_posix(),
                "type5_payload_sha256": sha256_bytes(type5),
                "decoded_words_path": words_rel.as_posix(),
                "decoded_words_sha256": sha256_bytes(words_bytes),
                "section_payloads": section_rows,
            })
        except Exception as error:
            row.update({"status": "parse_error", "error": f"{type(error).__name__}: {error}"})
            error_relative = Path("route-records") / Path(rel + ".error.json")
            error_output = out_dir / error_relative
            error_bytes = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(error_output, error_bytes)
            row["error_output_path"] = error_relative.as_posix()
        rows.append(row)
    statuses = Counter(row["status"] for row in rows)
    output_records = []
    for path in sorted(p for p in out_dir.rglob("*") if p.is_file()):
        payload = path.read_bytes()
        output_records.append({"path": path.relative_to(out_dir).as_posix(), "size": len(payload), "sha256": sha256_bytes(payload)})
    manifest = {
        "schema": "desktop-app-toolkit.ssce-compressed-lexicon.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "output_root": str(out_dir),
        "files_scanned": len(rows),
        "by_status": dict(sorted(statuses.items())),
        "parse_errors": [
            {"source_relative_path": row["source_relative_path"], "error": row["error"]}
            for row in rows if row["status"] == "parse_error"
        ],
        "files": rows,
        "outputs": output_records,
        "scope_note": "Section framing, two type-3 NUL-delimited blocks, type-4 segment offsets/sizes, opaque section payloads, and decoded type-5 word segments are preserved/indexed. This does not implement SSCE spelling or morphology runtime.",
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    write_new(manifest_path, manifest_bytes)
    if run_manifest is not None:
        records = []
        for row in rows:
            relative = row["source_relative_path"]
            outputs = [item for item in output_records
                       if item["path"].startswith(f"files/{relative}.")]
            if row.get("error_output_path"):
                outputs = [item for item in output_records if item["path"] == row["error_output_path"]]
            if not outputs:
                row_rel = Path("route-records") / Path(relative + ".json")
                row_path = out_dir / row_rel
                row_bytes = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                write_new(row_path, row_bytes)
                outputs = [{"path": row_rel.as_posix(), "size": len(row_bytes), "sha256": sha256_bytes(row_bytes)}]
            records.append({"source_relative_path": relative,
                            "source_size_bytes": row.get("source_size", 0),
                            "source_sha256": row.get("source_sha256", ""),
                            "status": "complete" if row.get("status") == "parsed_ssce_structure" else "partial",
                            "scope": manifest["scope_note"],
                            "outputs": [{"path": item["path"], "size_bytes": item.get("size", 0),
                                         "sha256": item["sha256"]} for item in outputs]})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"ssce-lexicon-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "ssce-compressed-lexicon-parser", "source_root": str(source),
                     "output_root": str(out_dir), "supporting_root": str(manifest_path.parent),
                     "supporting_files": [{"path": manifest_path.name, "size_bytes": manifest_path.stat().st_size,
                                           "sha256": sha256_file(manifest_path)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"files_scanned": len(rows), "by_status": manifest["by_status"], "output_files": len(output_records), "manifest": str(manifest_path)}, ensure_ascii=False))
    return 1 if statuses.get("parse_error", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
