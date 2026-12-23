#!/usr/bin/env python3
"""Index AutoCAD SLB directories and extract SLD members plus inter-member bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SLB_SIGNATURE = b"AutoCAD Slide Library 1.0\r\n\x1a"
HEADER_SIZE = 32
ENTRY_SIZE = 36
SLD_SIGNATURE = b"AutoCAD Slide\r\n\x1a\0"


class SlideLibraryError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse_slb(raw: bytes) -> dict[str, Any]:
    expected_header = SLB_SIGNATURE.ljust(HEADER_SIZE, b"\0")
    if len(raw) < HEADER_SIZE or raw[:HEADER_SIZE] != expected_header:
        raise SlideLibraryError("AutoCAD Slide Library 1.0 signature/header is absent")
    entries = []
    cursor = HEADER_SIZE
    sentinel_offset = None
    while cursor + ENTRY_SIZE <= len(raw):
        name_field = raw[cursor:cursor + 32]
        if name_field[0] == 0:
            sentinel_offset = cursor
            break
        nul = name_field.find(b"\0")
        if nul < 1:
            raise SlideLibraryError(f"directory entry at {cursor} has no NUL-terminated nonempty name")
        name_raw = name_field[:nul]
        try:
            name = name_raw.decode("ascii", errors="strict")
        except UnicodeDecodeError as exc:
            raise SlideLibraryError(f"slide name at {cursor} is not ASCII") from exc
        if any(ord(ch) < 32 or ch in "/\\:" for ch in name):
            raise SlideLibraryError(f"slide name at {cursor} contains a control or path separator")
        address = struct.unpack_from("<I", raw, cursor + 32)[0]
        entries.append({"index": len(entries), "name": name, "name_raw_hex": name_raw.hex(),
                        "directory_entry_file_offset": cursor,
                        "address_file_offset": cursor + 32, "slide_file_offset": address})
        cursor += ENTRY_SIZE
    if sentinel_offset is None:
        raise SlideLibraryError("directory terminator is absent or truncated")
    if not entries:
        raise SlideLibraryError("slide library directory contains no slides")

    directory_end = sentinel_offset + ENTRY_SIZE
    addresses = [entry["slide_file_offset"] for entry in entries]
    if len(set(addresses)) != len(addresses):
        raise SlideLibraryError("two directory entries point to the same slide offset")
    ordered = sorted(addresses)
    if ordered[0] < directory_end or ordered[-1] >= len(raw):
        raise SlideLibraryError("slide data offset overlaps the directory or exceeds source bounds")
    by_offset = {offset: index for index, offset in enumerate(ordered)}
    for entry in entries:
        offset = entry["slide_file_offset"]
        next_index = by_offset[offset] + 1
        end = ordered[next_index] if next_index < len(ordered) else len(raw)
        if end <= offset:
            raise SlideLibraryError(f"slide {entry['name']!r} has an empty or invalid byte range")
        slide = raw[offset:end]
        entry.update({"slide_end_file_offset": end, "container_span_size_bytes": len(slide),
                      "container_span_sha256": sha256(slide),
                      "has_standard_sld_signature": slide.startswith(b"AutoCAD Slide\r\n\x1a")})

    return {"header": {"signature": SLB_SIGNATURE.decode("ascii", errors="replace"),
                       "header_size_bytes": HEADER_SIZE},
            "directory": {"start_file_offset": HEADER_SIZE, "entry_size_bytes": ENTRY_SIZE,
                          "entry_count": len(entries), "terminator_file_offset": sentinel_offset,
                          "end_file_offset_including_terminator": directory_end},
            "slides": entries, "source_size_bytes": len(raw), "source_sha256": sha256(raw)}


def parse_sld(raw: bytes) -> dict[str, Any]:
    if len(raw) < 31 or raw[:17] != SLD_SIGNATURE:
        return {"schema": "autocad-slide-record-index-v1", "parse_status": "UNSUPPORTED_OR_INVALID",
                "source_size_bytes": len(raw), "source_sha256": sha256(raw),
                "reason": "Release-9+ 31-byte slide header signature is absent or truncated"}
    if raw[29:31] == b"\x34\x12":
        endian_name, endian = "little", "<"
    elif raw[29:31] == b"\x12\x34":
        endian_name, endian = "big", ">"
    else:
        return {"schema": "autocad-slide-record-index-v1", "parse_status": "UNSUPPORTED_OR_INVALID",
                "source_size_bytes": len(raw), "source_sha256": sha256(raw),
                "reason": "31-byte slide header test number is neither 0x1234 little-endian nor big-endian"}

    header = {"header_size_bytes": 31, "id_string_hex": raw[:17].hex(),
              "type_indicator_raw_byte": raw[17], "level_indicator_raw_byte": raw[18],
              "high_x_dot": struct.unpack_from(endian + "H", raw, 19)[0],
              "high_y_dot": struct.unpack_from(endian + "H", raw, 21)[0],
              "aspect_ratio_raw_u32_little_endian": struct.unpack_from("<I", raw, 23)[0],
              "hardware_fill": struct.unpack_from(endian + "H", raw, 27)[0],
              "test_number": "0x1234", "field_endianness": endian_name}

    records = []
    counts: dict[str, int] = {}
    cursor = 31
    terminated = False
    while cursor + 2 <= len(raw):
        code = raw[cursor + 1] if endian_name == "little" else raw[cursor]
        if code <= 0x7F:
            length, name = 8, "vector"
        elif code == 0xFB:
            length, name = 5, "offset_vector"
        elif code == 0xFC:
            length, name = 2, "end_of_file"
        elif code == 0xFD:
            length, name = 6, "solid_fill_vertex"
        elif code == 0xFE:
            length, name = 3, "common_endpoint_vector"
        elif code == 0xFF:
            length, name = 2, "new_color"
        else:
            return {"schema": "autocad-slide-record-index-v1", "parse_status": "UNSUPPORTED_RECORD_TYPE",
                    "source_size_bytes": len(raw), "source_sha256": sha256(raw), "header": header,
                    "records_decoded_before_stop": records,
                    "stop_offset_in_slide": cursor, "unsupported_record_type": code,
                    "reason": "Autodesk documents this record-type range as undefined; remaining bytes are preserved in the SLD member"}
        if cursor + length > len(raw):
            return {"schema": "autocad-slide-record-index-v1", "parse_status": "TRUNCATED_RECORD",
                    "source_size_bytes": len(raw), "source_sha256": sha256(raw), "header": header,
                    "records_decoded_before_stop": records, "stop_offset_in_slide": cursor,
                    "truncated_record_type": code, "reason": "record exceeds extracted SLD member bounds"}
        record = raw[cursor:cursor + length]
        low_byte = record[0] if endian_name == "little" else record[1]
        item: dict[str, Any] = {"index": len(records), "offset_in_slide": cursor,
                                "type": code, "type_hex": f"0x{code:02X}",
                                "record_name": name, "length_bytes": length,
                                "raw_hex": record.hex()}
        if code <= 0x7F:
            item.update({"from_x": low_byte,
                         "from_y": struct.unpack_from(endian + "H", record, 2)[0],
                         "to_x": struct.unpack_from(endian + "H", record, 4)[0],
                         "to_y": struct.unpack_from(endian + "H", record, 6)[0]})
        elif code == 0xFB:
            offsets = [low_byte, *record[2:5]]
            item["signed_endpoint_offsets"] = [value if value < 128 else value - 256 for value in offsets]
        elif code == 0xFC:
            item["low_byte"] = low_byte
            if low_byte != 0:
                return {"schema": "autocad-slide-record-index-v1", "parse_status": "INVALID_END_RECORD",
                        "source_size_bytes": len(raw), "source_sha256": sha256(raw), "header": header,
                        "records_decoded_before_stop": records, "stop_offset_in_slide": cursor,
                        "reason": "end-of-file record low byte is not zero"}
        elif code == 0xFD:
            item["low_byte"] = low_byte
            item["x"] = struct.unpack_from(endian + "H", record, 2)[0]
            item["y_signed"] = struct.unpack_from(endian + "h", record, 4)[0]
        elif code == 0xFE:
            values = [low_byte, record[2]]
            item["signed_endpoint_offsets"] = [value if value < 128 else value - 256 for value in values]
        elif code == 0xFF:
            item["color_number"] = low_byte
        records.append(item)
        counts[item["type_hex"]] = counts.get(item["type_hex"], 0) + 1
        cursor += length
        if code == 0xFC:
            terminated = True
            break

    if not terminated:
        return {"schema": "autocad-slide-record-index-v1", "parse_status": "UNTERMINATED",
                "source_size_bytes": len(raw), "source_sha256": sha256(raw), "header": header,
                "record_count": len(records), "record_type_counts": counts,
                "records": records, "end_offset_in_slide": cursor,
                "reason": "end-of-file record is absent before the container span ends"}
    trailing = raw[cursor:]
    return {"schema": "autocad-slide-record-index-v1",
            "parse_status": "DECODED_WITH_TRAILING_BYTES" if trailing else "DECODED",
            "source_size_bytes": len(raw), "source_sha256": sha256(raw), "header": header,
            "record_count": len(records), "record_type_counts": counts,
            "sld_content_size_bytes": cursor,
            "end_of_file_record_offset": cursor - 2,
            "trailing_byte_count": len(trailing), "trailing_bytes_hex": trailing.hex(),
            "trailing_bytes_sha256": sha256(trailing), "records": records}


def write_new(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir, manifest_path = out_dir.resolve(), manifest_path.resolve()
    source_root = source if source.is_dir() else source.parent
    if out_dir.exists() or manifest_path.exists():
        raise SlideLibraryError("--out-dir and --manifest must be new paths")
    if manifest_path == out_dir or out_dir in manifest_path.parents:
        raise SlideLibraryError("--manifest must be outside --out-dir")
    if out_dir == source_root or source_root in out_dir.parents or manifest_path == source_root or source_root in manifest_path.parents:
        raise SlideLibraryError("output paths must be outside the source tree")
    candidates = ([source] if source.is_file() and source.suffix.lower() == ".slb" else
                  sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".slb"),
                         key=lambda path: path.relative_to(source).as_posix().casefold()) if source.is_dir() else [])
    if not candidates:
        raise SlideLibraryError("no .slb candidate files found")

    libraries = []
    skipped = []
    for path in candidates:
        raw = path.read_bytes()
        try:
            parsed = parse_slb(raw)
        except SlideLibraryError as exc:
            skipped.append({"source_relative_path": path.name if source.is_file() else path.relative_to(source).as_posix(),
                            "source_size_bytes": len(raw), "source_sha256": sha256(raw), "reason": str(exc)})
            continue
        relative = Path(path.name) if source.is_file() else path.relative_to(source)
        output_key = sha256(relative.as_posix().encode("utf-8"))[:16]
        libraries.append((path, relative, raw, parsed, output_key))
    if not libraries:
        raise SlideLibraryError("no AutoCAD slide libraries recognized")

    out_dir.mkdir(parents=True, exist_ok=False)
    records = []
    output_count = 0
    for path, relative, raw, parsed, output_key in libraries:
        library_dir = out_dir / f"library_{output_key}"
        library_copy = library_dir / "source.slb"
        write_new(library_copy, raw)
        if sha256(library_copy.read_bytes()) != parsed["source_sha256"]:
            raise SlideLibraryError(f"full library copy mismatch: {relative}")
        slide_records = []
        for slide in parsed["slides"]:
            start, end = slide["slide_file_offset"], slide["slide_end_file_offset"]
            container_span = raw[start:end]
            index = parse_sld(container_span)
            sld_size = index.get("sld_content_size_bytes", len(container_span))
            payload = container_span[:sld_size]
            gap = container_span[sld_size:]
            output = library_dir / "slides" / f"{slide['index']:04d}_{sha256(slide['name_raw_hex'].encode('ascii'))[:12]}.sld"
            write_new(output, payload)
            copied = output.read_bytes()
            if copied != payload or len(copied) != len(payload):
                raise SlideLibraryError(f"slide byte-range copy mismatch: {relative}:{slide['name']}")
            index_path = output.with_suffix(".sld.json")
            index_raw = (json.dumps(index, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            write_new(index_path, index_raw)
            index_readback = index_path.read_bytes()
            if json.loads(index_readback.decode("utf-8")) != index:
                raise SlideLibraryError(f"slide record index readback mismatch: {relative}:{slide['name']}")
            gap_path = None
            gap_hash = None
            if gap:
                gap_path = output.with_suffix(".slb-gap.bin")
                write_new(gap_path, gap)
                gap_copy = gap_path.read_bytes()
                gap_hash = sha256(gap_copy)
                if gap_copy != gap or gap_hash != index.get("trailing_bytes_sha256"):
                    raise SlideLibraryError(f"inter-slide container gap mismatch: {relative}:{slide['name']}")
            slide_records.append({**slide, "output_relative_path": output.relative_to(out_dir).as_posix(),
                                  "output_size_bytes": len(copied),
                                  "output_sha256": sha256(copied),
                                  "sld_index_relative_path": index_path.relative_to(out_dir).as_posix(),
                                  "sld_index_sha256": sha256(index_readback),
                                  "sld_parse_status": index["parse_status"],
                                  "sld_record_count": index.get("record_count", 0),
                                  "sld_record_type_counts": index.get("record_type_counts", {}),
                                  "container_gap_output_relative_path": gap_path.relative_to(out_dir).as_posix() if gap_path else None,
                                  "container_gap_size_bytes": len(gap),
                                  "container_gap_sha256": gap_hash})
            output_count += 2 + (1 if gap else 0)
        if sha256(path.read_bytes()) != parsed["source_sha256"]:
            raise SlideLibraryError(f"source changed during extraction: {relative}")
        records.append({"source_relative_path": relative.as_posix(), "source_stable_during_extraction": True,
                        "source_copy_relative_path": library_copy.relative_to(out_dir).as_posix(),
                        "header": parsed["header"], "directory": parsed["directory"],
                        "source_size_bytes": len(raw), "source_sha256": parsed["source_sha256"],
                        "source_copy_sha256": sha256(library_copy.read_bytes()),
                        "slide_count": len(slide_records), "slides": slide_records})
        output_count += 1

    manifest = {"schema": "autocad-slide-library-extraction-v1",
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source_root), "output_root": str(out_dir),
                "candidate_count": len(candidates), "recognized_count": len(records),
                "skipped_count": len(skipped), "skipped": skipped,
                "slide_count": sum(item["slide_count"] for item in records),
                "output_file_count": output_count, "libraries": records,
                "limitations": ["Reads the 32-byte library header and 36-byte directory entries, then extracts exact offset-delimited slide byte ranges.",
                                "Retains SLD payloads as binary files; does not decode slide graphics, render them, or establish AutoCAD runtime behavior."]}
    manifest_raw = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_raw)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise SlideLibraryError("manifest JSON readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    manifest = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: manifest[key] for key in ("candidate_count", "recognized_count", "skipped_count", "slide_count", "output_file_count")}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SlideLibraryError as exc:
        raise SystemExit(f"AutoCAD slide library extraction failed: {exc}")
