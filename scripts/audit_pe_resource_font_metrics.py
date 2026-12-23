#!/usr/bin/env python3
"""Decode Adobe PDFL font-metric records embedded in real PE resource payloads."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path


class FontMetricsError(ValueError):
    pass


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_name_field(raw: bytes, resource_name: str) -> str | None:
    if len(raw) < 64:
        return None
    field = raw[:64]
    terminator = field.find(b"\0")
    if terminator <= 0 or any(field[terminator:]):
        return None
    try:
        value = field[:terminator].decode("ascii", errors="strict")
    except UnicodeDecodeError:
        return None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", value):
        return None
    if value.casefold() != resource_name.casefold():
        return None
    return value


def glyph_name_hash(raw: bytes) -> int:
    value = 0
    for byte in raw:
        value = (value * 3 + byte) & 0xFFFF
    return value


def parse_metrics(raw: bytes, font_name: str) -> dict:
    if len(raw) < 0x68:
        raise FontMetricsError("payload is shorter than the observed 0x68-byte metric header")
    flags = struct.unpack_from("<I", raw, 0x40)[0]
    header_fields = [
        {"offset": offset, "signed_i16": struct.unpack_from("<h", raw, offset)[0],
         "raw_hex": raw[offset:offset + 2].hex()}
        for offset in range(0x44, 0x62, 2)
    ]
    first_glyph_code, record_count, record_format = struct.unpack_from("<hHH", raw, 0x62)
    if record_count > 0x400:
        raise FontMetricsError(f"record count {record_count} exceeds reader limit 1024")
    minimum_size = 0x68 + record_count * 4
    if minimum_size > len(raw):
        raise FontMetricsError(f"reader minimum-size check requires {minimum_size} bytes; payload has {len(raw)}")
    records: list[dict] = []
    cursor = 0x68
    if record_format == 0:
        for index in range(record_count):
            glyph_hash, advance_width = struct.unpack_from("<HH", raw, cursor)
            records.append({"index": index, "offset": cursor, "record_size_bytes": 4,
                            "glyph_name_hash_base3_u16": glyph_hash,
                            "advance_width_u16": advance_width,
                            "raw_hex": raw[cursor:cursor + 4].hex()})
            cursor += 4
    elif record_format == 1:
        for index in range(record_count):
            if cursor + 6 > len(raw):
                raise FontMetricsError(f"variable record {index} header exceeds payload")
            glyph_hash, advance_width, name_length = struct.unpack_from("<HHH", raw, cursor)
            name_start = cursor + 6
            name_end = name_start + name_length
            record_end = name_end + (name_length & 1)
            if name_end > len(raw) or record_end > len(raw):
                raise FontMetricsError(f"variable record {index} name extends beyond payload")
            name_bytes = raw[name_start:name_end]
            if name_length == 0 and glyph_hash == 0 and advance_width == 0:
                records.append({"index": index, "offset": cursor, "record_size_bytes": record_end - cursor,
                                "record_kind": "zero_filled_empty_slot",
                                "glyph_name_hash_base3_u16": glyph_hash,
                                "advance_width_u16": advance_width,
                                "glyph_name_length_bytes": name_length,
                                "padding_hex": "",
                                "raw_hex": raw[cursor:record_end].hex()})
                cursor = record_end
                continue
            try:
                name = name_bytes.decode("ascii", errors="strict")
            except UnicodeDecodeError as error:
                raise FontMetricsError(f"variable record {index} glyph name is not ASCII") from error
            if not name or b"\0" in name_bytes:
                raise FontMetricsError(f"variable record {index} glyph name is empty or contains NUL")
            calculated_hash = glyph_name_hash(name_bytes)
            if calculated_hash != glyph_hash:
                raise FontMetricsError(
                    f"variable record {index} glyph-name hash 0x{glyph_hash:04x} differs from reader algorithm 0x{calculated_hash:04x}"
                )
            padding = raw[name_end:record_end]
            records.append({"index": index, "offset": cursor, "record_size_bytes": record_end - cursor,
                            "glyph_name_hash_base3_u16": glyph_hash,
                            "advance_width_u16": advance_width,
                            "glyph_name_length_bytes": name_length,
                            "glyph_name_ascii": name,
                            "padding_hex": padding.hex(),
                            "raw_hex": raw[cursor:record_end].hex()})
            cursor = record_end
    else:
        raise FontMetricsError(f"unsupported metric record-format value {record_format}")

    hashes: dict[int, list[str | None]] = defaultdict(list)
    for record in records:
        if record.get("record_kind") == "zero_filled_empty_slot":
            continue
        hashes[record["glyph_name_hash_base3_u16"]].append(record.get("glyph_name_ascii"))
    duplicate_hashes = [
        {"hash_u16": value, "names": names}
        for value, names in sorted(hashes.items()) if len(names) > 1
    ]
    suffix = raw[cursor:]
    return {
        "status": "decoded",
        "format": "adobe_pdfl_font_metric_records",
        "font_name_ascii": font_name,
        "payload_header_size_bytes": 0x68,
        "flags_u32_at_0x40": flags,
        "signed_i16_header_fields": header_fields,
        "first_glyph_code_i16_at_0x62": first_glyph_code,
        "record_count_u16_at_0x64": record_count,
        "record_format_u16_at_0x66": record_format,
        "record_format_observation": (
            "u16 glyph-name hash + u16 advance width"
            if record_format == 0 else
            "u16 glyph-name hash + u16 advance width + u16 ASCII name byte length + even-padded ASCII name"
        ),
        "records_start_offset": 0x68,
        "minimum_size_check_bytes": minimum_size,
        "records_end_offset": cursor,
        "trailing_bytes": {"offset": cursor, "size_bytes": len(suffix), "sha256": sha256_bytes(suffix),
                           "hex": suffix.hex() if len(suffix) <= 256 else None},
        "duplicate_glyph_hashes": duplicate_hashes,
        "zero_filled_empty_slot_count": sum(record.get("record_kind") == "zero_filled_empty_slot" for record in records),
        "records": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True,
                        help="Full pe-resource-payload-coverage-v1 report")
    parser.add_argument("--resource-types", nargs="+", default=["#10"],
                        help="Resource type labels to inspect (default: #10)")
    parser.add_argument("--out", type=Path, required=True,
                        help="Write a new provenance-preserving decode report")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a pe-resource-payload-coverage-v1 report")
    dump_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    source_root = Path(coverage.get("source_root") or "").resolve()
    if not dump_root.is_dir() or not source_root.is_dir():
        parser.error("coverage report must point to existing source and raw payload directories")
    if coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage report contains raw payload dump validation errors")
    requested_types = set(args.resource_types)
    all_records = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    selected = [item for item in all_records
                if item.get("resource_path") and item["resource_path"][0] in requested_types]
    if not selected:
        parser.error(f"requested resource types absent from coverage: {sorted(requested_types)}")

    source_module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    decode_errors: list[dict] = []
    resources: list[dict] = []
    non_candidates: list[dict] = []
    candidate_count = 0
    non_candidate_counts: Counter[str] = Counter()
    for item in sorted(selected, key=lambda row: (row["source_file"].casefold(), row["resource_path"])):
        source_file = item["source_file"]
        source_module = (source_root / Path(source_file)).resolve()
        if not source_module.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source module path escapes source root"})
            continue
        if source_file not in source_module_hashes:
            try:
                actual_module_hash = sha256_file(source_module)
                expected_module_hash = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if actual_module_hash != expected_module_hash:
                    raise ValueError("source PE SHA-256 differs from coverage report")
                source_module_hashes[source_file] = actual_module_hash
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue

        resource_path = item["resource_path"]
        payload_relative = item.get("dumped_file")
        if not payload_relative:
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": "coverage report has no raw payload path"})
            continue
        payload_path = (dump_root / Path(payload_relative)).resolve()
        if not payload_path.is_relative_to(dump_root):
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": "payload path escapes raw dump root"})
            continue
        try:
            raw = payload_path.read_bytes()
            actual_hash = sha256_bytes(raw)
            if len(raw) != item.get("size") or actual_hash != item.get("sha256"):
                raise ValueError("raw payload size or SHA-256 differs from PE resource leaf")
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": f"{type(error).__name__}: {error}"})
            continue

        resource_name = str(resource_path[1]) if len(resource_path) > 1 else ""
        font_name = read_name_field(raw, resource_name)
        if font_name is None:
            non_candidate_counts[source_file] += 1
            non_candidates.append({"source_file": source_file, "resource_path": resource_path,
                                   "source_payload_size": len(raw), "source_payload_sha256": actual_hash,
                                   "raw_payload_file": payload_relative,
                                   "classification": "first 64 bytes do not contain a zero-padded ASCII name matching the resource name"})
            continue
        candidate_count += 1
        record = {
            "source_file": source_file,
            "source_module_sha256": source_module_hashes[source_file],
            "resource_path": resource_path,
            "source_payload_size": len(raw),
            "source_payload_sha256": actual_hash,
            "raw_payload_file": payload_relative,
        }
        try:
            record["decode"] = parse_metrics(raw, font_name)
        except Exception as error:
            detail = f"{type(error).__name__}: {error}"
            decode_errors.append({"source_file": source_file, "resource_path": resource_path, "error": detail})
            record["decode"] = {"status": "decode_error", "error": detail}
        resources.append(record)

    names = Counter(item.get("decode", {}).get("font_name_ascii", "") for item in resources)
    duplicate_fonts = sorted(name for name, count in names.items() if name and count > 1)
    out = args.out.resolve(strict=False)
    if out.exists() or any(out.is_relative_to(root) or root.is_relative_to(out) for root in (dump_root, source_root)):
        parser.error("--out must be a new path outside both source and raw payload trees")
    summary = {
        "schema": "pe-resource-adobe-font-metrics-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(dump_root),
        "resource_types_scanned": sorted(requested_types),
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(source_module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_error_count": len(payload_errors),
        "metric_signature_candidate_count": candidate_count,
        "decoded_metric_resource_count": sum(item.get("decode", {}).get("status") == "decoded" for item in resources),
        "unrecognized_payload_count": sum(non_candidate_counts.values()),
        "duplicate_font_resource_names": duplicate_fonts,
        "decode_error_count": len(decode_errors),
        "non_candidate_counts_by_source": dict(sorted(non_candidate_counts.items())),
        "format_evidence": {
            "static_reader_module": {"relative_path": "DL210pdfl.dll",
                                      "sha256": "1cc3d8820dd54961b419006bc2168c57428ed9f9f1563e7ae3a39384fe432a7d"},
            "font_name": "The first 64 payload bytes contain an ASCII font name, NUL terminated and zero padded, matching the PE resource name case-insensitively.",
            "reader_functions": [
                {"address": "0x1805d8a50", "observation": "Indexes a type/name table, then calls FindResourceA, LoadResource, SizeofResource and LockResource; copies the exact resource bytes and appends a NUL byte in allocated memory."},
                {"address": "0x18036fc40", "observation": "Maps 26 PostScript font names to metric resource indices; the 14 standard-font resources map to RCDATA names matching their font name."},
                {"address": "0x180375d80", "observation": "Reads flags at payload +0x40, first-code/count/record-format at +0x62/+0x64/+0x66, requires at least 0x68 + count*4 bytes and rejects count above 0x400."},
                {"address": "0x180374010", "observation": "Looks up a 16-bit glyph-name hash and returns the following 16-bit width."},
                {"address": "0x1803740b0", "observation": "For variable records, reads hash, width, glyph-name byte length and padded name bytes; compares the base-3 byte hash and exact name."},
            ],
            "glyph_name_hash": "16-bit wrapping recurrence value = (value * 3 + each ASCII glyph-name byte) mod 65536, observed in the reader pseudocode.",
            "limitations": ["Header short values are retained by byte offset without assigning undocumented semantic labels.",
                            "Fixed records preserve glyph-name hash and width; glyph-name text is not embedded in this record form.",
                            "Unrecognized payloads retain provenance through the raw resource dump and are counted, not treated as decoded."]
        },
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "decode_errors": decode_errors,
        "non_candidates": non_candidates,
        "resources": resources,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("xb") as stream:
        stream.write((json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({key: value for key, value in summary.items() if key not in {
        "format_evidence", "source_module_errors", "payload_integrity_errors", "decode_errors", "non_candidates", "resources"}},
        ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or decode_errors or duplicate_fonts else 0


if __name__ == "__main__":
    raise SystemExit(main())
