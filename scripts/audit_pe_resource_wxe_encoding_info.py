#!/usr/bin/env python3
"""Decode the reader-backed 256-entry Adobe PDFL WXE encoding flag tables."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path


TABLE_NAMES = {"WXEENCINFO", "WXEPDFDOCENCINFO"}
READER_MODULE = "DL210pdfl.dll"
READER_MODULE_SHA256 = "1cc3d8820dd54961b419006bc2168c57428ed9f9f1563e7ae3a39384fe432a7d"
READER_MASKS = (0x0008, 0x0010, 0x0020, 0x0100, 0x0200, 0x0400, 0x4000)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def decode_table(raw: bytes) -> dict:
    if len(raw) != 512:
        raise ValueError(f"expected a 512-byte table (256 little-endian u16 entries), received {len(raw)} bytes")
    values = struct.unpack("<256H", raw)
    entries = []
    for byte_value, flags in enumerate(values):
        entries.append({
            "input_byte_u8": byte_value,
            "flags_u16": flags,
            "flags_hex": f"0x{flags:04x}",
            "low_byte_u8": flags & 0xFF,
            "high_byte_u8": flags >> 8,
            "set_bits": [bit for bit in range(16) if flags & (1 << bit)],
        })
    frequencies = {f"0x{mask:04x}": sum(bool(value & mask) for value in values) for mask in READER_MASKS}
    return {
        "status": "decoded",
        "format": "adobe_pdfl_wxe_encoding_info_u16_table",
        "record_width_bytes": 2,
        "entry_count": 256,
        "input_index_range_u8": [0, 255],
        "reader_observed_masks": [f"0x{mask:04x}" for mask in READER_MASKS],
        "reader_mask_set_entry_counts": frequencies,
        "raw_table_hex": raw.hex(),
        "entries": entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True,
                        help="Full pe-resource-payload-coverage-v1 report")
    parser.add_argument("--resource-types", nargs="+", default=["#10"],
                        help="Resource type labels to scan (default: #10)")
    parser.add_argument("--out", type=Path, required=True,
                        help="Write a new provenance-preserving table report")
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
    out_path = args.out.resolve(strict=False)
    if out_path.exists() or out_path.is_relative_to(dump_root) or out_path.is_relative_to(source_root):
        parser.error("--out must be a new path outside both source and raw payload trees")

    requested_types = set(args.resource_types)
    records = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    selected = [row for row in records
                if row.get("resource_path") and row["resource_path"][0] in requested_types]
    if not selected:
        parser.error(f"requested resource types absent from coverage: {sorted(requested_types)}")

    module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    payload_integrity_verified_count = 0
    decode_errors: list[dict] = []
    tables: list[dict] = []
    named_candidate_count = 0
    for item in sorted(selected, key=lambda row: (row["source_file"].casefold(), row["resource_path"])):
        source_file = item["source_file"]
        source_module = (source_root / Path(source_file)).resolve()
        if not source_module.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source PE path escapes source root"})
            continue
        if source_file not in module_hashes:
            try:
                digest = sha256_file(source_module)
                expected = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if digest != expected:
                    raise ValueError("source PE SHA-256 differs from coverage report")
                module_hashes[source_file] = digest
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue

        resource_path = item["resource_path"]
        payload_relative = item.get("dumped_file")
        if not payload_relative:
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": "coverage has no raw payload path"})
            continue
        payload = (dump_root / Path(payload_relative)).resolve()
        if not payload.is_relative_to(dump_root):
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": "payload path escapes raw dump root"})
            continue
        try:
            raw = payload.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if len(raw) != item.get("size") or digest != item.get("sha256"):
                raise ValueError("payload size or SHA-256 differs from PE resource leaf")
            payload_integrity_verified_count += 1
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": f"{type(error).__name__}: {error}"})
            continue

        name = str(resource_path[1]) if len(resource_path) > 1 else ""
        if name.upper() not in TABLE_NAMES:
            continue
        named_candidate_count += 1
        if source_file != READER_MODULE or module_hashes[source_file] != READER_MODULE_SHA256:
            detail = "reader evidence is locked to the audited DL210pdfl.dll SHA-256"
            decode_errors.append({"source_file": source_file, "resource_path": resource_path, "error": detail})
            tables.append({"source_file": source_file, "source_module_sha256": module_hashes[source_file],
                           "resource_path": resource_path,
                           "decode": {"status": "decode_error", "error": detail}})
            continue
        row = {
            "source_file": source_file,
            "source_module_sha256": module_hashes[source_file],
            "resource_path": resource_path,
            "source_payload_size": len(raw),
            "source_payload_sha256": digest,
            "raw_payload_file": payload_relative,
        }
        try:
            row["decode"] = decode_table(raw)
        except Exception as error:
            detail = f"{type(error).__name__}: {error}"
            row["decode"] = {"status": "decode_error", "error": detail}
            decode_errors.append({"source_file": source_file, "resource_path": resource_path, "error": detail})
        tables.append(row)

    output = {
        "schema": "pe-resource-adobe-pdfl-wxe-encoding-info-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(dump_root),
        "resource_types_scanned": sorted(requested_types),
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_verified_count": payload_integrity_verified_count,
        "payload_integrity_error_count": len(payload_errors),
        "named_table_candidate_count": named_candidate_count,
        "decoded_table_count": sum(row.get("decode", {}).get("status") == "decoded" for row in tables),
        "decode_error_count": len(decode_errors),
        "format_evidence": {
            "module": READER_MODULE,
            "module_sha256": READER_MODULE_SHA256,
            "reader_functions": [
                {"address": "0x1804c10a0", "observation": "Selects resource-table index 25 or 26 using parameter byte at +0x324 == 2, copies 0x200 bytes into a local table, and sets a state flag."},
                {"address": "0x1804b6840", "name": "PDWordFilterString", "observation": "Indexes the selected table by input byte and branches on masks 0x0100, 0x4010, 0x0620, and neighboring-byte mask 0x0008."},
                {"address": "0x1804b9550", "name": "PDWordSplitString", "observation": "Indexes the selected table by input byte and branches on masks 0x0100, 0x4000, and 0x0600."},
                {"address": "0x1805d8a50", "observation": "Loads exact resource bytes by resource-table index; indexes 25 and 26 resolve to WXEENCINFO and WXEPDFDOCENCINFO RCDATA resources."},
            ],
            "limits": [
                "Each table is preserved as 256 little-endian u16 values indexed by input byte; unverified flag meanings are not named.",
                "The reader evidence applies to the analyzed AutoCAD 2027 DL210pdfl.dll build and does not prove other Adobe PDFL versions use the same layout.",
                "Decoding these classification tables does not implement PDFL text filtering, PDF generation, font shaping, or Rust runtime behavior.",
            ],
        },
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "decode_errors": decode_errors,
        "tables": tables,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("xb") as stream:
        stream.write((json.dumps(output, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    console = {key: value for key, value in output.items() if key not in {
        "format_evidence", "source_module_errors", "payload_integrity_errors", "decode_errors", "tables"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or decode_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
