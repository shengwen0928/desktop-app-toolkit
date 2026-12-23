#!/usr/bin/env python3
"""Decode source-indexed packed-nibble vector strokes from PE payloads.

The reader consumes coordinate bytes with two-byte stride, advances one byte
after 0xF0 stroke markers, maps 0xFE to a zero point, and ends at 0xFF.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_payload(data: bytes) -> tuple[list[list[tuple[int, int]]], list[int]]:
    if len(data) < 2 or data[-2:] != b"\xF0\xFF":
        raise ValueError("payload must end with the observed 0xF0 stroke marker and 0xFF terminator")
    strokes: list[list[tuple[int, int]]] = []
    current: list[tuple[int, int]] = []
    units: list[int] = []
    offset = 0
    terminated = False
    while offset < len(data):
        value = data[offset]
        units.append(value)
        if value == 0xFF:
            if offset != len(data) - 1 or current:
                raise ValueError("0xFF must terminate the resource after its final stroke marker")
            terminated = True
            break
        if value == 0xF0:
            if not current:
                raise ValueError("empty stroke before 0xF0 boundary")
            strokes.append(current)
            current = []
            offset += 1
            continue
        if value == 0xFE:
            value = 0  # Reader maps signed char -2 to packed coordinate zero.
        x = (value >> 4) & 0x0F
        y = value & 0x0F
        current.append((x, y))
        offset += 2
    if not terminated:
        raise ValueError("reader stepping did not reach the resource terminator")
    if not strokes:
        raise ValueError("payload contains no decoded strokes")
    return strokes, units


def rust_source(records: list[dict]) -> str:
    lines = [
        "// Generated from source payloads by desktop-app-toolkit; do not hand-edit.",
        "// Coordinates are reader-derived nibble grid values, not screen pixels.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct PackedStrokePoint { pub x: u8, pub y: u8 }",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct PackedStrokeSpan { pub start: u16, pub len: u16 }",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct PackedStrokeResource { pub id: u32, pub language: u32, pub raw: &'static [u8], pub points: &'static [PackedStrokePoint], pub strokes: &'static [PackedStrokeSpan] }",
        "",
    ]
    for record in records:
        rid = record["resource_id"]
        lines.append(f"pub static RESOURCE_{rid}_RAW: &[u8] = &[" + ", ".join(f"0x{b:02X}" for b in record["raw_bytes"]) + "];" )
        flat = [point for stroke in record["strokes"] for point in stroke]
        lines.append(f"pub static RESOURCE_{rid}_POINTS: &[PackedStrokePoint] = &[")
        lines.extend(f"    PackedStrokePoint {{ x: {x}, y: {y} }}," for x, y in flat)
        lines.append("];" )
        offset = 0
        lines.append(f"pub static RESOURCE_{rid}_STROKES: &[PackedStrokeSpan] = &[")
        for stroke in record["strokes"]:
            lines.append(f"    PackedStrokeSpan {{ start: {offset}, len: {len(stroke)} }},")
            offset += len(stroke)
        lines.extend([
            "];",
            f"pub const RESOURCE_{rid}: PackedStrokeResource = PackedStrokeResource {{ id: {rid}, language: {record['language_id']}, raw: RESOURCE_{rid}_RAW, points: RESOURCE_{rid}_POINTS, strokes: RESOURCE_{rid}_STROKES }};",
            "",
        ])
    lines.append("pub static PACKED_STROKE_RESOURCES: &[PackedStrokeResource] = &[")
    lines.extend(f"    RESOURCE_{record['resource_id']}," for record in records)
    lines.append("];\n")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Verified pe-resource-payload-coverage-v1 report")
    parser.add_argument("--source-file", required=True, help="Source module path relative to coverage source_root")
    parser.add_argument("--resource-type", default="#10")
    parser.add_argument("--resource-id", type=int, nargs="+", action="extend", required=True)
    parser.add_argument("--language-id", type=int, default=1028)
    parser.add_argument("--out", type=Path, required=True, help="New JSON provenance and decode report")
    parser.add_argument("--rust-out", type=Path, required=True, help="New generated Rust static-data module")
    args = parser.parse_args()

    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1" or coverage.get("raw_payload_dump_validation_error_count") != 0:
        parser.error("coverage must be a verified pe-resource-payload-coverage-v1 report with zero raw-dump errors")
    source_root = Path(coverage["source_root"]).resolve()
    dump_root = Path(coverage["raw_payload_supplement_root"]).resolve()
    source_rel = Path(args.source_file).as_posix()
    source_path = source_root.joinpath(*Path(source_rel).parts).resolve()
    module_info = coverage.get("source_modules", {}).get(source_rel)
    if not module_info or not source_path.is_file():
        parser.error("source module is absent from coverage manifest or disk")
    if sha256_file(source_path) != module_info.get("sha256"):
        parser.error("source PE SHA-256 differs from coverage manifest")

    raw_root = dump_root.resolve()
    out = args.out.resolve(strict=False)
    rust_out = args.rust_out.resolve(strict=False)
    for target in (out, rust_out):
        if target.exists() or target == out and target == rust_out or target.is_relative_to(source_root) or target.is_relative_to(raw_root):
            parser.error("outputs must be new, distinct paths outside source and raw payload trees")
    if out == rust_out:
        parser.error("--out and --rust-out must be different paths")

    by_id = {rid: [] for rid in args.resource_id}
    for item in coverage.get("matches", []) + coverage.get("unmatched_payloads", []):
        path = item.get("resource_path", [])
        if item.get("source_file") == source_rel and len(path) >= 3 and path[0] == args.resource_type and path[-1] == f"#{args.language_id}":
            try:
                rid = int(path[1].removeprefix("#"))
            except ValueError:
                continue
            if rid in by_id:
                by_id[rid].append(item)
    if any(len(items) != 1 for items in by_id.values()):
        parser.error("each requested resource ID must have exactly one matching source payload")

    records = []
    for rid in args.resource_id:
        item = by_id[rid][0]
        payload_path = (raw_root / item["dumped_file"]).resolve()
        if not payload_path.is_relative_to(raw_root) or not payload_path.is_file():
            parser.error(f"raw payload path is missing or escapes the raw dump root: #{rid}")
        data = payload_path.read_bytes()
        actual_hash = hashlib.sha256(data).hexdigest()
        if len(data) != item.get("size") or actual_hash != item.get("sha256"):
            parser.error(f"raw payload size/hash differs from coverage manifest: #{rid}")
        try:
            strokes, units = parse_payload(data)
        except ValueError as exc:
            parser.error(f"resource #{rid}: {exc}")
        records.append({
            "source_file": source_rel,
            "source_pe_sha256": module_info["sha256"],
            "resource_type": args.resource_type,
            "resource_id": rid,
            "language_id": args.language_id,
            "raw_payload_relative_path": item["dumped_file"],
            "raw_size_bytes": len(data),
            "raw_sha256": actual_hash,
            "raw_bytes": list(data),
            "unit_count": len(units),
            "strokes": [[list(point) for point in stroke] for stroke in strokes],
        })

    report = {
        "schema": "packed-vector-strokes-v1",
        "decoder_basis": "Static accore.dll Ghidra reader FUN_1809c8bfc and helper FUN_1809c83a4: high/low nibbles are independently masked to 0..15; low-byte 0xFE maps to zero; reader consumes coordinate codes at two-byte stride, advances one byte after 0xF0 stroke markers, and terminates at 0xFF.",
        "direct_reader_resource_id": 26586,
        "other_resource_ids": "Resources other than #26586 are accepted only when they satisfy the same observed structural encoding; this report does not establish a direct runtime/static consumer for those IDs.",
        "semantic_limit": "Decoded grid values and source bytes only. Screen orientation, scale, draw style, feature association, runtime loading, and Rust application behavior are not inferred.",
        "coverage_manifest_sha256": sha256_file(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(raw_root),
        "resource_count": len(records),
        "resources": [{k: v for k, v in record.items() if k != "raw_bytes"} for record in records],
        "rust_output_path": str(rust_out),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    rust_out.parent.mkdir(parents=True, exist_ok=True)
    rust_out.write_text(rust_source(records), encoding="utf-8", newline="\n")
    report["rust_output_sha256"] = sha256_file(rust_out)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"resource_count": len(records), "report": str(out), "rust": str(rust_out), "rust_sha256": report["rust_output_sha256"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
