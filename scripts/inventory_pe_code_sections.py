#!/usr/bin/env python3
"""Inventory code/executable sections in real PE files from a coverage report.

This is a static applicability aid for native-code routes. A PE without an
executable section may still contain valuable resources or other payloads; the
report never classifies it as empty or fully extracted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any


SCHEMA = "toolkit-pe-code-section-inventory-v1"
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_pe(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("missing DOS MZ header")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("missing or out-of-bounds PE signature")
    machine, section_count = struct.unpack_from("<HH", data, pe_offset + 4)
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
    optional_offset = pe_offset + 24
    if optional_offset + optional_size > len(data):
        raise ValueError("optional header extends beyond file")
    if optional_size < 2:
        raise ValueError("optional header is missing its magic")
    optional_magic = struct.unpack_from("<H", data, optional_offset)[0]
    if optional_magic not in (0x10B, 0x20B):
        raise ValueError(f"unsupported optional-header magic 0x{optional_magic:04x}")
    section_table = optional_offset + optional_size
    if section_table + section_count * 40 > len(data):
        raise ValueError("section table extends beyond file")

    sections = []
    for index in range(section_count):
        offset = section_table + index * 40
        raw_name = data[offset:offset + 8].split(b"\0", 1)[0]
        name = raw_name.decode("ascii", errors="replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, offset + 8)
        flags = struct.unpack_from("<I", data, offset + 36)[0]
        sections.append({
            "index": index,
            "name": name,
            "virtual_size": virtual_size,
            "virtual_address": virtual_address,
            "raw_size": raw_size,
            "raw_offset": raw_offset,
            "characteristics": f"0x{flags:08x}",
            "contains_code": bool(flags & IMAGE_SCN_CNT_CODE),
            "executable": bool(flags & IMAGE_SCN_MEM_EXECUTE),
        })
    return {
        "machine": f"0x{machine:04x}",
        "optional_header_magic": f"0x{optional_magic:04x}",
        "coff_characteristics": f"0x{characteristics:04x}",
        "section_count": section_count,
        "sections": sections,
        "code_section_count": sum(section["contains_code"] for section in sections),
        "executable_section_count": sum(section["executable"] for section in sections),
        "code_raw_bytes": sum(section["raw_size"] for section in sections if section["contains_code"]),
        "executable_raw_bytes": sum(section["raw_size"] for section in sections if section["executable"]),
    }


def inventory(coverage_path: Path) -> dict[str, Any]:
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        raise ValueError("coverage report schema must be extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    rows = []
    issues = []
    for row in coverage.get("files", []):
        if not isinstance(row, dict) or not str(row.get("magic", "")).startswith("PE_MZ_"):
            continue
        relative = row.get("relative_path")
        if not isinstance(relative, str) or not relative or "\\" in relative:
            issues.append({"relative_path": relative, "issue": "invalid relative source path"})
            continue
        source = (source_root / Path(*relative.split("/"))).resolve(strict=True)
        try:
            source.relative_to(source_root)
        except ValueError:
            issues.append({"relative_path": relative, "issue": "source path escapes source root"})
            continue
        actual_size = source.stat().st_size
        actual_hash = sha256(source)
        if actual_size != row.get("size_bytes") or actual_hash.casefold() != str(row.get("source_sha256", "")).casefold():
            issues.append({"relative_path": relative, "issue": "source size or SHA-256 differs from coverage report"})
            continue
        try:
            pe = parse_pe(source)
            rows.append({
                "relative_path": relative,
                "magic": row.get("magic"),
                "size_bytes": actual_size,
                "source_sha256": actual_hash,
                "pe": pe,
                "ghidra_route_candidate": "ghidra-native-static-decompiler" in row.get("available_routes", []),
                "native_code_route_applicable_by_section_flags": pe["executable_section_count"] > 0,
            })
        except (OSError, ValueError, struct.error) as exc:
            issues.append({"relative_path": relative, "issue": f"PE section parse failed: {exc}"})

    ghidra_candidates = [row for row in rows if row["ghidra_route_candidate"]]
    no_exec = [row for row in ghidra_candidates if not row["native_code_route_applicable_by_section_flags"]]
    summary = {
        "pe_files_hash_verified_and_parsed": len(rows),
        "ghidra_route_candidates": len(ghidra_candidates),
        "ghidra_candidates_with_executable_sections": len(ghidra_candidates) - len(no_exec),
        "ghidra_candidates_without_executable_sections": len(no_exec),
        "parse_or_source_integrity_issues": len(issues),
        "application_extraction_completeness": "NOT_PROVEN",
        "interpretation": "PE section flags indicate whether a declared executable section exists. Absence does not prove a file has no resources, compressed/embedded code, data payloads, or runtime significance; it only means the PE has no section marked IMAGE_SCN_MEM_EXECUTE.",
    }
    return {
        "schema": SCHEMA,
        "coverage_report": str(coverage_path.resolve()),
        "coverage_report_sha256": sha256(coverage_path),
        "source_root": str(source_root),
        "summary": summary,
        "issues": issues,
        "files": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    report = inventory(args.coverage_report.resolve(strict=True))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 1 if report["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
