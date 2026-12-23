#!/usr/bin/env python3
"""Reconcile RT_GROUP_CURSOR with RT_CURSOR payloads and export provenance-bound CUR files."""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import struct
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_segment(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return value or "resource"


def read_payload(root: Path, record: dict) -> tuple[bytes, Path]:
    relative = record.get("dumped_file")
    if not relative:
        raise ValueError("coverage record has no raw payload path")
    path = (root / Path(relative)).resolve()
    if not path.is_relative_to(root):
        raise ValueError("payload path escapes raw dump root")
    data = path.read_bytes()
    if len(data) != record.get("size") or sha256(data) != record.get("sha256"):
        raise ValueError("raw payload size or SHA-256 differs from coverage record")
    return data, path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Verified pe-resource-payload-coverage-v1 JSON")
    parser.add_argument("--export-dir", type=Path, required=True, help="New or empty output directory for CUR files")
    parser.add_argument("--out", type=Path, required=True, help="New JSON route audit report")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a pe-resource-payload-coverage-v1 report")
    if coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage report has raw payload dump validation errors")
    source_root = Path(coverage.get("source_root") or "").resolve()
    raw_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    if not source_root.is_dir() or not raw_root.is_dir():
        parser.error("coverage report must reference existing source and raw payload directories")
    out_root = args.export_dir.resolve(strict=False)
    out_file = args.out.resolve(strict=False)
    if out_root.exists() and (not out_root.is_dir() or any(out_root.iterdir())):
        parser.error("--export-dir must be a new or empty directory")
    if out_root.is_relative_to(source_root) or out_root.is_relative_to(raw_root):
        parser.error("--export-dir must be outside source and raw payload trees")
    if out_file.exists() or out_file.is_relative_to(source_root) or out_file.is_relative_to(raw_root) or out_file.is_relative_to(out_root):
        parser.error("--out must be a new path outside source, raw payload, and export trees")

    all_records = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    cursor_records: dict[tuple[str, str, str], dict] = {}
    group_records: list[dict] = []
    selected = [row for row in all_records if row.get("resource_path") and row["resource_path"][0] in {"#1", "#12"}]
    for row in selected:
        resource_path = row["resource_path"]
        if len(resource_path) != 3:
            parser.error(f"cursor resource path is not type/name/language: {row}")
        source_key = row["source_file"].casefold()
        if resource_path[0] == "#1":
            key = (source_key, resource_path[1], resource_path[2])
            if key in cursor_records:
                parser.error(f"duplicate RT_CURSOR resource key: {row}")
            cursor_records[key] = row
        else:
            group_records.append(row)

    module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    group_errors: list[dict] = []
    cursor_reference_counts: collections.Counter[tuple[str, str, str]] = collections.Counter()
    exports: list[dict] = []
    out_root.mkdir(parents=True, exist_ok=True)

    for group_index, group in enumerate(sorted(group_records, key=lambda row: (row["source_file"].casefold(), row["resource_path"]))):
        source_file = group["source_file"]
        source_path = (source_root / Path(source_file)).resolve()
        if not source_path.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source path escapes source root"})
            continue
        if source_file not in module_hashes:
            try:
                digest = sha256(source_path.read_bytes())
                expected = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if digest != expected:
                    raise ValueError("source PE SHA-256 differs from coverage inventory")
                module_hashes[source_file] = digest
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue
        try:
            group_data, _ = read_payload(raw_root, group)
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": f"{type(error).__name__}: {error}"})
            continue
        if len(group_data) < 6:
            group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": "truncated NEWHEADER"})
            continue
        reserved, resource_type, count = struct.unpack_from("<HHH", group_data)
        if reserved != 0 or resource_type != 2 or count == 0 or len(group_data) != 6 + count * 14:
            group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": "invalid cursor group header or exact entry span", "reserved": reserved, "type": resource_type, "count": count, "size": len(group_data)})
            continue

        directory_entries: list[bytes] = []
        image_payloads: list[bytes] = []
        children: list[dict] = []
        group_valid = True
        group_language = group["resource_path"][2]
        for entry_index in range(count):
            width, height, planes, bit_count, declared_size, cursor_id = struct.unpack_from("<HHHHIH", group_data, 6 + entry_index * 14)
            cursor_key = (source_file.casefold(), f"#{cursor_id}", group_language)
            cursor_reference_counts[cursor_key] += 1
            cursor = cursor_records.get(cursor_key)
            if cursor is None:
                group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "entry_index": entry_index, "cursor_id": f"#{cursor_id}", "language": group_language, "error": "language-matched RT_CURSOR payload missing"})
                group_valid = False
                continue
            try:
                cursor_data, _ = read_payload(raw_root, cursor)
            except Exception as error:
                payload_errors.append({"source_file": source_file, "resource_path": cursor["resource_path"], "error": f"{type(error).__name__}: {error}"})
                group_valid = False
                continue
            if len(cursor_data) != declared_size or len(cursor_data) < 5:
                group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "entry_index": entry_index, "cursor_id": f"#{cursor_id}", "declared_size": declared_size, "actual_size": len(cursor_data), "error": "RT_CURSOR size mismatch or missing LOCALHEADER/image"})
                group_valid = False
                continue
            hotspot_x, hotspot_y = struct.unpack_from("<HH", cursor_data)
            image_data = cursor_data[4:]
            if image_data.startswith(b"\x89PNG\r\n\x1a\n"):
                if len(image_data) < 24 or image_data[12:16] != b"IHDR":
                    group_errors.append({"source_file": source_file, "resource_path": cursor["resource_path"], "error": "truncated PNG cursor IHDR"})
                    group_valid = False
                    continue
                image_width, image_height = struct.unpack_from(">II", image_data, 16)
                if image_width != width or image_height != height:
                    group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "cursor_resource_path": cursor["resource_path"], "group_width": width, "group_height": height, "png_width": image_width, "png_height": image_height, "error": "group dimensions do not match cursor PNG dimensions"})
                    group_valid = False
                    continue
                image_format = "PNG"
            else:
                if len(image_data) < 12:
                    group_errors.append({"source_file": source_file, "resource_path": cursor["resource_path"], "error": "truncated cursor DIB header"})
                    group_valid = False
                    continue
                dib_header_size = struct.unpack_from("<I", image_data)[0]
                if dib_header_size < 40 or dib_header_size > len(image_data):
                    group_errors.append({"source_file": source_file, "resource_path": cursor["resource_path"], "error": "unsupported or truncated cursor DIB header", "dib_header_size": dib_header_size})
                    group_valid = False
                    continue
                dib_width, dib_height = struct.unpack_from("<ii", image_data, 4)
                image_width = abs(dib_width)
                total_dib_height = abs(dib_height)
                if image_width != width or total_dib_height != height or total_dib_height % 2:
                    group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "cursor_resource_path": cursor["resource_path"], "group_width": width, "group_height": height, "dib_width": dib_width, "dib_height": dib_height, "error": "group dimensions do not match cursor DIB dimensions"})
                    group_valid = False
                    continue
                image_height = total_dib_height // 2
                image_format = "DIB"
            if image_width not in range(1, 257) or image_height not in range(1, 257) or hotspot_x >= image_width or hotspot_y >= image_height:
                group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "cursor_resource_path": cursor["resource_path"], "entry_index": entry_index, "cursor_id": f"#{cursor_id}", "image_width": image_width, "image_height": image_height, "hotspot_x": hotspot_x, "hotspot_y": hotspot_y, "error": "cursor dimensions or hotspot are outside visible image bounds"})
                group_valid = False
                continue
            directory_entries.append(struct.pack(
                "<BBBBHHII", 0 if image_width == 256 else image_width, 0 if image_height == 256 else image_height,
                0, 0, hotspot_x, hotspot_y, len(image_data), 0,
            ))
            image_payloads.append(image_data)
            children.append({
                "resource_path": cursor["resource_path"],
                "source_payload_size_including_localheader": len(cursor_data),
                "source_payload_sha256": cursor["sha256"],
                "hotspot_x": hotspot_x,
                "hotspot_y": hotspot_y,
                "width": width,
                "group_height": height,
                "height": image_height,
                "image_format": image_format,
                "planes": planes,
                "bit_count": bit_count,
                "image_payload_size": len(image_data),
                "image_payload_sha256": sha256(image_data),
            })
        if not group_valid or len(directory_entries) != count:
            continue
        offset = 6 + count * 16
        fixed_entries = []
        for entry, payload in zip(directory_entries, image_payloads):
            fixed_entries.append(entry[:8] + struct.pack("<II", len(payload), offset))
            offset += len(payload)
        cur_data = struct.pack("<HHH", 0, 2, count) + b"".join(fixed_entries) + b"".join(image_payloads)
        relative_module = Path(source_file)
        output_path = (out_root / relative_module.parent / f"cursor_{safe_segment(group['resource_path'][1])}_{safe_segment(group_language)}_{group_index:04d}.cur").resolve()
        if not output_path.is_relative_to(out_root):
            group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": "output path escapes export directory"})
            continue
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if output_path.exists():
            group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": "output collision"})
            continue
        output_path.write_bytes(cur_data)
        readback = output_path.read_bytes()
        if readback != cur_data or sha256(readback) != sha256(cur_data):
            group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": "CUR output readback mismatch"})
            continue
        # Parse the written directory and verify each output slice against its exact source RT_CURSOR image bytes.
        verify_ok = len(readback) >= 6 and struct.unpack_from("<HHH", readback) == (0, 2, count)
        for entry_index, payload in enumerate(image_payloads):
            if not verify_ok:
                break
            _w, _h, _colors, _reserved, _hx, _hy, size, image_offset = struct.unpack_from("<BBBBHHII", readback, 6 + entry_index * 16)
            if size != len(payload) or readback[image_offset:image_offset + size] != payload:
                verify_ok = False
        if not verify_ok:
            group_errors.append({"source_file": source_file, "resource_path": group["resource_path"], "error": "CUR directory or source image-slice readback mismatch"})
            continue
        exports.append({
            "source_file": source_file,
            "source_module_sha256": module_hashes[source_file],
            "group_resource_path": group["resource_path"],
            "group_payload_sha256": group["sha256"],
            "language": group_language,
            "file": output_path.relative_to(out_root).as_posix(),
            "size": len(readback),
            "sha256": sha256(readback),
            "image_count": count,
            "cursor_resources": children,
        })

    missing_cursor_resources = [
        {"source_file": row["source_file"], "resource_path": row["resource_path"]}
        for key, row in cursor_records.items() if cursor_reference_counts[key] == 0
    ]
    multiply_referenced_cursor_resources = [
        {"source_file": cursor_records[key]["source_file"], "resource_path": cursor_records[key]["resource_path"], "reference_count": count}
        for key, count in cursor_reference_counts.items() if count != 1 and key in cursor_records
    ]
    extra_references = [
        {"source_file": source, "resource_id": resource_id, "language": language, "reference_count": count}
        for (source, resource_id, language), count in cursor_reference_counts.items() if (source, resource_id, language) not in cursor_records
    ]
    summary = {
        "schema": "pe-resource-cursor-export-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(raw_root),
        "export_root": str(out_root),
        "source_module_count": len(module_hashes),
        "source_module_error_count": len(module_errors),
        "source_payload_count": len(selected),
        "payload_integrity_error_count": len(payload_errors),
        "group_cursor_count": len(group_records),
        "group_error_count": len(group_errors),
        "cursor_payload_count": len(cursor_records),
        "cursor_reference_count": sum(cursor_reference_counts.values()),
        "missing_cursor_resource_count": len(missing_cursor_resources),
        "multiply_referenced_cursor_resource_count": len(multiply_referenced_cursor_resources),
        "references_without_source_count": len(extra_references),
        "exported_cursor_file_count": len(exports),
        "source_to_cursor_link_status": "exact" if not (module_errors or payload_errors or group_errors or missing_cursor_resources or multiply_referenced_cursor_resources or extra_references) and len(exports) == len(group_records) else "mismatch",
        "scope": "RT_GROUP_CURSOR and RT_CURSOR payloads are linked by exact source module, numeric resource ID, and language. RT_CURSOR LOCALHEADER supplies hotspot coordinates; the image bytes are preserved inside the emitted CUR. This does not prove cursor rendering or runtime use.",
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "group_errors": group_errors,
        "missing_cursor_resources": missing_cursor_resources,
        "multiply_referenced_cursor_resources": multiply_referenced_cursor_resources,
        "references_without_source": extra_references,
        "exports": exports,
    }
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("xb") as stream:
        stream.write((json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    console = {key: value for key, value in summary.items() if key not in {"source_module_errors", "payload_integrity_errors", "group_errors", "missing_cursor_resources", "multiply_referenced_cursor_resources", "references_without_source", "exports"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 0 if summary["source_to_cursor_link_status"] == "exact" else 1


if __name__ == "__main__":
    raise SystemExit(main())
