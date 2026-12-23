#!/usr/bin/env python3
"""Index and extract members from ICU Common Data (.dat) packages."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


class IcuPackageError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def safe_member_path(name: str) -> PurePosixPath:
    if not name or "\\" in name or "\x00" in name or ":" in name:
        raise IcuPackageError(f"unsafe ICU member name: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise IcuPackageError(f"unsafe ICU member path: {name!r}")
    if path.parts[0].casefold() == "__source_containers__":
        raise IcuPackageError("ICU member path uses the reserved source-copy directory")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}
    for part in path.parts:
        if part.endswith((".", " ")) or any(ord(char) < 32 for char in part):
            raise IcuPackageError(f"Windows-incompatible ICU member segment: {part!r}")
        if part.split(".", 1)[0].upper() in reserved:
            raise IcuPackageError(f"reserved Windows ICU member segment: {part!r}")
    return path


def parse_package(raw: bytes) -> dict[str, Any]:
    if len(raw) < 24 or raw[2:4] != b"\xda\x27":
        raise IcuPackageError("ICU DataHeader magic DA 27 is absent")
    big_endian = raw[8]
    if big_endian not in (0, 1):
        raise IcuPackageError(f"unsupported ICU endianness flag {big_endian}")
    endian = ">" if big_endian else "<"
    header_size = struct.unpack_from(endian + "H", raw, 0)[0]
    info_size = struct.unpack_from(endian + "H", raw, 4)[0]
    if info_size < 20 or header_size < 4 + info_size or header_size > len(raw):
        raise IcuPackageError("ICU header sizes are inconsistent with the source bounds")
    if raw[12:16] != b"CmnD":
        raise IcuPackageError("ICU DataHeader is not a Common Data package (CmnD)")
    if raw[9] != 0:
        raise IcuPackageError(f"unsupported ICU package charset family {raw[9]}; only ASCII names are decoded")
    format_version = list(raw[16:20])
    data_version = list(raw[20:24])
    if format_version != [1, 0, 0, 0]:
        raise IcuPackageError(f"unsupported ICU Common Data package format version {format_version}")
    if len(raw) < header_size + 4:
        raise IcuPackageError("ICU package has no complete table-of-contents count")

    count = struct.unpack_from(endian + "I", raw, header_size)[0]
    table_start = header_size + 4
    table_end = table_start + count * 8
    if table_end > len(raw):
        raise IcuPackageError("ICU table of contents exceeds source bounds")
    body_length = len(raw) - header_size
    entries: list[dict[str, Any]] = []
    for index in range(count):
        entry_offset = table_start + index * 8
        name_offset, data_offset = struct.unpack_from(endian + "II", raw, entry_offset)
        if name_offset >= body_length or data_offset >= body_length:
            raise IcuPackageError(f"ICU TOC entry {index} has an out-of-range offset")
        name_absolute = header_size + name_offset
        terminator = raw.find(b"\0", name_absolute)
        if terminator < 0:
            raise IcuPackageError(f"ICU TOC entry {index} has an unterminated name")
        name_raw = raw[name_absolute:terminator]
        try:
            name = name_raw.decode("ascii", errors="strict")
        except UnicodeDecodeError as exc:
            raise IcuPackageError(f"ICU TOC entry {index} name is not ASCII") from exc
        member_path = safe_member_path(name)
        entries.append({"index": index, "name": name, "name_path": member_path.as_posix(),
                        "name_offset_relative_to_data": name_offset,
                        "name_length_bytes": len(name_raw),
                        "name_file_offset": name_absolute,
                        "data_offset_relative_to_data": data_offset,
                        "data_file_offset": header_size + data_offset})

    names = [item["name"] for item in entries]
    if names != sorted(names, key=lambda value: value.encode("ascii")) or len(set(names)) != len(names):
        raise IcuPackageError("ICU TOC names are not strictly sorted and unique")
    casefolded = [item["name_path"].casefold() for item in entries]
    if len(set(casefolded)) != len(casefolded):
        raise IcuPackageError("ICU TOC member names collide on a case-insensitive filesystem")
    names_by_casefold = set(casefolded)
    for name in casefolded:
        parts = name.split("/")
        if any("/".join(parts[:index]) in names_by_casefold for index in range(1, len(parts))):
            raise IcuPackageError(f"ICU member path is nested under another member file: {name!r}")
    data_offsets = [item["data_offset_relative_to_data"] for item in entries]
    if data_offsets != sorted(data_offsets) or len(set(data_offsets)) != len(data_offsets):
        raise IcuPackageError("ICU TOC data offsets are not strictly increasing")
    first_data_offset = data_offsets[0] if data_offsets else body_length
    if table_end - header_size > first_data_offset:
        raise IcuPackageError("ICU table of contents overlaps the data items")
    name_area_start = table_end - header_size
    for item in entries:
        name_end = item["name_offset_relative_to_data"] + item["name_length_bytes"] + 1
        if item["name_offset_relative_to_data"] < name_area_start or name_end > first_data_offset:
            raise IcuPackageError(f"ICU member name overlaps the ToC or data items: {item['name']!r}")

    for index, item in enumerate(entries):
        data_offset = item["data_offset_relative_to_data"]
        if data_offset % 16:
            raise IcuPackageError(f"ICU member {item['name']!r} is not 16-byte aligned")
        end_offset = (entries[index + 1]["data_offset_relative_to_data"]
                      if index + 1 < len(entries) else body_length)
        if end_offset <= data_offset or end_offset > body_length:
            raise IcuPackageError(f"ICU member {item['name']!r} has invalid source bounds")
        file_offset = header_size + data_offset
        member = raw[file_offset:header_size + end_offset]
        item.update({"size_bytes": len(member), "sha256": sha256(member),
                     "end_offset_relative_to_data": end_offset,
                     "has_individual_data_header_magic": member[2:4] == b"\xda\x27",
                     "individual_data_format": member[12:16].decode("ascii", errors="replace")
                     if len(member) >= 16 else None})

    return {"format": "icu_common_data_package", "source_size_bytes": len(raw),
            "source_sha256": sha256(raw), "header": {"header_size_bytes": header_size,
            "info_size_bytes": info_size, "endianness": "big" if big_endian else "little",
            "charset_family": raw[9], "sizeof_uchar": raw[10], "format": "CmnD",
            "format_version": format_version, "data_version": data_version},
            "toc": {"offset": header_size, "entry_count": count, "entries": entries},
            "limitations": ["Extracts package members by ICU Common Data TOC offsets and preserves each member byte range, including package alignment bytes.",
                            "Does not interpret member-specific ICU resource, collation, converter, normalization, break-iterator, or other payload semantics."]}


def write_new(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir, manifest_path = out_dir.resolve(), manifest_path.resolve()
    source_root = source if source.is_dir() else source.parent
    if out_dir.exists() or manifest_path.exists():
        raise IcuPackageError("--out-dir and --manifest must be new paths")
    if manifest_path == out_dir or out_dir in manifest_path.parents:
        raise IcuPackageError("--manifest must be outside --out-dir")
    if out_dir == source_root or source_root in out_dir.parents or manifest_path == source_root or source_root in manifest_path.parents:
        raise IcuPackageError("output paths must be outside the source tree")
    candidates = ([source] if source.is_file() and source.suffix.lower() == ".dat" else
                  sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".dat"),
                         key=lambda path: path.relative_to(source).as_posix().casefold()) if source.is_dir() else [])
    if not candidates:
        raise IcuPackageError("no .dat source files found")

    packages: list[tuple[Path, Path, bytes, dict[str, Any]]] = []
    skipped = []
    for path in candidates:
        raw = path.read_bytes()
        if len(raw) < 16 or raw[2:4] != b"\xda\x27" or raw[12:16] != b"CmnD":
            skipped.append({"source_path": str(path), "source_size_bytes": len(raw),
                            "source_sha256": sha256(raw), "reason": "not an ICU CmnD package"})
            continue
        index = parse_package(raw)
        relative = Path(path.name) if source.is_file() else path.relative_to(source)
        packages.append((path, relative, raw, index))
    if not packages:
        raise IcuPackageError("no ICU Common Data packages recognized")

    planned_outputs: set[str] = set()
    for _, relative, _, index in packages:
        for entry in index["toc"]["entries"]:
            output_key = (relative.parent / Path(*PurePosixPath(entry["name_path"]).parts)).as_posix().casefold()
            if output_key in planned_outputs:
                raise IcuPackageError(f"output path collision across package members: {output_key}")
            planned_outputs.add(output_key)
    for output_key in planned_outputs:
        parts = output_key.split("/")
        if any("/".join(parts[:index]) in planned_outputs for index in range(1, len(parts))):
            raise IcuPackageError(f"output member path is nested under another member file: {output_key}")

    out_dir.mkdir(parents=True, exist_ok=False)
    package_records = []
    total_member_bytes = 0
    for path, relative, raw, index in packages:
        output_package_root = out_dir / relative.parent
        source_copy_path = out_dir / "__source_containers__" / relative.parent / (relative.name + ".source")
        write_new(source_copy_path, raw)
        if source_copy_path.read_bytes() != raw:
            raise IcuPackageError(f"package source-copy readback mismatch: {path}")
        source_hash_before = sha256(raw)
        member_records = []
        entries = index["toc"]["entries"]
        header_size = index["header"]["header_size_bytes"]
        for entry in entries:
            start = entry["data_file_offset"]
            end = header_size + entry["end_offset_relative_to_data"]
            member = raw[start:end]
            output_path = output_package_root / Path(*PurePosixPath(entry["name_path"]).parts)
            write_new(output_path, member)
            output_hash = sha256(output_path.read_bytes())
            if output_path.stat().st_size != len(member) or output_hash != entry["sha256"]:
                raise IcuPackageError(f"member readback mismatch: {entry['name']}")
            member_records.append({"name": entry["name"], "output_relative_path": output_path.relative_to(out_dir).as_posix(),
                                  "name_offset_relative_to_data": entry["name_offset_relative_to_data"],
                                  "name_file_offset": entry["name_file_offset"],
                                  "data_offset_relative_to_data": entry["data_offset_relative_to_data"],
                                  "size_bytes": len(member), "sha256": output_hash,
                                  "data_file_offset": start,
                                  "individual_data_format": entry["individual_data_format"],
                                  "has_individual_data_header_magic": entry["has_individual_data_header_magic"]})
            total_member_bytes += len(member)
        source_hash_after = sha256(path.read_bytes())
        if source_hash_after != source_hash_before:
            raise IcuPackageError(f"source changed during extraction: {path}")
        index["source_relative_path"] = relative.as_posix()
        index["source_stable_during_extraction"] = True
        package_records.append({"source_relative_path": relative.as_posix(),
                                "source_size_bytes": len(raw), "source_sha256": source_hash_after,
                                "source_copy_relative_path": source_copy_path.relative_to(out_dir).as_posix(),
                                "source_copy_sha256": sha256(source_copy_path.read_bytes()),
                                "header": index["header"], "member_count": len(member_records),
                                "member_bytes_extracted": sum(member["size_bytes"] for member in member_records),
                                "index_sha256": sha256(json.dumps(index, ensure_ascii=True, sort_keys=True,
                                                                   separators=(",", ":")).encode("utf-8")),
                                "members": member_records})

    manifest = {"schema": "icu-common-data-extraction-manifest-v1",
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source_root), "output_root": str(out_dir),
                "candidate_package_count": len(candidates), "recognized_package_count": len(packages),
                "skipped_package_count": len(skipped), "skipped_packages": skipped,
                "member_count": sum(item["member_count"] for item in package_records),
                "extracted_file_count": sum(item["member_count"] for item in package_records) + len(package_records),
                "member_bytes_extracted": total_member_bytes,
                "error_count": 0, "packages": package_records,
                "limitations": ["Coverage is per recognized ICU CmnD package and its indexed ToC members; unrecognized .dat files are listed as skipped.",
                                "This operation extracts package member byte ranges only; it does not implement ICU runtime behavior."]}
    manifest_raw = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_raw)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise IcuPackageError("manifest JSON readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    route_inventory: dict[str, dict] = {}
    run_manifest_path = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest_path is not None:
        if args.coverage is None or not source.is_dir():
            parser.error("--run-manifest requires --coverage and a source directory matching coverage source_root")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        source_root = Path(coverage["source_root"]).resolve(strict=True)
        if source != source_root:
            parser.error("--source must match coverage report source_root")
        if (run_manifest_path.exists() or run_manifest_path.is_relative_to(source)
                or run_manifest_path.is_relative_to(args.out_dir.resolve(strict=False))
                or run_manifest_path == args.manifest.resolve(strict=False)):
            parser.error("--run-manifest must be new, separate, and outside source/output trees")
        route_inventory = {str(row["relative_path"]).casefold(): row for row in coverage.get("files", [])
                           if str(row.get("extension", "")).casefold() == ".dat"
                           and "icu-common-data-package-extractor" in row.get("available_routes", [])}
        if not route_inventory:
            parser.error("coverage contains no ICU Common Data package candidates")
    manifest = extract(source, args.out_dir, args.manifest)
    if run_manifest_path is not None:
        output_root = Path(manifest["output_root"]).resolve(strict=True)
        tool_path = Path(__file__).resolve(strict=True)
        route_records = []
        for package in manifest["packages"]:
            relative = str(package["source_relative_path"])
            row = route_inventory.get(relative.casefold())
            if row is None:
                raise IcuPackageError(f"extracted package is not a route candidate: {relative}")
            if (package["source_size_bytes"] != row["size_bytes"]
                    or package["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
                raise IcuPackageError(f"source differs from route inventory: {relative}")
            output_paths = [(package["source_copy_relative_path"], package["source_size_bytes"], package["source_copy_sha256"])]
            output_paths.extend((member["output_relative_path"], member["size_bytes"], member["sha256"])
                                for member in package["members"])
            outputs = []
            for relative_output, expected_size, expected_hash in output_paths:
                output_path = output_root.joinpath(*Path(relative_output).parts).resolve(strict=True)
                output_path.relative_to(output_root)
                raw = output_path.read_bytes()
                observed_hash = sha256(raw)
                if len(raw) != expected_size or observed_hash.casefold() != str(expected_hash).casefold():
                    raise IcuPackageError(f"output differs from detailed manifest: {relative_output}")
                outputs.append({"path": relative_output, "size_bytes": len(raw), "sha256": observed_hash})
            route_records.append({"source_relative_path": relative,
                                  "source_size_bytes": package["source_size_bytes"],
                                  "source_sha256": package["source_sha256"], "status": "complete",
                                  "scope": "Extracts ICU Common Data TOC member byte ranges and an exact package source copy. Member-specific ICU semantics/runtime are not implemented.",
                                  "outputs": outputs})
        if {record["source_relative_path"].casefold() for record in route_records} != set(route_inventory):
            raise IcuPackageError("recognized package paths differ from coverage route candidates")
        completed = datetime.now(timezone.utc)
        route_manifest = {"schema": "toolkit-extraction-run-v1",
                          "run_id": "icu-cmnd-extract-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                          "route_id": "icu-common-data-package-extractor",
                          "source_root": str(source), "output_root": str(output_root),
                          "tools": [{"path": str(tool_path), "sha256": sha256(tool_path.read_bytes())}],
                          "records": route_records, "completed_utc": completed.isoformat()}
        run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest_path.open("xb") as stream:
            stream.write((json.dumps(route_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_manifest_path.read_text(encoding="utf-8")) != route_manifest:
            raise IcuPackageError("route-run manifest readback mismatch")
        print(json.dumps({"run_manifest": str(run_manifest_path)}, ensure_ascii=False))
    print(json.dumps({key: manifest[key] for key in ("candidate_package_count", "recognized_package_count",
                                                     "skipped_package_count", "member_count",
                                                     "member_bytes_extracted", "error_count")}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except IcuPackageError as exc:
        raise SystemExit(f"ICU package extraction failed: {exc}")
