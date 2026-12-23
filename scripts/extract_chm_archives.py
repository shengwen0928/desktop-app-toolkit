#!/usr/bin/env python3
"""Extract real Microsoft Compiled HTML Help archives with 7-Zip."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


class ChmExtractionError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run_7z(executable: Path, arguments: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [str(executable), "-sccUTF-8", *arguments],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            check=False,
        )
    except UnicodeDecodeError as exc:
        raise ChmExtractionError("7-Zip output was not valid UTF-8 with -sccUTF-8") from exc


def list_members(executable: Path, source: Path) -> tuple[list[dict[str, Any]], int]:
    result = run_7z(executable, ["l", "-slt", str(source)])
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-2000:]
        raise ChmExtractionError(f"7-Zip could not inventory {source}: {detail}")

    lines = result.stdout.splitlines()
    divider = next((index for index, line in enumerate(lines) if line.strip() == "----------"), None)
    if divider is None:
        raise ChmExtractionError(f"7-Zip inventory has no member section: {source}")

    members: list[dict[str, Any]] = []
    directory_count = 0
    seen: set[str] = set()
    for block in "\n".join(lines[divider + 1:]).split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            key, separator, value = line.partition(" = ")
            if separator:
                fields[key.strip()] = value
        member_name = fields.get("Path")
        if not member_name or member_name == str(source):
            continue
        method = fields.get("Method", "")
        if not method:
            directory_count += 1
            continue

        normalized = member_name.replace("\\", "/")
        relative = PurePosixPath(normalized)
        components = normalized.split("/")
        if relative.is_absolute() or any(part in ("", ".", "..") for part in components):
            raise ChmExtractionError(f"Unsafe CHM member path: {member_name!r}")
        if ":" in relative.parts[0]:
            raise ChmExtractionError(f"Drive-qualified CHM member path: {member_name!r}")
        if any(any(char in '<>:"|?*' for char in part) or part.endswith((" ", "."))
               for part in components):
            raise ChmExtractionError(f"Windows-incompatible CHM member path: {member_name!r}")
        if any(part.split(".", 1)[0].upper() in {
            "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10)),
        } for part in components):
            raise ChmExtractionError(f"Reserved Windows CHM member path: {member_name!r}")
        collision_key = normalized.casefold()
        if collision_key in seen:
            raise ChmExtractionError(f"Duplicate or case-colliding CHM member path: {member_name!r}")
        seen.add(collision_key)
        try:
            size = int(fields["Size"])
        except (KeyError, ValueError) as exc:
            raise ChmExtractionError(f"Missing or invalid size for CHM member {member_name!r}") from exc
        members.append({
            "member_path": normalized,
            "archive_size": size,
            "archive_method": method,
        })

    if not members:
        raise ChmExtractionError(f"No regular file members were inventoried in {source}")
    return members, directory_count


def extract_one(executable: Path, source: Path, destination: Path,
                source_root: Path) -> dict[str, Any]:
    source_hash_before = sha256_file(source)
    source_size = source.stat().st_size
    members, directory_count = list_members(executable, source)
    destination.mkdir(parents=True, exist_ok=False)

    result = run_7z(executable, ["x", str(source), f"-o{destination}", "-y"])
    destination_resolved = destination.resolve()
    prefix = str(destination_resolved) + os.sep
    observed: dict[str, dict[str, Any]] = {}
    extras: list[str] = []
    for output in destination.rglob("*"):
        if output.is_symlink():
            raise ChmExtractionError(f"7-Zip emitted a symbolic link: {output}")
        if not output.is_file():
            continue
        resolved = output.resolve()
        if not str(resolved).startswith(prefix):
            raise ChmExtractionError(f"Extracted path escaped its output directory: {output}")
        relative = output.relative_to(destination).as_posix()
        key = relative.casefold()
        observed[key] = {
            "member_path": relative,
            "extracted_size": output.stat().st_size,
            "extracted_sha256": sha256_file(output),
        }

    expected = {member["member_path"].casefold(): member for member in members}
    for key, item in observed.items():
        if key not in expected:
            extras.append(item["member_path"])

    for member in members:
        item = observed.get(member["member_path"].casefold())
        member["extracted_exists"] = item is not None
        member["extracted_size"] = item["extracted_size"] if item else None
        member["extracted_sha256"] = item["extracted_sha256"] if item else None
        member["size_match"] = bool(item and item["extracted_size"] == member["archive_size"])

    source_hash_after = sha256_file(source)
    if source_hash_before != source_hash_after:
        raise ChmExtractionError(f"Source changed while extracting: {source}")

    relative_source = source.relative_to(source_root).as_posix()
    return {
        "source_relative_path": relative_source,
        "source_size": source_size,
        "source_sha256": source_hash_before,
        "source_sha256_after": source_hash_after,
        "output_relative_directory": destination.relative_to(destination.parents[0]).as_posix(),
        "archive_member_count": len(members),
        "archive_directory_count": directory_count,
        "extracted_file_count": len(observed),
        "missing_count": sum(not member["extracted_exists"] for member in members),
        "size_mismatch_count": sum(not member["size_match"] for member in members),
        "extra_extracted_count": len(extras),
        "extra_extracted_paths": sorted(extras),
        "archive_member_bytes": sum(member["archive_size"] for member in members),
        "extracted_file_bytes": sum(item["extracted_size"] for item in observed.values()),
        "extract_exit_code": result.returncode,
        "extract_stdout_tail": result.stdout[-2000:],
        "extract_stderr_tail": result.stderr[-2000:],
        "members": members,
        "status": "EXTRACTED" if result.returncode == 0 and not extras and
            all(member["extracted_exists"] and member["size_match"] for member in members)
            else "INCOMPLETE",
    }


def find_7z(value: str | None) -> Path:
    candidate = Path(value) if value else None
    if candidate is None:
        located = shutil.which("7z.exe") or shutil.which("7z")
        if located:
            candidate = Path(located)
    if candidate is None or not candidate.is_file():
        raise ChmExtractionError("7-Zip was not found; pass --seven-zip or add 7z.exe to PATH")
    return candidate.resolve()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path,
                        help="One real .chm file or a directory scanned recursively")
    parser.add_argument("--out-dir", required=True, type=Path,
                        help="Absent output directory; extracted members are written below it")
    parser.add_argument("--manifest", required=True, type=Path,
                        help="Absent JSON manifest path for source and extracted-member evidence")
    parser.add_argument("--seven-zip", type=str,
                        help="7-Zip executable path (default: 7z.exe on PATH)")
    args = parser.parse_args()

    source = args.source.resolve()
    source_root = source if source.is_dir() else source.parent
    if source.is_file():
        sources = [source] if source.suffix.lower() == ".chm" else []
    elif source.is_dir():
        sources = sorted((item for item in source.rglob("*")
                          if item.is_file() and item.suffix.lower() == ".chm"),
                         key=lambda item: item.relative_to(source_root).as_posix().casefold())
    else:
        raise ChmExtractionError(f"Source path does not exist: {source}")
    if not sources:
        raise ChmExtractionError(f"No .chm source files found: {source}")

    output_root = args.out_dir.resolve()
    manifest_path = args.manifest.resolve()
    if output_root.exists():
        raise ChmExtractionError(f"Output directory already exists: {output_root}")
    if manifest_path.exists():
        raise ChmExtractionError(f"Manifest already exists: {manifest_path}")
    if output_root == source_root or source_root in output_root.parents:
        raise ChmExtractionError("Output directory must be outside the source tree")
    if manifest_path == source_root or source_root in manifest_path.parents:
        raise ChmExtractionError("Manifest must be outside the source tree")
    if manifest_path == output_root or output_root in manifest_path.parents:
        raise ChmExtractionError("Manifest must be outside the output directory")
    output_root.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    executable = find_7z(args.seven_zip)

    version_result = run_7z(executable, ["i"])
    version = next((line.strip() for line in version_result.stdout.splitlines()
                    if line.strip().startswith("7-Zip")), "unknown")
    output_root.mkdir(parents=True, exist_ok=False)
    archive_rows: list[dict[str, Any]] = []
    for index, item in enumerate(sources, 1):
        folder = f"{index:04d}_{item.stem}"
        destination = output_root / folder
        try:
            archive_rows.append(extract_one(executable, item, output_root / folder,
                                            source_root))
        except (OSError, ChmExtractionError, subprocess.SubprocessError) as exc:
            partial_files = []
            if destination.exists():
                for partial in destination.rglob("*"):
                    if partial.is_file() and not partial.is_symlink():
                        partial_files.append({
                            "member_path": partial.relative_to(destination).as_posix(),
                            "size": partial.stat().st_size,
                            "sha256": sha256_file(partial),
                        })
            archive_rows.append({
                "source_relative_path": item.relative_to(source_root).as_posix(),
                "output_relative_directory": folder,
                "status": "FAILED",
                "error": str(exc).replace(str(item), item.name).replace(str(destination), folder),
                "partial_files": partial_files,
            })

    manifest = {
        "schema": "chm-archive-extraction-v1",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root_name": source_root.name,
        "output_root_name": output_root.name,
        "extractor": {"name": version,
                      "sha256": sha256_file(executable)},
        "archives_discovered": len(sources),
        "archives": archive_rows,
        "summary": {
            "archives_extracted": sum(row.get("status") == "EXTRACTED" for row in archive_rows),
            "archives_incomplete_or_failed": sum(row.get("status") != "EXTRACTED" for row in archive_rows),
            "files_listed": sum(row.get("archive_member_count", 0) for row in archive_rows),
            "files_written": sum(row.get("extracted_file_count", len(row.get("partial_files", [])))
                                  for row in archive_rows),
            "missing": sum(row.get("missing_count", 0) for row in archive_rows),
            "size_mismatches": sum(row.get("size_mismatch_count", 0) for row in archive_rows),
            "extras": sum(row.get("extra_extracted_count", 0) for row in archive_rows),
        },
        "limitations": [
            "This extracts CHM archive members and validates source identity, member paths, sizes, and SHA-256 outputs.",
            "It does not interpret HTML, JavaScript, navigation semantics, embedded executables, or HTML Help runtime behavior.",
            "A successful archive extraction does not prove application-level use or complete product reconstruction.",
        ],
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest["summary"], ensure_ascii=False, indent=2))
    return 0 if manifest["summary"]["archives_incomplete_or_failed"] == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ChmExtractionError as exc:
        print(f"CHM extraction error: {exc}", file=sys.stderr)
        raise SystemExit(2)
