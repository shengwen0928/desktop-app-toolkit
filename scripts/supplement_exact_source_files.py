#!/usr/bin/env python3
"""Audit and optionally preserve exact source files missing from a derived tree.

This is a byte-provenance tool, not a decompiler or semantic-completeness score.
Copy mode writes only selected source extensions into a new, absent supplement
directory under the unpacked root. Existing files are never overwritten.
"""

from __future__ import annotations

import argparse
import filecmp
import hashlib
import json
import os
import shutil
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def parse_extensions(values: list[str] | None) -> set[str] | None:
    if values is None:
        return None
    result: set[str] = set()
    for value in values:
        for part in value.split(","):
            suffix = part.strip().casefold()
            if suffix and not suffix.startswith("."):
                suffix = "." + suffix
            if not suffix or suffix == ".":
                raise ValueError(f"invalid extension: {part!r}")
            result.add(suffix)
    if not result:
        raise ValueError("--extensions must include at least one extension")
    return result


def normalized_relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def build_index(root: Path) -> tuple[dict[str, list[Path]], dict[str, list[Path]], int, int, list[str]]:
    by_digest: dict[str, list[Path]] = defaultdict(list)
    by_name: dict[str, list[Path]] = defaultdict(list)
    file_count = 0
    symlink_count = 0
    errors: list[str] = []
    for path in root.rglob("*"):
        if path.is_symlink():
            symlink_count += 1
            continue
        if not path.is_file():
            continue
        file_count += 1
        try:
            by_digest[sha256_file(path)].append(path)
            by_name[path.name.casefold()].append(path)
        except OSError as error:
            errors.append(f"unpacked read failed: {normalized_relative(path, root)}: {error}")
    return by_digest, by_name, file_count, symlink_count, errors


def write_manifest(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    with path.open("xb") as output:
        output.write(payload)


def run(args: argparse.Namespace) -> int:
    source_root = Path(args.source).resolve(strict=True)
    unpacked_root = Path(args.unpacked).resolve(strict=True)
    output_path = Path(args.out).resolve(strict=False)
    copy_root = Path(args.copy_missing_to).resolve(strict=False) if args.copy_missing_to else None
    extensions = parse_extensions(args.extensions)
    include_no_extension = args.include_no_extension

    def selected(path: Path) -> bool:
        suffix = path.suffix.casefold()
        if not suffix:
            return extensions is None or include_no_extension
        return extensions is None or suffix in extensions

    if not source_root.is_dir() or not unpacked_root.is_dir():
        raise ValueError("--source and --unpacked must be existing directories")
    if source_root == unpacked_root or is_within(source_root, unpacked_root) or is_within(unpacked_root, source_root):
        raise ValueError("--source and --unpacked must be disjoint directory trees")
    if is_within(output_path, source_root) or is_within(output_path, unpacked_root):
        raise ValueError("--out must be outside both inventoried directory trees")
    if output_path.exists():
        raise FileExistsError(f"refusing to overwrite manifest: {output_path}")
    if copy_root is not None:
        if extensions is None:
            raise ValueError("copy mode requires explicit --extensions to limit its scope")
        if not is_within(copy_root, unpacked_root) or copy_root == unpacked_root:
            raise ValueError("--copy-missing-to must be a new directory under --unpacked")
        if copy_root.exists():
            raise FileExistsError(f"refusing to overwrite supplement directory: {copy_root}")
        if is_within(output_path, copy_root):
            raise ValueError("--out must be outside the new supplement directory")

    by_digest, by_name, indexed_count, skipped_symlinks, errors = build_index(unpacked_root)
    source_files: list[Path] = []
    for path in source_root.rglob("*"):
        if path.is_symlink():
            if path.is_file() and selected(path):
                errors.append(f"selected source is a symlink and was not followed: {normalized_relative(path, source_root)}")
            continue
        if path.is_file() and selected(path):
            source_files.append(path)
    if not source_files:
        errors.append("no regular source files matched the selected scope")

    records: list[dict[str, Any]] = []
    source_errors: list[str] = []
    for path in sorted(source_files, key=lambda item: normalized_relative(item, source_root).casefold()):
        relative = normalized_relative(path, source_root)
        try:
            digest = sha256_file(path)
            size = path.stat().st_size
        except OSError as error:
            source_errors.append(f"source read failed: {relative}: {error}")
            records.append({"source_relative_path": relative, "status": "source_read_error", "error": str(error)})
            continue

        hash_candidates = by_digest.get(digest, [])
        exact_candidates = [candidate for candidate in hash_candidates if filecmp.cmp(path, candidate, shallow=False)]
        same_name = by_name.get(path.name.casefold(), [])
        status = "exact_bytes_present" if exact_candidates else "exact_bytes_absent"
        records.append({
            "source_relative_path": relative,
            "size_bytes": size,
            "sha256": digest,
            "status": status,
            "exact_byte_candidate_count": len(exact_candidates),
            "exact_byte_candidates": [normalized_relative(candidate, unpacked_root) for candidate in exact_candidates[:50]],
            "exact_candidates_truncated": len(exact_candidates) > 50,
            "same_name_candidate_count": len(same_name),
            "same_name_candidates": [normalized_relative(candidate, unpacked_root) for candidate in same_name[:50]],
            "same_name_candidates_truncated": len(same_name) > 50,
        })

    errors.extend(source_errors)
    missing = [record for record in records if record["status"] == "exact_bytes_absent"]
    copy_records: list[dict[str, Any]] = []
    supplement_status = "not_requested"

    if copy_root is not None:
        if errors:
            supplement_status = "refused_due_to_inventory_errors"
        else:
            copy_root.parent.mkdir(parents=True, exist_ok=True)
            stage = Path(tempfile.mkdtemp(prefix=f".{copy_root.name}.pending-", dir=copy_root.parent))
            try:
                for record in missing:
                    source_path = source_root.joinpath(*record["source_relative_path"].split("/"))
                    staged_path = stage.joinpath(*record["source_relative_path"].split("/"))
                    staged_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source_path, staged_path)
                    if staged_path.stat().st_size != record["size_bytes"] or sha256_file(staged_path) != record["sha256"] or not filecmp.cmp(source_path, staged_path, shallow=False):
                        raise OSError(f"copy verification failed: {record['source_relative_path']}")
                    copy_records.append({
                        "source_relative_path": record["source_relative_path"],
                        "supplement_relative_path": record["source_relative_path"],
                        "size_bytes": record["size_bytes"],
                        "sha256": record["sha256"],
                        "verified_byte_for_byte": True,
                    })
                if copy_root.exists():
                    raise FileExistsError(f"refusing to overwrite supplement directory: {copy_root}")
                stage.rename(copy_root)
                supplement_status = "complete" if len(copy_records) == len(missing) else "incomplete"
            except Exception:
                if stage.exists() and is_within(stage.resolve(), copy_root.parent.resolve()):
                    shutil.rmtree(stage)
                raise

    extension_counts = Counter(Path(record["source_relative_path"]).suffix.casefold() or "[no extension]" for record in records)
    extension_summary = {
        extension: {
            "source_files": sum(1 for record in records if (Path(record["source_relative_path"]).suffix.casefold() or "[no extension]") == extension),
            "exact_bytes_present": sum(1 for record in records if (Path(record["source_relative_path"]).suffix.casefold() or "[no extension]") == extension and record["status"] == "exact_bytes_present"),
            "exact_bytes_absent": sum(1 for record in records if (Path(record["source_relative_path"]).suffix.casefold() or "[no extension]") == extension and record["status"] == "exact_bytes_absent"),
        }
        for extension in sorted(extension_counts)
    }
    manifest = {
        "schema": "desktop-app-toolkit.exact-source-supplement.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source_root),
        "unpacked_root": str(unpacked_root),
        "selected_extensions": (sorted(extensions) + (["[no extension]"] if include_no_extension else [])) if extensions is not None else "all-files",
        "unpacked_regular_files_hashed": indexed_count,
        "selected_source_file_count": len(records),
        "exact_bytes_present_count": sum(record["status"] == "exact_bytes_present" for record in records),
        "exact_bytes_absent_count": len(missing),
        "selected_source_bytes": sum(record.get("size_bytes", 0) for record in records),
        "exact_bytes_absent_bytes": sum(record.get("size_bytes", 0) for record in missing),
        "unpacked_symlinks_skipped": skipped_symlinks,
        "errors": errors,
        "supplement": {
            "requested": copy_root is not None,
            "status": supplement_status,
            "destination": str(copy_root) if copy_root is not None else None,
            "copied_file_count": len(copy_records),
            "copied_bytes": sum(record["size_bytes"] for record in copy_records),
            "files": copy_records,
        },
        "scope_note": "SHA-256 candidates are confirmed with byte-for-byte comparison. Exact byte presence or supplemental copying does not establish decoding, resource-ID provenance, semantic completeness, runtime loading, or application behavior.",
        "extension_summary": extension_summary,
        "files": records,
    }
    write_manifest(output_path, manifest)
    print(json.dumps({
        "manifest": str(output_path),
        "source_files": len(records),
        "exact_bytes_present": manifest["exact_bytes_present_count"],
        "exact_bytes_absent": len(missing),
        "absent_bytes": manifest["exact_bytes_absent_bytes"],
        "supplement_status": supplement_status,
        "copied_files": len(copy_records),
        "errors": len(errors),
    }, ensure_ascii=False))
    return 0 if not errors and (copy_root is None or supplement_status == "complete") else 2


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Original installed/source directory")
    parser.add_argument("--unpacked", required=True, help="Existing unpacked/derived directory")
    parser.add_argument("--out", required=True, help="New JSON manifest path outside both trees")
    parser.add_argument("--extensions", nargs="+", help="Explicit file extensions, such as .js .lsp or xml,json")
    parser.add_argument("--include-no-extension", action="store_true", help="Include extensionless source files when --extensions is also supplied")
    parser.add_argument("--copy-missing-to", help="Optional new supplement directory under --unpacked; never overwrites")
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
