#!/usr/bin/env python3
"""Extract TAR/TAR.XZ members with source hashes and path/type checks.

This read-only source audit writes regular member bytes into a new staged
supplement. It rejects unsafe paths, links, devices, duplicate member paths,
and partial batches; each payload is read to EOF and checked against its TAR
declared size. TAR has no standard per-member CRC, so source archive and member
SHA-256 values are retained as the byte provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tarfile
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def safe_member_path(name: str) -> PurePosixPath:
    if not name or "\\" in name or name.startswith("/") or ":" in name:
        raise ValueError(f"unsafe TAR member path: {name!r}")
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError(f"unsafe TAR member path: {name!r}")
    member = PurePosixPath(name)
    if member.is_absolute() or any(part in ("", ".", "..") for part in member.parts):
        raise ValueError(f"unsafe TAR member path: {name!r}")
    return member


def output_index(root: Path) -> dict[tuple[str, int], list[Path]]:
    index: dict[tuple[str, int], list[Path]] = defaultdict(list)
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            path = Path(base, name)
            if path.is_symlink():
                continue
            try:
                index[(path.name.casefold(), path.stat().st_size)].append(path)
            except OSError:
                continue
    return index


def write_manifest(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write((json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def extract(source: Path, unpacked: Path, extensions: set[str], destination: Path,
            manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    unpacked = unpacked.resolve(strict=True)
    destination = destination.resolve(strict=False)
    manifest_path = manifest_path.resolve(strict=False)
    if not source.is_dir() or not unpacked.is_dir():
        raise ValueError("--source and --unpacked must be existing directories")
    if source == unpacked or within(source, unpacked) or within(unpacked, source):
        raise ValueError("--source and --unpacked must be disjoint directory trees")
    if not within(destination, unpacked) or destination == unpacked or destination.exists():
        raise ValueError("--destination must be a new directory under --unpacked")
    if not destination.parent.is_dir():
        raise ValueError("--destination parent must already exist under --unpacked")
    if within(manifest_path, source) or within(manifest_path, unpacked) or manifest_path.exists():
        raise ValueError("--manifest must be a new path outside both source and unpacked trees")

    archives = sorted(
        (p for p in source.rglob("*") if p.is_file() and not p.is_symlink()
         and any(p.name.casefold().endswith(ext) for ext in extensions)),
        key=lambda p: p.relative_to(source).as_posix().casefold(),
    )
    if not archives:
        raise ValueError("no regular TAR source archives matched --extensions")

    index = output_index(unpacked)
    stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=destination.parent))
    errors: list[dict[str, str]] = []
    records: list[dict[str, Any]] = []
    seen_archives: set[str] = set()
    staged_bytes = 0
    withheld_bytes = 0

    try:
        for archive_path in archives:
            relative_archive = archive_path.relative_to(source).as_posix()
            folded_archive = relative_archive.casefold()
            if folded_archive in seen_archives:
                errors.append({"archive": relative_archive, "error": "case-insensitive source archive path collision"})
                continue
            seen_archives.add(folded_archive)
            archive_hash = sha256_file(archive_path)
            try:
                with tarfile.open(archive_path, mode="r:*") as container:
                    members = container.getmembers()
                    member_paths: set[str] = set()
                    for item in members:
                        if item.isdir():
                            member = safe_member_path(item.name.rstrip("/"))
                            continue
                        try:
                            member = safe_member_path(item.name)
                            member_key = member.as_posix().casefold()
                            if member_key in member_paths:
                                raise ValueError(f"duplicate case-insensitive member path: {item.name!r}")
                            member_paths.add(member_key)
                            if not item.isreg():
                                raise ValueError(f"non-regular TAR member rejected (type={item.type!r}): {item.name!r}")
                            staged_path = stage.joinpath(*PurePosixPath(relative_archive + ".members").parts, *member.parts)
                            staged_path.parent.mkdir(parents=True, exist_ok=True)
                            digest = hashlib.sha256()
                            size = 0
                            source_stream = container.extractfile(item)
                            if source_stream is None:
                                raise OSError(f"could not read TAR member: {item.name!r}")
                            with source_stream, staged_path.open("xb") as extracted:
                                for chunk in iter(lambda: source_stream.read(CHUNK_SIZE), b""):
                                    size += len(chunk)
                                    digest.update(chunk)
                                    extracted.write(chunk)
                            if size != item.size:
                                raise OSError(f"member size mismatch: {item.name!r}: expected {item.size}, got {size}")
                            member_hash = digest.hexdigest()
                            candidates = index.get((member.name.casefold(), size), [])
                            exact = [candidate for candidate in candidates if sha256_file(candidate) == member_hash]
                            if exact:
                                staged_path.unlink()
                                records.append({
                                    "source_archive": relative_archive,
                                    "source_archive_sha256": archive_hash,
                                    "member_path": item.name,
                                    "member_size_bytes": size,
                                    "member_sha256": member_hash,
                                    "status": "exact_member_already_present",
                                    "existing_output_candidates": [candidate.relative_to(unpacked).as_posix() for candidate in exact],
                                })
                            else:
                                staged_bytes += size
                                records.append({
                                    "source_archive": relative_archive,
                                    "source_archive_sha256": archive_hash,
                                    "member_path": item.name,
                                    "member_size_bytes": size,
                                    "member_sha256": member_hash,
                                    "status": "staged_for_extraction",
                                    "supplement_relative_path": (PurePosixPath(relative_archive + ".members") / member).as_posix(),
                                    "existing_output_candidate_count": len(candidates),
                                })
                        except Exception as error:
                            raise ValueError(f"member {item.name!r}: {type(error).__name__}: {error}") from error
            except Exception as error:
                errors.append({"archive": relative_archive, "error": f"{type(error).__name__}: {error}"})

        if errors:
            shutil.rmtree(stage)
            stage = None
            status = "refused_due_to_archive_or_member_errors"
            withheld_bytes = staged_bytes
            staged_bytes = 0
            for record in records:
                if record["status"] == "staged_for_extraction":
                    record["status"] = "withheld_due_to_batch_errors"
        elif not any(record["status"] == "staged_for_extraction" for record in records):
            shutil.rmtree(stage)
            stage = None
            status = "complete_no_new_members"
        else:
            if destination.exists():
                raise FileExistsError(f"refusing to overwrite destination: {destination}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            stage.rename(destination)
            stage = None
            status = "complete"
            for record in records:
                if record["status"] == "staged_for_extraction":
                    record["status"] = "extracted"

        manifest = {
            "schema": "desktop-app-toolkit.tar-member-extraction.v1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "source_root": str(source),
            "unpacked_root": str(unpacked),
            "extensions": sorted(extensions),
            "destination": str(destination),
            "archives_scanned": len(archives),
            "members_scanned": len(records),
            "exact_members_already_present": sum(item["status"] == "exact_member_already_present" for item in records),
            "members_extracted": sum(item["status"] == "extracted" for item in records),
            "extracted_member_bytes": staged_bytes,
            "withheld_member_bytes": withheld_bytes,
            "status": status,
            "errors": errors,
            "scope_note": "This verifies TAR member sizes and byte hashes only; TAR has no standard member CRC. It does not certify semantics, runtime behavior, or application completeness.",
            "members": records,
        }
        write_manifest(manifest_path, manifest)
        return manifest
    except Exception:
        if stage is not None and stage.exists() and within(stage.resolve(), destination.parent.resolve()):
            shutil.rmtree(stage)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="real application installer-cache tree")
    parser.add_argument("--unpacked", required=True, type=Path, help="existing derived output tree")
    parser.add_argument("--extensions", nargs="+", required=True, help="archive suffixes, e.g. .tar .tar.xz")
    parser.add_argument("--destination", required=True, type=Path, help="new provenance-preserving output under --unpacked")
    parser.add_argument("--manifest", required=True, type=Path, help="new JSON manifest outside source and unpacked trees")
    args = parser.parse_args()
    extensions = {value.casefold() if value.startswith(".") else f".{value.casefold()}" for value in args.extensions}
    if not extensions or any(value == "." for value in extensions):
        parser.error("--extensions must contain valid archive suffixes")
    try:
        manifest = extract(args.source, args.unpacked, extensions, args.destination, args.manifest)
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.error(str(error))
    summary = {key: manifest[key] for key in (
        "archives_scanned", "members_scanned", "exact_members_already_present",
        "members_extracted", "extracted_member_bytes", "status", "errors",
    )}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if manifest["status"].startswith("complete") else 2


if __name__ == "__main__":
    raise SystemExit(main())
