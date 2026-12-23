#!/usr/bin/env python3
"""Extract ZIP-based application containers with per-member provenance.

The extractor preserves each archive's source-relative path, optionally pins a
legacy ZIP filename encoding, validates member paths and ZIP CRCs, hashes every
uncompressed member, reuses exact files already present in the derived tree, and
publishes only a complete staged supplement. It does not claim that extracted
members reproduce application behavior.
"""

from __future__ import annotations

import argparse
import codecs
import hashlib
import json
import shutil
import stat
import tempfile
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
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
        raise ValueError(f"unsafe archive member path: {name!r}")
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError(f"unsafe archive member path: {name!r}")
    member = PurePosixPath(name)
    if member.is_absolute() or any(part in ("", ".", "..") for part in member.parts):
        raise ValueError(f"unsafe archive member path: {name!r}")
    return member


def output_index(root: Path) -> dict[tuple[str, int], list[Path]]:
    index: dict[tuple[str, int], list[Path]] = defaultdict(list)
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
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
            manifest_path: Path, metadata_encoding: str | None) -> dict[str, Any]:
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
        (p for p in source.rglob("*") if p.is_file() and not p.is_symlink() and p.suffix.casefold() in extensions),
        key=lambda p: p.relative_to(source).as_posix().casefold(),
    )
    if not archives:
        raise ValueError("no regular source archives matched --extensions")

    index = output_index(unpacked)
    stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=destination.parent))
    errors: list[dict[str, str]] = []
    records: list[dict[str, Any]] = []
    seen_archives: set[str] = set()
    staged_bytes = 0
    withheld_bytes = 0

    try:
        for archive in archives:
            relative_archive = archive.relative_to(source).as_posix()
            folded_archive = relative_archive.casefold()
            if folded_archive in seen_archives:
                errors.append({"archive": relative_archive, "error": "case-insensitive source archive path collision"})
                continue
            seen_archives.add(folded_archive)
            archive_hash = sha256_file(archive)
            try:
                with zipfile.ZipFile(archive, metadata_encoding=metadata_encoding) as container:
                    member_paths: set[str] = set()
                    archive_members = container.infolist()
                    for item in archive_members:
                        try:
                            raw_member_name = item.filename[:-1] if item.is_dir() and item.filename.endswith("/") else item.filename
                            member = safe_member_path(raw_member_name)
                            member_key = member.as_posix().casefold()
                            if member_key in member_paths:
                                raise ValueError(f"duplicate case-insensitive member path: {item.filename!r}")
                            member_paths.add(member_key)
                            mode = item.external_attr >> 16
                            if item.is_dir():
                                if stat.S_ISLNK(mode) or (stat.S_IFMT(mode) not in (0, stat.S_IFDIR)):
                                    raise ValueError(f"non-directory archive entry rejected: {item.filename!r}")
                                continue
                            if stat.S_ISLNK(mode) or (stat.S_IFMT(mode) not in (0, stat.S_IFREG)):
                                raise ValueError(f"non-regular archive member rejected: {item.filename!r}")
                            if item.flag_bits & 0x1:
                                raise ValueError(f"encrypted archive member unsupported: {item.filename!r}")

                            staged_path = stage.joinpath(*PurePosixPath(relative_archive + ".members").parts, *member.parts)
                            staged_path.parent.mkdir(parents=True, exist_ok=True)
                            digest = hashlib.sha256()
                            size = 0
                            with container.open(item, "r") as compressed, staged_path.open("xb") as extracted:
                                for chunk in iter(lambda: compressed.read(CHUNK_SIZE), b""):
                                    size += len(chunk)
                                    digest.update(chunk)
                                    extracted.write(chunk)
                            if size != item.file_size:
                                raise OSError(f"member size mismatch: {item.filename!r}: expected {item.file_size}, got {size}")
                            member_hash = digest.hexdigest()
                            candidates = index.get((PurePosixPath(item.filename).name.casefold(), size), [])
                            exact = [candidate for candidate in candidates if sha256_file(candidate) == member_hash]
                            if exact:
                                staged_path.unlink()
                                records.append({
                                    "source_archive": relative_archive,
                                    "source_archive_sha256": archive_hash,
                                    "member_path": item.filename,
                                    "member_size_bytes": size,
                                    "member_crc32": f"{item.CRC:08x}",
                                    "member_sha256": member_hash,
                                    "status": "exact_member_already_present",
                                    "existing_output_candidates": [candidate.relative_to(unpacked).as_posix() for candidate in exact],
                                })
                            else:
                                staged_bytes += size
                                records.append({
                                    "source_archive": relative_archive,
                                    "source_archive_sha256": archive_hash,
                                    "member_path": item.filename,
                                    "member_size_bytes": size,
                                    "member_crc32": f"{item.CRC:08x}",
                                    "member_sha256": member_hash,
                                    "status": "staged_for_extraction",
                                    "supplement_relative_path": (PurePosixPath(relative_archive + ".members") / member).as_posix(),
                                    "existing_output_candidate_count": len(candidates),
                                })
                        except Exception as error:
                            raise ValueError(f"member {item.filename!r}: {error}") from error
                    # Read all members to EOF above; zipfile validates their CRCs.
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
            "schema": "desktop-app-toolkit.zip-member-extraction.v1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "source_root": str(source),
            "unpacked_root": str(unpacked),
            "extensions": sorted(extensions),
            "zip_metadata_encoding": metadata_encoding,
            "destination": str(destination),
            "archives_scanned": len(archives),
            "members_scanned": len(records),
            "exact_members_already_present": sum(item["status"] == "exact_member_already_present" for item in records),
            "members_extracted": sum(item["status"] == "extracted" for item in records),
            "extracted_member_bytes": staged_bytes,
            "withheld_member_bytes": withheld_bytes,
            "status": status,
            "errors": errors,
            "scope_note": "This verifies ZIP member bytes and extraction provenance only; it does not certify archive semantics, referenced resources outside the archive, runtime behavior, or application completeness.",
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
    parser.add_argument("--source", required=True, type=Path, help="Real application source/install tree")
    parser.add_argument("--unpacked", required=True, type=Path, help="Existing derived output tree")
    parser.add_argument("--extensions", nargs="+", required=True, help="ZIP-based source archive extensions, e.g. .cuix .zip")
    parser.add_argument("--metadata-encoding", help="Legacy encoding for ZIP member names without the UTF-8 flag, e.g. cp932")
    parser.add_argument("--destination", required=True, type=Path, help="New provenance-preserving supplement directory under --unpacked")
    parser.add_argument("--manifest", required=True, type=Path, help="New JSON manifest outside source and unpacked trees")
    args = parser.parse_args()
    extensions = {value.casefold() if value.startswith(".") else f".{value.casefold()}" for value in args.extensions}
    if not extensions or any(value == "." for value in extensions):
        parser.error("--extensions must contain valid extension names")
    if args.metadata_encoding:
        try:
            codecs.lookup(args.metadata_encoding)
        except LookupError as error:
            parser.error(f"unknown ZIP metadata encoding {args.metadata_encoding!r}: {error}")
    try:
        manifest = extract(args.source, args.unpacked, extensions, args.destination,
                           args.manifest, args.metadata_encoding)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    summary = {key: manifest[key] for key in (
        "archives_scanned", "members_scanned", "exact_members_already_present",
        "members_extracted", "extracted_member_bytes", "status", "errors",
    )}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if manifest["status"].startswith("complete") else 2


if __name__ == "__main__":
    raise SystemExit(main())
