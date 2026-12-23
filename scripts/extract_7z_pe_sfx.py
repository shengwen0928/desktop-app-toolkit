#!/usr/bin/env python3
"""Extract a real 7-Zip archive embedded in a PE self-extracting executable.

This statically locates the 7z signature inside the PE overlay, validates the
7z start/next-header CRCs and bounds the archive before the PE certificate
table. It preflights all member names before extraction and verifies each
extracted file's size, CRC-32, and SHA-256. It never launches the PE or any
member executable.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import struct
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import pefile
import py7zr


SEVEN_Z_SIGNATURE = bytes.fromhex("377abcaf271c")
CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_member_path(name: str) -> PurePosixPath:
    if not name or "\\" in name or name.startswith("/") or ":" in name:
        raise ValueError(f"unsafe 7z member path: {name!r}")
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError(f"unsafe 7z member path: {name!r}")
    member = PurePosixPath(name)
    if member.is_absolute() or any(part in ("", ".", "..") for part in member.parts):
        raise ValueError(f"unsafe 7z member path: {name!r}")
    return member


def locate_archive(data: bytes, pe: pefile.PE) -> dict[str, Any]:
    overlay_start = pe.get_overlay_data_start_offset()
    if overlay_start is None or overlay_start < 0 or overlay_start > len(data):
        raise ValueError("PE overlay start is unavailable or outside the source file")
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    certificate_offset = int(security.VirtualAddress)
    certificate_size = int(security.Size)
    search_end = certificate_offset if certificate_offset else len(data)
    if certificate_offset and (certificate_offset > len(data) or certificate_size > len(data) - certificate_offset):
        raise ValueError("PE certificate table bounds exceed the source file")
    starts: list[int] = []
    cursor = overlay_start
    while True:
        found = data.find(SEVEN_Z_SIGNATURE, cursor, search_end)
        if found < 0:
            break
        starts.append(found)
        cursor = found + 1
    if len(starts) != 1:
        raise ValueError(f"expected one 7z signature in PE overlay before certificate table; found {len(starts)}")
    start = starts[0]
    if start + 32 > search_end:
        raise ValueError("truncated 7z start header")
    header = data[start + 12:start + 32]
    expected_start_crc = struct.unpack_from("<I", data, start + 8)[0]
    actual_start_crc = zlib.crc32(header) & 0xFFFFFFFF
    if actual_start_crc != expected_start_crc:
        raise ValueError("7z start-header CRC-32 mismatch")
    next_offset, next_size, expected_next_crc = struct.unpack("<QQI", header)
    next_start = start + 32 + next_offset
    archive_end = next_start + next_size
    if next_start < start + 32 or archive_end > search_end or archive_end > len(data):
        raise ValueError("7z next-header bounds exceed the PE overlay or certificate table")
    actual_next_crc = zlib.crc32(data[next_start:archive_end]) & 0xFFFFFFFF
    if actual_next_crc != expected_next_crc:
        raise ValueError("7z next-header CRC-32 mismatch")
    return {
        "pe_overlay_start": overlay_start, "seven_zip_signature_offset": start,
        "sfx_prefix_size_bytes": start - overlay_start,
        "seven_zip_archive_end_offset": archive_end,
        "seven_zip_archive_size_bytes": archive_end - start,
        "seven_zip_start_header_crc32": f"{actual_start_crc:08x}",
        "seven_zip_next_header_offset": next_offset,
        "seven_zip_next_header_size": next_size,
        "seven_zip_next_header_crc32": f"{actual_next_crc:08x}",
        "certificate_table_offset": certificate_offset,
        "certificate_table_size": certificate_size,
        "gap_before_certificate_bytes": certificate_offset - archive_end if certificate_offset else None,
        "archive_bytes": data[start:archive_end],
    }


def extract(source: Path, unpacked: Path, destination: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    unpacked = unpacked.resolve(strict=True)
    destination = destination.resolve(strict=False)
    manifest_path = manifest_path.resolve(strict=False)
    if not source.is_file() or not unpacked.is_dir():
        raise ValueError("--source must be a real file and --unpacked an existing directory")
    try:
        destination.relative_to(unpacked)
    except ValueError as error:
        raise ValueError("--destination must be under --unpacked") from error
    if destination == unpacked or destination.exists() or not destination.parent.is_dir():
        raise ValueError("--destination must be a new directory whose parent already exists under --unpacked")
    if manifest_path.exists() or manifest_path.is_relative_to(unpacked):
        raise ValueError("--manifest must be a new path outside --unpacked")

    source_bytes = source.read_bytes()
    pe = pefile.PE(data=source_bytes, fast_load=True)
    pe_machine = int(pe.FILE_HEADER.Machine)
    try:
        bounds = locate_archive(source_bytes, pe)
        archive_bytes = bounds.pop("archive_bytes")
        archive = py7zr.SevenZipFile(io.BytesIO(archive_bytes), mode="r")
        try:
            listed = archive.list()
            seen: set[str] = set()
            files: list[Any] = []
            directories: list[Any] = []
            for item in listed:
                member = safe_member_path(item.filename)
                key = member.as_posix().casefold()
                if key in seen:
                    raise ValueError(f"case-insensitive duplicate 7z member path: {item.filename!r}")
                seen.add(key)
                if item.is_symlink:
                    raise ValueError(f"symbolic-link 7z member is not accepted: {item.filename!r}")
                if bool(item.is_directory) == bool(item.is_file):
                    raise ValueError(f"unsupported 7z member type: {item.filename!r}")
                (directories if item.is_directory else files).append(item)

            stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=destination.parent))
            try:
                archive.extractall(path=stage)
                expected = {safe_member_path(item.filename).as_posix().casefold(): item for item in files}
                actual: dict[str, Path] = {}
                for path in stage.rglob("*"):
                    if path.is_symlink():
                        raise ValueError(f"extractor produced a symbolic link: {path}")
                    if path.is_file():
                        relative = path.relative_to(stage).as_posix()
                        key = relative.casefold()
                        if key in actual:
                            raise ValueError(f"case-insensitive output path collision: {relative!r}")
                        actual[key] = path
                if set(actual) != set(expected):
                    missing = sorted(set(expected) - set(actual))
                    extra = sorted(set(actual) - set(expected))
                    raise ValueError(f"extracted file set differs from 7z listing; missing={missing}, extra={extra}")

                records = []
                for key, item in expected.items():
                    path = actual[key]
                    size = path.stat().st_size
                    digest = sha256_file(path)
                    crc = 0
                    with path.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
                            crc = zlib.crc32(chunk, crc)
                    crc &= 0xFFFFFFFF
                    if size != int(item.uncompressed):
                        raise ValueError(f"size mismatch for 7z member {item.filename!r}: {size} != {item.uncompressed}")
                    if item.crc32 is not None and crc != int(item.crc32):
                        raise ValueError(f"CRC-32 mismatch for 7z member {item.filename!r}")
                    records.append({
                        "member_path": item.filename, "is_directory": False,
                        "member_size_bytes": size, "member_crc32": f"{crc:08x}",
                        "member_sha256": digest,
                        "output_path": str(destination / PurePosixPath(item.filename)),
                    })
                for item in directories:
                    records.append({"member_path": item.filename, "is_directory": True,
                                    "member_size_bytes": 0, "member_crc32": None, "member_sha256": None,
                                    "output_path": str(destination / PurePosixPath(item.filename))})
                if destination.exists():
                    raise FileExistsError(f"refusing to overwrite destination: {destination}")
                stage.rename(destination)
                stage = None
            finally:
                if stage is not None and stage.exists():
                    shutil.rmtree(stage)
        finally:
            archive.close()
    finally:
        pe.close()

    manifest = {
        "schema": "desktop-app-toolkit.pe-7z-sfx-extraction.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source": str(source), "source_size_bytes": source.stat().st_size,
        "source_sha256": sha256_file(source), "destination": str(destination),
        "pe_machine": f"0x{pe_machine:04x}",
        "pe_resource_parser_note": "The PE is inspected statically; no source executable or extracted executable is run.",
        **bounds,
        "directory_count": len(directories), "file_count": len(files),
        "extracted_file_bytes": sum(record["member_size_bytes"] for record in records if not record["is_directory"]),
        "files_extracted": sum(not record["is_directory"] for record in records),
        "errors": [], "status": "complete",
        "members": records,
        "scope_note": "Validates one embedded 7z archive in a PE overlay, its header CRCs, safe member names, extracted file set, size, CRC-32, and SHA-256. Does not execute Setup.exe, 7za.exe, or any other extracted member; does not resolve online package downloads or prove full application payload completeness.",
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(manifest, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real PE self-extracting executable")
    parser.add_argument("--unpacked", required=True, type=Path, help="Existing derived output tree")
    parser.add_argument("--destination", required=True, type=Path, help="New member output directory under --unpacked")
    parser.add_argument("--manifest", required=True, type=Path, help="New JSON manifest outside --unpacked")
    args = parser.parse_args()
    result = extract(args.source, args.unpacked, args.destination, args.manifest)
    print(json.dumps({key: result[key] for key in
                      ("source_size_bytes", "seven_zip_archive_size_bytes", "directory_count", "file_count",
                       "extracted_file_bytes", "status")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
