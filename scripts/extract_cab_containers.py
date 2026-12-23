#!/usr/bin/env python3
"""Safely inventory and extract real Microsoft Cabinet files with expand.exe."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any


CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_member(value: str) -> str:
    name = value.strip().replace("\\", "/")
    windows = PureWindowsPath(value)
    if not name or windows.is_absolute() or windows.drive or ":" in name:
        raise ValueError(f"absolute or invalid CAB member path: {value!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe CAB member path: {value!r}")
    parsed = PurePosixPath(name)
    if parsed.is_absolute():
        raise ValueError(f"absolute CAB member path: {value!r}")
    return parsed.as_posix()


def within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def run_expand(args: list[str]) -> str:
    result = subprocess.run(["expand.exe", *args], capture_output=True, text=True, errors="replace", check=False)
    if result.returncode != 0:
        raise RuntimeError(f"expand.exe exit {result.returncode}: {result.stdout}\n{result.stderr}")
    return result.stdout + result.stderr


def list_members(cabinet: Path) -> list[str]:
    text = run_expand(["-D", str(cabinet)])
    prefix = str(cabinet).casefold() + ":"
    members = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.casefold().startswith(prefix):
            continue
        member = stripped[len(prefix):].strip()
        if not member or re.fullmatch(r"\d+ files? total\.?", member, re.IGNORECASE):
            continue
        members.append(safe_member(member))
    if not members:
        raise ValueError("expand.exe listed no CAB members")
    keys = [name.casefold() for name in members]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate case-insensitive CAB member paths")
    return members


def extract_one(cabinet: Path, output_root: Path, relative: str) -> dict[str, Any]:
    source_hash = sha256_file(cabinet)
    members = list_members(cabinet)
    target = output_root / (relative + ".members")
    target.mkdir(parents=True)
    output = run_expand([str(cabinet), "-F:*", str(target)])
    actual = sorted(p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file())
    expected = sorted(members)
    if [x.casefold() for x in actual] != [x.casefold() for x in expected]:
        raise ValueError(f"CAB output members differ from listing: expected {len(expected)}, got {len(actual)}")
    records = []
    for name in actual:
        path = target.joinpath(*PurePosixPath(name).parts)
        if not within(path.resolve(strict=True), target.resolve(strict=True)):
            raise ValueError(f"CAB output escaped destination: {name!r}")
        records.append({"path": name, "size_bytes": path.stat().st_size, "sha256": sha256_file(path)})
    return {"source": str(cabinet), "source_relative_path": relative,
            "source_size_bytes": cabinet.stat().st_size, "source_sha256": source_hash,
            "member_count": len(records), "members": records, "expand_output": output.strip()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="One real CAB file or a directory of CAB files")
    parser.add_argument("--output", required=True, help="New output directory; existing paths are refused")
    args = parser.parse_args()
    source = Path(args.source).resolve(strict=True)
    output = Path(args.output).resolve(strict=False)
    if output.exists():
        parser.error(f"output already exists: {output}")
    if source.is_dir() and (source == output or source in output.parents or output in source.parents):
        parser.error("source and output directory trees must be disjoint")
    files = [source] if source.is_file() else sorted(p for p in source.rglob("*") if p.is_file() and p.suffix.casefold() == ".cab")
    files = [p for p in files if p.is_file() and p.suffix.casefold() == ".cab"]
    if not files:
        parser.error("no CAB files found")
    output.mkdir(parents=True)
    results = []
    errors = []
    for cabinet in files:
        relative = cabinet.name if source.is_file() else cabinet.relative_to(source).as_posix()
        try:
            result = extract_one(cabinet, output, relative)
            results.append(result)
            print(f"{relative}: {result['member_count']} members, SHA256 {result['source_sha256']}")
        except Exception as exc:
            errors.append({"source": str(cabinet), "error": f"{type(exc).__name__}: {exc}"})
    manifest = {"schema": "desktop-app-toolkit.cab-extraction.v1",
                "generated_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(output),
                "cabinets_scanned": len(files), "cabinets_extracted": len(results),
                "members_extracted": sum(x["member_count"] for x in results),
                "errors": errors, "results": results,
                "scope_note": "CAB member extraction only; source application install paths and runtime behavior are not inferred."}
    (output / "cab-extraction-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("cabinets_scanned", "cabinets_extracted", "members_extracted", "errors")}, ensure_ascii=False))
    return 1 if errors else 0


if __name__ == "__main__":
    if os.name != "nt":
        raise SystemExit("CAB extraction requires Windows expand.exe")
    raise SystemExit(main())
