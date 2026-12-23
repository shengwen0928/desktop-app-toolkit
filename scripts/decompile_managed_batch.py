#!/usr/bin/env python3
"""Run the managed-decompile route over an explicit list of real assemblies."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_assemblies(path: Path, assembly_root: Path | None) -> list[Path]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    entries = payload.get("assemblies") if isinstance(payload, dict) else payload
    if not isinstance(entries, list):
        raise ValueError("assembly list JSON must be an array or an object with an assemblies array")
    result: list[Path] = []
    seen: set[str] = set()
    for entry in entries:
        value = entry.get("path") if isinstance(entry, dict) else entry
        if not isinstance(value, str) or not value:
            raise ValueError("each assembly list entry must be a path string or object with a path string")
        candidate = Path(value)
        if not candidate.is_absolute():
            if assembly_root is None:
                raise ValueError(f"relative assembly path requires --assembly-root: {value}")
            candidate = assembly_root / candidate
        resolved = candidate.resolve(strict=True)
        if not resolved.is_file():
            raise ValueError(f"assembly path is not a file: {resolved}")
        key = os.path.normcase(str(resolved))
        if key in seen:
            raise ValueError(f"duplicate assembly path in list: {resolved}")
        seen.add(key)
        result.append(resolved)
    return result


def write_manifest(path: Path, payload: dict) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assembly-list", required=True, type=Path, help="JSON array of assembly paths or {assemblies:[...]}")
    parser.add_argument("--assembly-root", type=Path, help="Base directory for relative paths in the assembly list")
    parser.add_argument("--output-root", required=True, type=Path, help="New directory for per-assembly projects")
    parser.add_argument("--manifest", required=True, type=Path, help="New batch manifest path outside output-root")
    parser.add_argument("--ilspycmd", help="Explicit existing ILSpy command path")
    args = parser.parse_args()

    assembly_list = args.assembly_list.resolve(strict=True)
    assembly_root = args.assembly_root.resolve(strict=True) if args.assembly_root else None
    output_root = args.output_root.resolve()
    manifest_path = args.manifest.resolve()
    if output_root.exists():
        parser.error(f"refusing to overwrite existing output root: {output_root}")
    if manifest_path.exists():
        parser.error(f"refusing to overwrite existing batch manifest: {manifest_path}")
    if manifest_path == output_root or output_root in manifest_path.parents:
        parser.error("batch manifest must be outside output-root")

    try:
        assemblies = load_assemblies(assembly_list, assembly_root)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        parser.error(str(error))
    if not assemblies:
        parser.error("assembly list is empty")

    output_root.mkdir(parents=True, exist_ok=False)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    route_script = Path(__file__).with_name("decompile_managed_assembly.py").resolve()
    batch = {
        "schema": "aiwcad-managed-assembly-ilspy-batch.v1",
        "status": "running",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "assembly_list": str(assembly_list),
        "assembly_list_sha256": sha256_file(assembly_list),
        "assembly_root": str(assembly_root) if assembly_root else None,
        "output_root": str(output_root),
        "single_assembly_route": str(route_script),
        "entries": [],
    }
    write_manifest(manifest_path, batch)

    for index, assembly in enumerate(assemblies, start=1):
        safe_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", assembly.stem)[:72] or "assembly"
        output_dir = output_root / f"{index:04d}_{safe_stem}"
        member_manifest = output_root / f"{index:04d}_{safe_stem}.manifest.json"
        command = [
            sys.executable, str(route_script),
            "--assembly", str(assembly),
            "--output-dir", str(output_dir),
            "--manifest", str(member_manifest),
        ]
        if args.ilspycmd:
            command.extend(["--ilspycmd", args.ilspycmd])
        try:
            run = subprocess.run(command, capture_output=True, text=True, check=False)
            member = json.loads(member_manifest.read_text(encoding="utf-8")) if member_manifest.is_file() else {}
            stdout_sha256 = hashlib.sha256(run.stdout.encode("utf-8", errors="replace")).hexdigest()
            stderr_sha256 = hashlib.sha256(run.stderr.encode("utf-8", errors="replace")).hexdigest()
            entry = {
                "source_path": str(assembly),
                "source_size_bytes": assembly.stat().st_size,
                "source_sha256": sha256_file(assembly),
                "output_dir": str(output_dir),
                "manifest": str(member_manifest),
                "manifest_sha256": sha256_file(member_manifest) if member_manifest.is_file() else None,
                "decompile_status": member.get("status"),
                "output_file_count": member.get("output_file_count"),
                "csharp_file_count": member.get("csharp_file_count"),
                "markers": member.get("markers"),
                "exit_code": run.returncode,
                "stdout_chars": len(run.stdout),
                "stdout_sha256": stdout_sha256,
                "stdout_excerpt": run.stdout[:4000],
                "stderr_chars": len(run.stderr),
                "stderr_sha256": stderr_sha256,
                "stderr_excerpt": run.stderr[:4000],
            }
        except OSError as error:
            entry = {
                "source_path": str(assembly),
                "source_size_bytes": assembly.stat().st_size,
                "source_sha256": sha256_file(assembly),
                "output_dir": str(output_dir),
                "manifest": str(member_manifest),
                "manifest_sha256": sha256_file(member_manifest) if member_manifest.is_file() else None,
                "decompile_status": None,
                "output_file_count": None,
                "csharp_file_count": None,
                "markers": None,
                "exit_code": None,
                "stdout_chars": 0,
                "stdout_sha256": hashlib.sha256(b"").hexdigest(),
                "stdout_excerpt": "",
                "stderr_chars": len(str(error)),
                "stderr_sha256": hashlib.sha256(str(error).encode("utf-8", errors="replace")).hexdigest(),
                "stderr_excerpt": str(error)[:4000],
            }
        batch["entries"].append(entry)
        batch["completed_entries"] = len(batch["entries"])
        write_manifest(manifest_path, batch)

    batch["status"] = "complete" if all(entry["exit_code"] == 0 for entry in batch["entries"]) else "partial_or_failed"
    batch["summary"] = {
        "assemblies": len(batch["entries"]),
        "successful_routes": sum(entry["exit_code"] == 0 and entry.get("decompile_status") == "complete" for entry in batch["entries"]),
        "failed_routes": sum(entry["exit_code"] != 0 for entry in batch["entries"]),
        "output_file_count": sum(entry.get("output_file_count") or 0 for entry in batch["entries"]),
        "csharp_file_count": sum(entry.get("csharp_file_count") or 0 for entry in batch["entries"]),
        "not_supported_text_occurrences": sum((entry.get("markers") or {}).get("not_supported_text_occurrences", 0) for entry in batch["entries"]),
        "not_supported_exception_occurrences": sum((entry.get("markers") or {}).get("not_supported_exception_occurrences", 0) for entry in batch["entries"]),
        "todo_occurrences": sum((entry.get("markers") or {}).get("todo_occurrences", 0) for entry in batch["entries"]),
    }
    batch["completed_utc"] = datetime.now(timezone.utc).isoformat()
    write_manifest(manifest_path, batch)
    print(json.dumps({
        "status": batch["status"],
        "assemblies": len(assemblies),
        "exit_code_zero": sum(entry["exit_code"] == 0 for entry in batch["entries"]),
        "manifest": str(manifest_path),
    }, ensure_ascii=False))
    return 0 if batch["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
