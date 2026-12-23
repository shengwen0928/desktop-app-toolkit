"""Decompile real Windows Compiled HTML Help files with Microsoft's hh.exe.

The manifest records source hashes and every extracted output file. This is a
format-specific extraction route, not a claim that the extracted help tree is
semantically complete or that the application behavior has been reproduced.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CHUNK_SIZE = 1024 * 1024
CHM_MAGIC = b"ITSF"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def extract(source: Path, unpacked: Path, destination: Path, manifest_path: Path,
            hh_exe: Path | None = None, timeout_seconds: int = 180) -> dict[str, Any]:
    source = source.resolve(strict=True)
    unpacked = unpacked.resolve(strict=True)
    destination = destination.resolve(strict=False)
    manifest_path = manifest_path.resolve(strict=False)
    if not source.is_dir() or not unpacked.is_dir():
        raise ValueError("--source and --unpacked must be existing directories")
    if source == unpacked or is_within(source, unpacked) or is_within(unpacked, source):
        raise ValueError("--source and --unpacked must be disjoint directory trees")
    if not is_within(destination, unpacked) or destination == unpacked or destination.exists():
        raise ValueError("--destination must be a new directory under --unpacked")
    if not destination.parent.is_dir():
        raise ValueError("--destination parent must already exist under --unpacked")
    if is_within(manifest_path, source) or is_within(manifest_path, unpacked) or manifest_path.exists():
        raise ValueError("--manifest must be a new path outside both source and unpacked trees")
    executable = hh_exe or (Path(shutil.which("hh.exe")) if shutil.which("hh.exe") else None)
    if executable is None or not executable.is_file():
        raise FileNotFoundError("Microsoft hh.exe was not found; use --hh-exe to specify it")

    archives = sorted((p for p in source.rglob("*.chm") if p.is_file() and not p.is_symlink()),
                      key=lambda p: p.relative_to(source).as_posix().casefold())
    if not archives:
        raise ValueError("no regular .chm files found under --source")

    stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=destination.parent))
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    try:
        for archive in archives:
            relative = archive.relative_to(source).as_posix()
            header = archive.open("rb").read(4)
            if header != CHM_MAGIC:
                errors.append({"source": relative, "error": f"invalid ITSF signature: {header.hex()}"})
                continue
            output_rel = Path(*relative.split("/")).with_name(Path(relative).name + ".decompiled")
            output_dir = stage / output_rel
            output_dir.mkdir(parents=True)
            command = [str(executable), "-decompile", str(output_dir), str(archive)]
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=timeout_seconds,
                                        creationflags=flags, check=False)
            except (OSError, subprocess.TimeoutExpired) as error:
                errors.append({"source": relative, "error": f"{type(error).__name__}: {error}"})
                continue
            outputs = sorted((p for p in output_dir.rglob("*") if p.is_file() and not p.is_symlink()),
                             key=lambda p: p.relative_to(output_dir).as_posix().casefold())
            if result.returncode != 0 or not outputs:
                errors.append({"source": relative,
                               "error": f"hh.exe exit={result.returncode}; extracted_files={len(outputs)}; "
                                        f"stderr={(result.stderr or '').strip()[:1000]}"})
                continue
            archive_hash = sha256_file(archive)
            for output in outputs:
                resolved = output.resolve(strict=True)
                if not is_within(resolved, stage.resolve(strict=True)):
                    errors.append({"source": relative, "error": f"output escaped staging directory: {output}"})
                    break
                files.append({
                    "source_chm": relative,
                    "source_chm_sha256": archive_hash,
                    "relative_output": (output_rel / output.relative_to(output_dir)).as_posix(),
                    "size_bytes": output.stat().st_size,
                    "sha256": sha256_file(output),
                })

        if errors:
            shutil.rmtree(stage)
            status = "refused_due_to_chm_errors"
        elif destination.exists():
            raise FileExistsError(f"refusing to overwrite destination: {destination}")
        else:
            stage.rename(destination)
            status = "complete"

        manifest = {
            "schema": "desktop-app-toolkit.chm-decompilation.v1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "source_root": str(source),
            "unpacked_root": str(unpacked),
            "destination": str(destination),
            "decompiler": str(executable),
            "archives_scanned": len(archives),
            "output_files": len(files),
            "output_bytes": sum(item["size_bytes"] for item in files),
            "status": status,
            "errors": errors,
            "scope_note": "hh.exe CHM decompilation with source/output hashes. The manifest does not prove that hh.exe exported every internal object or that the help/runtime semantics are complete.",
            "files": files,
        }
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        return manifest
    except Exception:
        if stage.exists() and is_within(stage.resolve(), destination.parent.resolve()):
            shutil.rmtree(stage)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application installation/source tree")
    parser.add_argument("--unpacked", required=True, type=Path, help="Existing derived output tree")
    parser.add_argument("--destination", required=True, type=Path, help="New output directory under --unpacked")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside both trees")
    parser.add_argument("--hh-exe", type=Path, help="Microsoft hh.exe path; defaults to PATH lookup")
    parser.add_argument("--timeout-seconds", type=int, default=180)
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    try:
        result = extract(args.source, args.unpacked, args.destination, args.manifest,
                         args.hh_exe, args.timeout_seconds)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps({key: result[key] for key in
                      ("archives_scanned", "output_files", "output_bytes", "status", "errors")},
                     ensure_ascii=False, indent=2))
    return 0 if result["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
