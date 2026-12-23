#!/usr/bin/env python3
"""Create a hash-indexed C# project from one real managed PE with ILSpy."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_ilspy(explicit: str | None) -> str | None:
    if explicit:
        candidate = Path(explicit)
        return str(candidate) if candidate.is_file() else shutil.which(explicit)
    for name in ("ilspycmd", "ilspycmd.exe"):
        found = shutil.which(name)
        if found:
            return found
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assembly", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--ilspycmd", help="Explicit ILSpy command path; defaults to PATH lookup")
    args = parser.parse_args()

    source = args.assembly.resolve(strict=True)
    output = args.output_dir.resolve()
    manifest_path = args.manifest.resolve()
    if not source.is_file():
        parser.error(f"assembly is not a file: {source}")
    if output.exists():
        parser.error(f"refusing to overwrite existing output directory: {output}")
    if manifest_path.exists():
        parser.error(f"refusing to overwrite existing manifest: {manifest_path}")
    ilspy = resolve_ilspy(args.ilspycmd)
    if not ilspy:
        parser.error("ilspycmd was not found; pass --ilspycmd for an existing ILSpy installation")

    source_digest = sha256_file(source)
    output.parent.mkdir(parents=True, exist_ok=True)
    version_run = subprocess.run([ilspy, "--version"], capture_output=True, text=True, check=False)
    version_text = (version_run.stdout + version_run.stderr).strip()
    command = [ilspy, "--project", "--outputdir", str(output), str(source)]
    run = subprocess.run(command, capture_output=True, text=True, check=False)

    files: list[dict[str, object]] = []
    if output.is_dir():
        for path in sorted(output.rglob("*"), key=lambda item: item.as_posix().casefold()):
            if path.is_file():
                files.append({
                    "path": path.relative_to(output).as_posix(),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                })
    cs_files = [entry for entry in files if str(entry["path"]).casefold().endswith(".cs")]
    csharp_text = "\n".join(
        (output / str(entry["path"])).read_text(encoding="utf-8", errors="replace")
        for entry in cs_files
    )
    manifest = {
        "schema": "aiwcad-managed-assembly-ilspy-decompile.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "status": "complete" if run.returncode == 0 and output.is_dir() else "failed",
        "source": {"path": str(source), "size_bytes": source.stat().st_size, "sha256": source_digest},
        "tool": {"path": ilspy, "version_output": version_text, "version_exit_code": version_run.returncode},
        "command": command,
        "process": {"exit_code": run.returncode, "stdout": run.stdout, "stderr": run.stderr},
        "output_dir": str(output),
        "output_file_count": len(files),
        "output_total_bytes": sum(int(entry["size_bytes"]) for entry in files),
        "csharp_file_count": len(cs_files),
        "markers": {
            "not_supported_text_occurrences": csharp_text.count("Not supported:"),
            "not_supported_exception_occurrences": csharp_text.count("NotSupportedException"),
            "todo_occurrences": csharp_text.count("TODO"),
        },
        "files": files,
        "limits": [
            "ILSpy output is reconstructed C# from shipped metadata/CIL, not original source.",
            "Mixed C++/CLI and native implementation bodies may be partial or represented as unsupported declarations.",
            "Generated source hashes prove output identity only; no compile, runtime, ABI, function, or UI equivalence is established.",
        ],
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": manifest["status"],
        "source_sha256": source_digest,
        "tool_version": version_text,
        "exit_code": run.returncode,
        "output_file_count": len(files),
        "csharp_file_count": len(cs_files),
        "manifest": str(manifest_path),
    }, ensure_ascii=False))
    return run.returncode


if __name__ == "__main__":
    raise SystemExit(main())
