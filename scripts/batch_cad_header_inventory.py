#!/usr/bin/env python3
"""Run the existing CAD header parser over real DWG/DWT sources with per-file evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real AutoCAD source tree")
    parser.add_argument("--output-root", required=True, type=Path, help="New output directory outside source")
    parser.add_argument("--manifest", required=True, type=Path, help="New toolkit-extraction-run-v1 manifest")
    args = parser.parse_args()

    source_root = args.source.resolve(strict=True)
    output_root = args.output_root.resolve(strict=False)
    manifest_path = args.manifest.resolve(strict=False)
    if not source_root.is_dir():
        parser.error("--source must be a directory")
    if output_root.exists() or output_root.is_relative_to(source_root):
        parser.error("--output-root must be a new directory outside source")
    if manifest_path.exists() or manifest_path.is_relative_to(source_root) or manifest_path == output_root:
        parser.error("--manifest must be a distinct new path outside source")

    tool = Path(__file__).with_name("deep_cad_formats.py").resolve(strict=True)
    targets = sorted((p for p in source_root.rglob("*") if p.is_file() and not p.is_symlink()
                      and p.suffix.casefold() in {".dwg", ".dwt"}),
                     key=lambda p: p.relative_to(source_root).as_posix().casefold())
    if not targets:
        parser.error("no real DWG/DWT sources found")
    output_root.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    scope = ("Observed DWG/DWT six-byte version signature, mapped release label, exact source size, and source identity. "
             "This is a header-only partial route; it does not unpack drawing sections, objects, dictionaries, geometry, "
             "compression, encryption, or runtime semantics.")

    for index, source_path in enumerate(targets, 1):
        relative = source_path.relative_to(source_root).as_posix()
        source_size = source_path.stat().st_size
        source_hash = sha256_file(source_path)
        completed = subprocess.run([sys.executable, str(tool), "--input", str(source_path)],
                                   capture_output=True, check=False)
        output_relative = Path("records") / Path(relative + ".header.json")
        output_path = output_root / output_relative
        output_path.parent.mkdir(parents=True, exist_ok=True)
        status = "partial"
        scope_row = scope
        try:
            parsed = json.loads(completed.stdout.decode("utf-8", errors="strict"))
            if completed.returncode != 0:
                raise ValueError(f"CAD parser exit code {completed.returncode}")
            if parsed.get("size_bytes") != source_size or Path(parsed.get("file", "")).resolve() != source_path:
                raise ValueError("parser output source path or size does not match the real input")
            output_bytes = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as error:
            scope_row += f" Parser result invalid: {type(error).__name__}: {error}."
            output_bytes = (json.dumps({"source_relative_path": relative,
                                        "source_size_bytes": source_size,
                                        "source_sha256": source_hash,
                                        "exit_code": completed.returncode,
                                        "stdout": completed.stdout.decode("utf-8", errors="replace"),
                                        "stderr": completed.stderr.decode("utf-8", errors="replace"),
                                        "error": f"{type(error).__name__}: {error}"},
                                       ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with output_path.open("xb") as stream:
            stream.write(output_bytes)
        records.append({"source_relative_path": relative, "source_size_bytes": source_size,
                        "source_sha256": source_hash, "status": status, "scope": scope_row,
                        "outputs": [{"path": output_relative.as_posix(), "size_bytes": output_path.stat().st_size,
                                     "sha256": sha256_file(output_path)}]})
        print(json.dumps({"completed": index, "total": len(targets), "source": relative,
                          "status": status}, ensure_ascii=False), flush=True)

    manifest = {"schema": "toolkit-extraction-run-v1",
                "run_id": f"cad-header-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                "route_id": "cad-format-parser", "source_root": str(source_root),
                "output_root": str(output_root), "supporting_root": str(output_root),
                "supporting_files": [],
                "tools": [{"path": str(Path(__file__).resolve()), "sha256": sha256_file(Path(__file__).resolve())},
                          {"path": str(tool), "sha256": sha256_file(tool)}],
                "records": records}
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("xb") as stream:
        stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"source_count": len(records), "complete_routes": 0,
                      "header_only_partial_routes": len(records), "manifest": str(manifest_path)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
