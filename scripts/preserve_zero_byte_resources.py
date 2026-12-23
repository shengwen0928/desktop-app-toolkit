#!/usr/bin/env python3
"""Preserve real zero-byte application resources with source and output evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--run-manifest", required=True, type=Path)
    args = parser.parse_args()
    coverage_path = args.coverage.resolve(strict=True)
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("--coverage must use extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    out_dir = args.out_dir.resolve(strict=False)
    run_path = args.run_manifest.resolve(strict=False)
    if out_dir.exists() or out_dir.is_relative_to(source_root):
        parser.error("--out-dir must be new and outside source_root")
    if run_path.exists() or run_path.is_relative_to(source_root) or run_path.is_relative_to(out_dir):
        parser.error("--run-manifest must be new and outside source/output trees")
    candidates = [row for row in coverage.get("files", [])
                  if "zero-byte-resource-preserver" in row.get("available_routes", [])]
    if not candidates:
        parser.error("coverage contains no zero-byte-resource-preserver candidates")
    out_dir.mkdir(parents=True)
    records = []
    for row in candidates:
        relative_text = str(row["relative_path"])
        relative = PurePosixPath(relative_text)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"unsafe source path: {relative_text}")
        if row.get("size_bytes") != 0:
            raise ValueError(f"route candidate is not zero-byte: {relative_text}")
        source = source_root.joinpath(*relative.parts).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != 0 or sha256(source).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"source differs from coverage inventory: {relative_text}")
        output = out_dir.joinpath(*relative.parts)
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, output)
        output_hash = sha256(output)
        if output.stat().st_size != 0 or output_hash.casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"zero-byte output verification failed: {relative_text}")
        records.append({"source_relative_path": relative_text, "source_size_bytes": 0,
                        "source_sha256": row["source_sha256"], "status": "complete",
                        "scope": "Preserves an observed zero-byte source resource at its relative path; no behavior or semantics are inferred.",
                        "outputs": [{"path": relative.as_posix(), "size_bytes": 0,
                                     "sha256": output_hash}]})
    completed = datetime.now(timezone.utc)
    tool_path = Path(__file__).resolve(strict=True)
    run = {"schema": "toolkit-extraction-run-v1",
           "run_id": "zero-byte-resources-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
           "route_id": "zero-byte-resource-preserver", "source_root": str(source_root),
           "output_root": str(out_dir.resolve(strict=True)),
           "tools": [{"path": str(tool_path), "sha256": sha256(tool_path)}],
           "records": records, "completed_utc": completed.isoformat()}
    run_path.parent.mkdir(parents=True, exist_ok=True)
    with run_path.open("xb") as stream:
        stream.write((json.dumps(run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_path.read_text(encoding="utf-8")) != run:
        raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"preserved_zero_byte_sources": len(records),
                      "output_root": str(out_dir), "run_manifest": str(run_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
