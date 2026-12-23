#!/usr/bin/env python3
"""Safely index all real coverage candidates for NRBF record extraction."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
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
    coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("--coverage must use extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    out_dir, run_path = args.out_dir.resolve(strict=False), args.run_manifest.resolve(strict=False)
    if out_dir.exists() or out_dir.is_relative_to(source_root):
        parser.error("--out-dir must be new and outside source_root")
    if run_path.exists() or run_path.is_relative_to(source_root) or run_path.is_relative_to(out_dir):
        parser.error("--run-manifest must be new and outside source/output trees")
    route_id = "safe-nrbf-record-extractor"
    candidates = [row for row in coverage.get("files", []) if route_id in row.get("available_routes", [])]
    if not candidates:
        parser.error("coverage contains no safe NRBF candidates")
    extractor = Path(__file__).with_name("extract_nrbf_records.py").resolve(strict=True)
    wrapper = Path(__file__).resolve(strict=True)
    out_dir.mkdir(parents=True)
    records = []
    for row in candidates:
        rel = PurePosixPath(str(row["relative_path"]))
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"unsafe NRBF path: {rel}")
        source = source_root.joinpath(*rel.parts).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != row["size_bytes"] or sha256(source).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"source differs from coverage inventory: {rel}")
        output = out_dir / (hashlib.sha256(rel.as_posix().encode()).hexdigest()[:16] + ".nrbf.json")
        result = subprocess.run([sys.executable, str(extractor), "--input", str(source), "--output", str(output)],
                                capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"safe NRBF extraction failed for {rel}: {result.stderr.strip()}")
        detail = json.loads(output.read_text(encoding="utf-8"))
        if detail.get("source_sha256", "").casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"NRBF index source hash mismatch: {rel}")
        source_copy = out_dir / (hashlib.sha256(rel.as_posix().encode()).hexdigest()[:16] + ".source")
        shutil.copyfile(source, source_copy)
        if source_copy.stat().st_size != row["size_bytes"] or sha256(source_copy).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"exact NRBF source copy mismatch: {rel}")
        outputs = [{"path": output.relative_to(out_dir).as_posix(), "size_bytes": output.stat().st_size,
                    "sha256": sha256(output)},
                   {"path": source_copy.relative_to(out_dir).as_posix(), "size_bytes": source_copy.stat().st_size,
                    "sha256": sha256(source_copy)}]
        records.append({"source_relative_path": row["relative_path"], "source_size_bytes": row["size_bytes"],
                        "source_sha256": row["source_sha256"], "status": "complete",
                        "scope": "Indexes bounded NRBF records without BinaryFormatter object construction; does not infer .NET object graph/runtime or AutoCAD behavior.",
                        "outputs": outputs})
    completed = datetime.now(timezone.utc)
    route = {"schema": "toolkit-extraction-run-v1", "run_id": "safe-nrbf-batch-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
             "route_id": route_id, "source_root": str(source_root), "output_root": str(out_dir.resolve(strict=True)),
             "tools": [{"path": str(wrapper), "sha256": sha256(wrapper)},
                       {"path": str(extractor), "sha256": sha256(extractor)}],
             "records": records, "completed_utc": completed.isoformat()}
    run_path.parent.mkdir(parents=True, exist_ok=True)
    with run_path.open("xb") as stream:
        stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_path.read_text(encoding="utf-8")) != route:
        raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"indexed_nrbf_sources": len(records), "outputs": sum(len(r["outputs"]) for r in records),
                      "output_root": str(out_dir), "run_manifest": str(run_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
