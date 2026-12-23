#!/usr/bin/env python3
"""Extract all real CFBF candidates and record source-index/output provenance."""

from __future__ import annotations

import argparse
import hashlib
import json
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
    route_id = "cfbf-stream-extractor"
    candidates = {str(row["relative_path"]).casefold(): row for row in coverage.get("files", [])
                  if route_id in row.get("available_routes", [])}
    if not candidates:
        parser.error("coverage contains no CFBF candidates")
    for row in candidates.values():
        rel = PurePosixPath(row["relative_path"])
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"unsafe CFBF candidate: {rel}")
        source = source_root.joinpath(*rel.parts).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != row["size_bytes"] or sha256(source).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"source differs from coverage inventory: {rel}")
    extractor = Path(__file__).with_name("extract_cfbf_streams.py").resolve(strict=True)
    wrapper = Path(__file__).resolve(strict=True)
    result = subprocess.run([sys.executable, str(extractor), "--input", str(source_root), "--output", str(out_dir)],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"CFBF extractor failed: {result.stderr.strip()}")
    output_root = out_dir.resolve(strict=True)
    records = []
    for index_path in sorted(output_root.rglob("*.cfbf.json"), key=lambda p: p.as_posix().casefold()):
        detail = json.loads(index_path.read_text(encoding="utf-8"))
        relative = str(detail["source_relative_path"])
        row = candidates.get(relative.casefold())
        if row is None:
            raise ValueError(f"extractor produced an unlisted source: {relative}")
        if (detail["source_size_bytes"] != row["size_bytes"]
                or detail["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
            raise ValueError(f"source/index mismatch: {relative}")
        outputs = [{"path": index_path.relative_to(output_root).as_posix(),
                    "size_bytes": index_path.stat().st_size, "sha256": sha256(index_path)}]
        for stream in detail["streams"]:
            stream_path = Path(stream["output"]).resolve(strict=True)
            stream_path.relative_to(output_root)
            outputs.append({"path": stream_path.relative_to(output_root).as_posix(),
                            "size_bytes": stream_path.stat().st_size, "sha256": sha256(stream_path)})
        records.append({"source_relative_path": row["relative_path"], "source_size_bytes": row["size_bytes"],
                        "source_sha256": row["source_sha256"], "status": "complete",
                        "scope": "Indexes CFBF storage/directory and extracts streams as exact byte ranges; stream schemas and application semantics are not decoded.",
                        "outputs": outputs})
    record_keys = {r["source_relative_path"].casefold() for r in records}
    if record_keys != set(candidates):
        raise ValueError(f"recognized CFBF sources differ from coverage candidates; missing={sorted(set(candidates)-record_keys)}")
    completed = datetime.now(timezone.utc)
    route = {"schema": "toolkit-extraction-run-v1",
             "run_id": "cfbf-stream-extract-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
             "route_id": route_id, "source_root": str(source_root), "output_root": str(output_root),
             "tools": [{"path": str(wrapper), "sha256": sha256(wrapper)},
                       {"path": str(extractor), "sha256": sha256(extractor)}],
             "records": records, "completed_utc": completed.isoformat()}
    run_path.parent.mkdir(parents=True, exist_ok=True)
    with run_path.open("xb") as stream:
        stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_path.read_text(encoding="utf-8")) != route:
        raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"indexed_cfbf_files": len(records), "indexed_streams": sum(len(r["outputs"]) - 1 for r in records),
                      "listed_outputs": sum(len(r["outputs"]) for r in records),
                      "output_root": str(output_root), "run_manifest": str(run_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
