#!/usr/bin/env python3
"""Extract real AutoCAD slide libraries and produce standard route evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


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
    parser.add_argument("--detail-manifest", required=True, type=Path)
    parser.add_argument("--run-manifest", required=True, type=Path)
    args = parser.parse_args()
    coverage_path = args.coverage.resolve(strict=True)
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("--coverage must use extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    out_dir = args.out_dir.resolve(strict=False)
    detail_path = args.detail_manifest.resolve(strict=False)
    run_path = args.run_manifest.resolve(strict=False)
    for path, label in ((out_dir, "--out-dir"), (detail_path, "--detail-manifest"), (run_path, "--run-manifest")):
        if path.exists() or path.is_relative_to(source_root):
            parser.error(f"{label} must be new and outside source_root")
    if run_path.is_relative_to(out_dir) or detail_path.is_relative_to(out_dir) or run_path == detail_path:
        parser.error("manifest paths must be separate and outside output tree")
    route_id = "autocad-slide-library-extractor"
    candidates = {str(row["relative_path"]).casefold(): row for row in coverage.get("files", [])
                  if route_id in row.get("available_routes", [])}
    if not candidates:
        parser.error("coverage contains no AutoCAD SLB candidates")
    extractor = Path(__file__).with_name("extract_autocad_slide_libraries.py").resolve(strict=True)
    wrapper = Path(__file__).resolve(strict=True)
    result = subprocess.run([sys.executable, str(extractor), "--source", str(source_root),
                             "--out-dir", str(out_dir), "--manifest", str(detail_path)],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"SLB extractor failed: {result.stderr.strip()}")
    detail = json.loads(detail_path.read_text(encoding="utf-8"))
    libraries = {str(row["source_relative_path"]).casefold(): row for row in detail.get("libraries", [])}
    if set(libraries) != set(candidates):
        raise ValueError("recognized SLB sources differ from coverage route candidates")
    records = []
    for key, row in candidates.items():
        library = libraries[key]
        if (library["source_size_bytes"] != row["size_bytes"]
                or library["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
            raise ValueError(f"SLB source differs from coverage inventory: {row['relative_path']}")
        relative_output = Path(library["source_copy_relative_path"])
        library_dir = out_dir.joinpath(*relative_output.parts).parent.resolve(strict=True)
        outputs = []
        for path in sorted((p for p in library_dir.rglob("*") if p.is_file()),
                           key=lambda p: p.relative_to(out_dir).as_posix().casefold()):
            raw_size, digest = path.stat().st_size, sha256(path)
            outputs.append({"path": path.relative_to(out_dir).as_posix(),
                            "size_bytes": raw_size, "sha256": digest})
        if not outputs:
            raise ValueError(f"SLB route has no outputs: {row['relative_path']}")
        records.append({"source_relative_path": row["relative_path"], "source_size_bytes": row["size_bytes"],
                        "source_sha256": row["source_sha256"], "status": "complete",
                        "scope": "Indexes the SLB directory and extracted slide byte ranges/records with inter-member bytes; does not render AutoCAD graphics or implement runtime behavior.",
                        "outputs": outputs})
    completed = datetime.now(timezone.utc)
    route = {"schema": "toolkit-extraction-run-v1",
             "run_id": "autocad-slb-extract-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
             "route_id": route_id, "source_root": str(source_root), "output_root": str(out_dir.resolve(strict=True)),
             "tools": [{"path": str(wrapper), "sha256": sha256(wrapper)},
                       {"path": str(extractor), "sha256": sha256(extractor)}],
             "supporting_root": str(detail_path.parent),
             "supporting_files": [{"path": detail_path.name, "size_bytes": detail_path.stat().st_size,
                                   "sha256": sha256(detail_path)}],
             "records": records, "completed_utc": completed.isoformat()}
    run_path.parent.mkdir(parents=True, exist_ok=True)
    with run_path.open("xb") as stream:
        stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_path.read_text(encoding="utf-8")) != route:
        raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"indexed_slide_libraries": len(records),
                      "slides": sum(x["slide_count"] for x in detail["libraries"]),
                      "listed_outputs": sum(len(x["outputs"]) for x in records),
                      "output_root": str(out_dir), "run_manifest": str(run_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
