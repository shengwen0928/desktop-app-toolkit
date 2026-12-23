#!/usr/bin/env python3
"""Index real ISO BMFF media candidates listed by extraction-route coverage."""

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
    route_id = "iso-bmff-box-indexer"
    candidates = [row for row in coverage.get("files", [])
                  if route_id in row.get("available_routes", [])]
    if not candidates:
        parser.error("coverage contains no ISO BMFF candidates")
    parser_path = Path(__file__).with_name("extract_iso_bmff_structure.py").resolve(strict=True)
    tool_path = Path(__file__).resolve(strict=True)
    out_dir.mkdir(parents=True)
    records = []
    for row in candidates:
        relative_text = str(row["relative_path"])
        relative = PurePosixPath(relative_text)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"unsafe candidate path: {relative_text}")
        source = source_root.joinpath(*relative.parts).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != row["size_bytes"] or sha256(source).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"source differs from coverage inventory: {relative_text}")
        result = subprocess.run([sys.executable, str(parser_path), str(source), str(out_dir)],
                                capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"ISO BMFF parser failed for {relative_text}: {result.stderr.strip()}")
        detail = json.loads(result.stdout)
        copy_path = out_dir / (source.name + ".source")
        index_path = out_dir / (source.name + ".boxes.json")
        index = json.loads(index_path.read_text(encoding="utf-8"))
        if (detail["source_sha256"].casefold() != str(row["source_sha256"]).casefold()
                or detail["preserved_sha256"].casefold() != str(row["source_sha256"]).casefold()
                or index["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
            raise ValueError(f"source/index/copy hashes differ: {relative_text}")
        outputs = []
        for path in (copy_path, index_path):
            outputs.append({"path": path.relative_to(out_dir).as_posix(),
                            "size_bytes": path.stat().st_size, "sha256": sha256(path)})
        records.append({"source_relative_path": relative_text, "source_size_bytes": row["size_bytes"],
                        "source_sha256": row["source_sha256"], "status": "complete",
                        "scope": "Indexes ISO BMFF box boundaries and hashes and preserves source bytes; codecs and application playback behavior are not decoded.",
                        "outputs": outputs})
    if {x["source_relative_path"].casefold() for x in records} != {str(x["relative_path"]).casefold() for x in candidates}:
        raise ValueError("processed source set differs from route candidates")
    completed = datetime.now(timezone.utc)
    route = {"schema": "toolkit-extraction-run-v1",
             "run_id": "iso-bmff-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
             "route_id": route_id, "source_root": str(source_root),
             "output_root": str(out_dir.resolve(strict=True)),
             "tools": [{"path": str(tool_path), "sha256": sha256(tool_path)},
                       {"path": str(parser_path), "sha256": sha256(parser_path)}],
             "records": records, "completed_utc": completed.isoformat()}
    run_path.parent.mkdir(parents=True, exist_ok=True)
    with run_path.open("xb") as stream:
        stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_path.read_text(encoding="utf-8")) != route:
        raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"indexed_media_files": len(records), "indexed_outputs": sum(len(x["outputs"]) for x in records),
                      "output_root": str(out_dir), "run_manifest": str(run_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
