#!/usr/bin/env python3
"""Extract COM type-library metadata for real coverage candidates and record provenance."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tempfile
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
    route_id = "com-type-library-metadata-extractor"
    candidates = [row for row in coverage.get("files", [])
                  if route_id in row.get("available_routes", [])]
    if not candidates:
        parser.error("coverage contains no COM type-library candidates")
    source_paths = []
    for row in candidates:
        relative = PurePosixPath(str(row["relative_path"]))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"unsafe source path: {relative}")
        source = source_root.joinpath(*relative.parts).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != row["size_bytes"] or sha256(source).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"source differs from coverage inventory: {relative}")
        source_paths.append(source)
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    script = Path(__file__).with_name("extract_com_typelib_metadata.ps1").resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="typelib-route-") as temporary:
        temp_root = Path(temporary)
        source_list = temp_root / "sources.json"
        source_list.write_text(json.dumps([str(p) for p in source_paths], ensure_ascii=False), encoding="utf-8")
        command = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                   "-SourceListJson", str(source_list), "-OutDir", str(out_dir)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"COM type-library extractor failed: {result.stderr.strip()}")
    detail = json.loads(result.stdout)
    if detail.get("source_count") != len(candidates):
        raise ValueError("extractor source count differs from coverage candidate count")
    output_root = out_dir.resolve(strict=True)
    records = []
    for row in candidates:
        relative = str(row["relative_path"])
        source = source_root.joinpath(*PurePosixPath(relative).parts).resolve(strict=True)
        base = source.name
        outputs = []
        for name in (base, base + ".typelib.json"):
            output = output_root / name
            raw = output.read_bytes()
            outputs.append({"path": name, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        if outputs[0]["size_bytes"] != row["size_bytes"] or outputs[0]["sha256"].casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"exact source copy mismatch: {relative}")
        records.append({"source_relative_path": relative, "source_size_bytes": row["size_bytes"],
                        "source_sha256": row["source_sha256"], "status": "complete",
                        "scope": "Extracts Windows ITypeLib/ITypeInfo metadata and exact source bytes; no COM server is activated and no ABI/application behavior is implemented.",
                        "outputs": outputs})
    completed = datetime.now(timezone.utc)
    wrapper = Path(__file__).resolve(strict=True)
    route = {"schema": "toolkit-extraction-run-v1",
             "run_id": "com-typelib-metadata-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
             "route_id": route_id, "source_root": str(source_root), "output_root": str(output_root),
             "tools": [{"path": str(wrapper), "sha256": sha256(wrapper)},
                       {"path": str(script), "sha256": sha256(script)}],
             "records": records, "completed_utc": completed.isoformat()}
    run_path.parent.mkdir(parents=True, exist_ok=True)
    with run_path.open("xb") as stream:
        stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_path.read_text(encoding="utf-8")) != route:
        raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"indexed_typelibraries": len(records), "output_files": sum(len(r["outputs"]) for r in records),
                      "output_root": str(output_root), "run_manifest": str(run_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
