#!/usr/bin/env python3
"""Decompile real AutoCAD SHX sources with Autodesk's shipped DUMPSHX tool."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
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
    parser.add_argument("--coverage", required=True, type=Path,
                        help="Real extraction-route-coverage-v1 JSON report")
    parser.add_argument("--dumpshx", required=True, type=Path,
                        help="Autodesk-signed dumpshx.exe from the target installation")
    parser.add_argument("--out-dir", required=True, type=Path,
                        help="New directory for decompiled SHP outputs, outside source root")
    parser.add_argument("--run-manifest", required=True, type=Path,
                        help="New toolkit-extraction-run-v1 path, outside source/output")
    args = parser.parse_args()

    coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("coverage must use extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    tool_path = args.dumpshx.resolve(strict=True)
    output_root = args.out_dir.resolve(strict=False)
    run_manifest_path = args.run_manifest.resolve(strict=False)
    if output_root.exists() or output_root.is_relative_to(source_root):
        parser.error("--out-dir must be a new directory outside source_root")
    if run_manifest_path.exists() or run_manifest_path.is_relative_to(source_root):
        parser.error("--run-manifest must be new and outside source_root")
    if run_manifest_path.is_relative_to(output_root):
        parser.error("--run-manifest must be outside --out-dir")

    rows = [row for row in coverage.get("files", [])
            if str(row.get("extension", "")).casefold() == ".shx"
            and "cad-format-parser" in row.get("available_routes", [])]
    if not rows:
        parser.error("coverage contains no SHX files with cad-format-parser route")

    output_root.mkdir(parents=True)
    records: list[dict] = []
    completed = failed = 0
    for row in sorted(rows, key=lambda item: str(item["relative_path"]).casefold()):
        relative = PurePosixPath(str(row["relative_path"]))
        source_path = source_root.joinpath(*relative.parts).resolve(strict=True)
        source_path.relative_to(source_root)
        source_digest = sha256(source_path)
        source_size = source_path.stat().st_size
        if source_digest.casefold() != str(row["source_sha256"]).casefold() or source_size != row["size_bytes"]:
            raise ValueError(f"source changed since coverage inventory: {relative}")

        output_relative = relative.with_suffix(".shp")
        output_path = output_root.joinpath(*output_relative.parts)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        record = {"source_relative_path": relative.as_posix(), "source_size_bytes": source_size,
                  "source_sha256": source_digest, "status": "failed",
                  "scope": "Autodesk DUMPSHX 1.6 decompilation to SHP text; output is a decompiled representation, not evidence of original comments, exact original source text, or runtime equivalence.",
                  "outputs": []}
        try:
            result = subprocess.run([str(tool_path), "-o", str(output_path), str(source_path)],
                                    cwd=str(source_path.parent), capture_output=True, text=True,
                                    encoding="mbcs", errors="replace", timeout=180, check=False)
            record["tool_exit_code"] = result.returncode
            record["tool_stdout"] = result.stdout
            record["tool_stderr"] = result.stderr
            if result.returncode == 0 and output_path.is_file():
                record["status"] = "complete"
                record["outputs"] = [{"path": output_relative.as_posix(),
                                      "size_bytes": output_path.stat().st_size,
                                      "sha256": sha256(output_path)}]
                completed += 1
            else:
                failed += 1
                if output_path.exists():
                    record["outputs"] = [{"path": output_relative.as_posix(),
                                          "size_bytes": output_path.stat().st_size,
                                          "sha256": sha256(output_path)}]
        except Exception as exc:
            failed += 1
            record["error_type"] = type(exc).__name__
            record["error"] = str(exc)
            if output_path.exists():
                record["outputs"] = [{"path": output_relative.as_posix(),
                                      "size_bytes": output_path.stat().st_size,
                                      "sha256": sha256(output_path)}]
        records.append(record)

    run_time = datetime.now(timezone.utc)
    manifest = {
        "schema": "toolkit-extraction-run-v1",
        "run_id": "autocad-dumpshx-" + run_time.strftime("%Y%m%dT%H%M%S%fZ"),
        "route_id": "cad-format-parser",
        "source_root": str(source_root),
        "output_root": str(output_root.resolve(strict=True)),
        "tools": [{"path": str(Path(__file__).resolve(strict=True)),
                   "sha256": sha256(Path(__file__).resolve(strict=True))},
                  {"path": str(tool_path), "sha256": sha256(tool_path)}],
        "records": records,
        "completed_utc": run_time.isoformat(),
    }
    run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with run_manifest_path.open("xb") as stream:
        stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_manifest_path.read_text(encoding="utf-8")) != manifest:
        raise ValueError("run manifest readback mismatch")
    print(json.dumps({"sources": len(records), "completed": completed, "failed": failed,
                      "output_root": str(output_root), "run_manifest": str(run_manifest_path)},
                     ensure_ascii=False, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
