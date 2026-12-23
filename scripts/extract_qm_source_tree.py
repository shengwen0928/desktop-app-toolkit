#!/usr/bin/env python3
"""Parse every real Qt QM file in a source tree and emit hash-backed route evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from deep_cad_formats import parse_qm


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory outside the source tree")
    parser.add_argument("--run-manifest", required=True, type=Path,
                        help="New toolkit-extraction-run-v1 path outside source and output trees")
    args = parser.parse_args()

    source_root = args.source.resolve(strict=True)
    out_dir = args.out_dir.resolve(strict=False)
    run_manifest = args.run_manifest.resolve(strict=False)
    if not source_root.is_dir():
        parser.error("--source must be a directory")
    if out_dir.exists() or out_dir.is_relative_to(source_root) or source_root.is_relative_to(out_dir):
        parser.error("--out-dir must be a new directory outside the source tree")
    if run_manifest.exists() or run_manifest.is_relative_to(source_root) or run_manifest.is_relative_to(out_dir):
        parser.error("--run-manifest must be new and outside source/output trees")

    files = sorted(path for path in source_root.rglob("*") if path.is_file() and path.suffix.casefold() == ".qm")
    if not files:
        parser.error("no .qm source files found")

    records: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    out_dir.mkdir(parents=True)
    output_root = out_dir.parent.resolve(strict=True)
    for source_path in files:
        relative = source_path.relative_to(source_root)
        source_bytes = source_path.read_bytes()
        stem = relative.as_posix() + ".parse.json"
        output_path = out_dir / Path(*relative.parts).with_name(relative.name + ".parse.json")
        try:
            parsed = parse_qm(source_path)
            source_hash = hashlib.sha256(source_bytes).hexdigest()
            if parsed["file_sha256"].casefold() != source_hash.casefold():
                raise ValueError("source changed while Qt QM parser was reading it")
            payload = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(output_path, payload)
            output_hash = hashlib.sha256(payload).hexdigest()
            records.append({
                "source_relative_path": relative.as_posix(),
                "source_size_bytes": len(source_bytes),
                "source_sha256": source_hash,
                "status": "complete",
                "scope": "All parsed Qt QM messages, translations, hashes, section metadata and non-message section bytes are recorded. This does not implement QTranslator runtime or prove UI behavior.",
                "outputs": [{"path": output_path.resolve().relative_to(output_root).as_posix(),
                             "size_bytes": len(payload), "sha256": output_hash}],
            })
            results.append({"source_relative_path": relative.as_posix(), "status": "complete",
                            "message_count": parsed["entry_count"], "hash_record_count": parsed["hash_record_count"],
                            "output": output_path.resolve().relative_to(output_root).as_posix(),
                            "output_sha256": output_hash})
        except (OSError, ValueError, UnicodeError, SystemExit) as error:
            error_path = out_dir / "errors" / Path(*relative.parts).with_name(relative.name + ".error.json")
            error_data = (json.dumps({"source_relative_path": relative.as_posix(),
                                      "error": f"{type(error).__name__}: {error}"},
                                     ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(error_path, error_data)
            output_relative = error_path.resolve().relative_to(output_root).as_posix()
            records.append({"source_relative_path": relative.as_posix(),
                            "source_size_bytes": len(source_bytes),
                            "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
                            "status": "partial", "scope": f"Qt QM parser rejected this real file: {type(error).__name__}: {error}",
                            "outputs": [{"path": output_relative, "size_bytes": len(error_data),
                                         "sha256": hashlib.sha256(error_data).hexdigest()}]})
            results.append({"source_relative_path": relative.as_posix(), "status": "partial",
                            "error": f"{type(error).__name__}: {error}", "output": output_relative})

    report_path = out_dir / "qm-source-tree-report.json"
    report = {"schema": "desktop-app-toolkit.qm-source-tree-report.v1",
              "generated_at_utc": datetime.now(timezone.utc).isoformat(),
              "source_root": str(source_root), "source_count": len(files),
              "complete_count": sum(item["status"] == "complete" for item in results),
              "partial_count": sum(item["status"] == "partial" for item in results),
              "message_count": sum(item.get("message_count", 0) for item in results),
              "hash_record_count": sum(item.get("hash_record_count", 0) for item in results),
              "results": results}
    report_data = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_new(report_path, report_data)

    tool_paths = [Path(__file__).resolve(), Path(__file__).with_name("deep_cad_formats.py").resolve(),
                  Path(__file__).with_name("toolkit.py").resolve()]
    route_run = {"schema": "toolkit-extraction-run-v1",
                 "run_id": f"qt-qm-source-tree-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                 "route_id": "cad-format-parser", "source_root": str(source_root),
                 "output_root": str(output_root), "supporting_root": str(output_root),
                 "supporting_files": [{"path": report_path.resolve().relative_to(output_root).as_posix(),
                                       "size_bytes": len(report_data),
                                       "sha256": hashlib.sha256(report_data).hexdigest()}],
                 "tools": [{"path": str(path), "sha256": sha256_file(path)} for path in tool_paths],
                 "records": records}
    run_manifest.parent.mkdir(parents=True, exist_ok=True)
    with run_manifest.open("xb") as stream:
        stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

    print(json.dumps({"source_count": report["source_count"], "complete_count": report["complete_count"],
                      "partial_count": report["partial_count"], "message_count": report["message_count"],
                      "hash_record_count": report["hash_record_count"], "run_manifest": str(run_manifest)},
                     ensure_ascii=False))
    return 0 if report["partial_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
