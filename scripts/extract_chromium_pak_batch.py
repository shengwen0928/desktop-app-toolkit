#!/usr/bin/env python3
"""Preserve real Chromium PAK sources and index every resource and alias."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from deep_cad_formats import parse_pak


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_exact(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    if path.stat().st_size != len(raw) or sha256_file(path) != hashlib.sha256(raw).hexdigest():
        raise OSError(f"exact source-copy verification failed: {path}")


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", required=True, type=Path, help="Real application source tree")
    cli.add_argument("--output-root", required=True, type=Path, help="New derived output directory")
    cli.add_argument("--manifest", required=True, type=Path, help="New run-evidence JSON outside source/output")
    args = cli.parse_args()

    source_root = args.source.resolve(strict=True)
    output_root = args.output_root.resolve(strict=False)
    manifest_path = args.manifest.resolve(strict=False)
    if not source_root.is_dir():
        cli.error("--source must be a directory")
    if output_root.exists() or output_root == source_root or source_root in output_root.parents:
        cli.error("--output-root must be a new directory outside the source tree")
    if manifest_path.exists() or manifest_path == source_root or source_root in manifest_path.parents:
        cli.error("--manifest must be a new path outside the source tree")
    if manifest_path == output_root or output_root in manifest_path.parents or manifest_path in output_root.parents:
        cli.error("--manifest must be outside the output tree")

    parser_path = Path(__file__).with_name("deep_cad_formats.py").resolve(strict=True)
    targets = sorted((path for path in source_root.rglob("*")
                      if path.is_file() and not path.is_symlink() and path.suffix.casefold() == ".pak"),
                     key=lambda path: path.relative_to(source_root).as_posix().casefold())
    if not targets:
        cli.error("no real .pak sources found")

    output_root.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    scope = ("Parses Chromium PAK v4/v5 resource and alias tables, preserves the exact complete source archive, "
             "and records every resource offset, size, and SHA-256 plus alias target. Payload bytes remain in the "
             "byte-exact archive copy rather than being emitted as hundreds of thousands of loose files. "
             "This does not establish Chromium/Qt runtime behavior or semantic use of each resource.")

    for source_path in targets:
        relative = source_path.relative_to(source_root).as_posix()
        raw = source_path.read_bytes()
        source_hash = hashlib.sha256(raw).hexdigest()
        try:
            parsed = parse_pak(source_path)
            if parsed.get("file_size_bytes") != len(raw) or parsed.get("file_sha256", "").casefold() != source_hash:
                raise ValueError("PAK parser source identity does not match the real input")
            if len(parsed.get("resource_records", [])) != parsed.get("resource_count"):
                raise ValueError("PAK parser resource count does not match its table")
            if len(parsed.get("alias_records", [])) != parsed.get("alias_count"):
                raise ValueError("PAK parser alias count does not match its table")
            source_out_rel = Path("sources") / Path(relative + ".source")
            index_out_rel = Path("indexes") / Path(relative + ".index.json")
            source_out = output_root / source_out_rel
            index_out = output_root / index_out_rel
            write_exact(source_out, raw)
            index_raw = (json.dumps(parsed, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            index_out.parent.mkdir(parents=True, exist_ok=True)
            with index_out.open("xb") as stream:
                stream.write(index_raw)
            if index_out.read_bytes() != index_raw:
                raise OSError("PAK index readback mismatch")
            outputs = []
            for path in (source_out, index_out):
                outputs.append({"path": path.resolve().relative_to(output_root).as_posix(),
                                "size_bytes": path.stat().st_size, "sha256": sha256_file(path)})
            records.append({"source_relative_path": relative, "source_size_bytes": len(raw),
                            "source_sha256": source_hash, "status": "complete", "scope": scope,
                            "resource_count": parsed["resource_count"], "alias_count": parsed["alias_count"],
                            "outputs": outputs})
        except Exception as exc:
            errors.append({"source_relative_path": relative, "error": f"{type(exc).__name__}: {exc}"})

    script_path = Path(__file__).resolve(strict=True)
    toolkit_dispatcher = script_path.with_name("toolkit.py")
    manifest = {
        "schema": "toolkit-extraction-run-v1",
        "run_id": "chromium-pak-batch-" + __import__("datetime").datetime.now(__import__("datetime").timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        "route_id": "cad-format-parser",
        "source_root": str(source_root),
        "output_root": str(output_root),
        "tools": [{"path": str(toolkit_dispatcher), "sha256": sha256_file(toolkit_dispatcher)},
                  {"path": str(script_path), "sha256": sha256_file(script_path)},
                  {"path": str(parser_path), "sha256": sha256_file(parser_path)}],
        "records": records,
        "error_count": len(errors),
        "errors": errors,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    with manifest_path.open("xb") as stream:
        stream.write(manifest_bytes)
    if manifest_path.read_bytes() != manifest_bytes:
        raise OSError("route manifest readback mismatch")
    print(json.dumps({"source_count": len(targets), "parsed_count": len(records),
                      "resource_count": sum(row.get("resource_count", 0) for row in records),
                      "alias_count": sum(row.get("alias_count", 0) for row in records),
                      "output_count": sum(len(row["outputs"]) for row in records),
                      "error_count": len(errors), "manifest": str(manifest_path)}, ensure_ascii=True))
    return 0 if not errors and len(records) == len(targets) else 1


if __name__ == "__main__":
    raise SystemExit(main())
