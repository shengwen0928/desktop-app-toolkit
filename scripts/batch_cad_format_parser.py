#!/usr/bin/env python3
"""Batch-index real CAD format sources from an extraction-route coverage report.

The route records parser output and byte provenance. A partial parser result is
deliberately reported as partial; this tool does not claim runtime semantics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from deep_cad_formats import parse_fas, parse_shx


EXTENSION_SCOPES = {
    ".shx": "SHX parser inventories documented shape-directory records only; opcode, glyph rendering, and runtime loading are unresolved.",
    ".fas": "FAS parser records the observed header and unverified printable ASCII token candidates; tokens are not established as symbols, and compiled AutoLISP control flow or runtime behavior is not decompiled.",
}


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
    parser.add_argument("--extension", choices=sorted(EXTENSION_SCOPES), default=".shx",
                        help="Source extension supported by this batch route: .shx or .fas")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory outside source root")
    parser.add_argument("--run-manifest", required=True, type=Path,
                        help="New toolkit-extraction-run-v1 manifest path outside source root")
    args = parser.parse_args()

    coverage_path = args.coverage.resolve(strict=True)
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("coverage must use extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    output_root = args.out_dir.resolve(strict=False)
    run_manifest_path = args.run_manifest.resolve(strict=False)
    if output_root.exists() or output_root.is_relative_to(source_root):
        parser.error("--out-dir must be a new directory outside the source tree")
    if run_manifest_path.exists() or run_manifest_path.is_relative_to(source_root):
        parser.error("--run-manifest must be a new file outside the source tree")
    if run_manifest_path.is_relative_to(output_root):
        parser.error("--run-manifest must be outside --out-dir")

    extension = args.extension.casefold()
    rows = [row for row in coverage.get("files", [])
            if str(row.get("extension", "")).casefold() == extension
            and "cad-format-parser" in row.get("available_routes", [])]
    if not rows:
        parser.error(f"coverage contains no {extension} sources with cad-format-parser route")

    output_root.mkdir(parents=True)
    records = []
    indexed = opaque = parser_rejected = failed = 0
    source_rows = {str(row["relative_path"]).casefold(): row for row in rows}
    for relative, inventory in sorted(source_rows.items()):
        source_relative = str(inventory["relative_path"])
        source_path = source_root.joinpath(*PurePosixPath(source_relative).parts).resolve(strict=True)
        source_path.relative_to(source_root)
        source_hash = sha256(source_path)
        source_size = source_path.stat().st_size
        if source_hash.casefold() != str(inventory["source_sha256"]).casefold() or source_size != inventory["size_bytes"]:
            raise ValueError(f"source changed since coverage inventory: {source_relative}")

        output_relative = PurePosixPath(source_relative).with_suffix(PurePosixPath(source_relative).suffix + ".json")
        output_path = output_root.joinpath(*output_relative.parts)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        status = "partial"
        detail = EXTENSION_SCOPES[extension]
        try:
            parsed = parse_shx(source_path) if extension == ".shx" else parse_fas(source_path)
            parsed["source_relative_path"] = source_relative
            parsed["parser_scope_note"] = detail
            payload = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            with output_path.open("xb") as stream:
                stream.write(payload)
            if extension == ".fas" or parsed.get("directory_status") == "indexed":
                indexed += 1
            else:
                opaque += 1
            output_fact = {"path": output_relative.as_posix(), "size_bytes": len(payload),
                           "sha256": hashlib.sha256(payload).hexdigest()}
        except Exception as exc:
            parser_rejected_this_file = isinstance(exc, ValueError)
            if parser_rejected_this_file:
                parser_rejected += 1
            else:
                failed += 1
            error_relative = output_relative.with_suffix(".error.json")
            error_path = output_root.joinpath(*error_relative.parts)
            error_path.parent.mkdir(parents=True, exist_ok=True)
            payload = (json.dumps({"source_relative_path": source_relative,
                                   "error_type": type(exc).__name__, "error": str(exc)},
                                  ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            with error_path.open("xb") as stream:
                stream.write(payload)
            output_fact = {"path": error_relative.as_posix(), "size_bytes": len(payload),
                           "sha256": hashlib.sha256(payload).hexdigest()}
            status = "partial" if parser_rejected_this_file else "failed"
            detail = (f"Parser rejected this real source layout; its format and validity are not inferred: {type(exc).__name__}: {exc}"
                      if parser_rejected_this_file else f"Parser failed: {type(exc).__name__}: {exc}")
        records.append({"source_relative_path": source_relative, "source_size_bytes": source_size,
                        "source_sha256": source_hash, "status": status, "scope": detail,
                        "outputs": [output_fact]})

    parser_tool = Path(__file__).with_name("deep_cad_formats.py").resolve(strict=True)
    run_time = datetime.now(timezone.utc)
    run_manifest = {
        "schema": "toolkit-extraction-run-v1",
        "run_id": "cad-format-batch-" + run_time.strftime("%Y%m%dT%H%M%S%fZ"),
        "route_id": "cad-format-parser",
        "source_root": str(source_root),
        "output_root": str(output_root.resolve(strict=True)),
        "tools": [{"path": str(Path(__file__).resolve(strict=True)), "sha256": sha256(Path(__file__).resolve(strict=True))},
                  {"path": str(parser_tool), "sha256": sha256(parser_tool)}],
        "records": records,
        "completed_utc": run_time.isoformat(),
    }
    run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with run_manifest_path.open("xb") as stream:
        stream.write((json.dumps(run_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if json.loads(run_manifest_path.read_text(encoding="utf-8")) != run_manifest:
        raise ValueError("run manifest readback mismatch")
    print(json.dumps({"sources": len(records), "indexed": indexed, "opaque_partial": opaque,
                      "parser_rejected_partial": parser_rejected, "failed": failed,
                      "output_root": str(output_root),
                      "run_manifest": str(run_manifest_path)}, ensure_ascii=False, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
