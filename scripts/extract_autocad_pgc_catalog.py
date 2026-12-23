#!/usr/bin/env python3
"""Index AutoCAD Express PGC records; Rust static-data output is optional."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path


_TOKEN = re.compile(r"[A-Za-z0-9_?.$*+\-]+\Z")


def parse_source(path: Path) -> dict:
    raw = path.read_bytes()
    text = raw.decode("ascii", errors="strict")
    parts = text.splitlines(keepends=True)
    records = []
    byte_offset = 0
    for line_number, part in enumerate(parts, 1):
        if part.endswith("\r\n"):
            body, ending = part[:-2], "\r\n"
        elif part.endswith(("\n", "\r")):
            body, ending = part[:-1], part[-1:]
        else:
            body, ending = part, ""
        if body.startswith("//"):
            kind, value = "comment", body[2:]
        elif body.startswith('#include "') and body.endswith('"'):
            kind, value = "include", body[len('#include "'):-1]
            if not _TOKEN.fullmatch(value):
                raise ValueError(f"line {line_number}: unsupported include target")
        elif body.startswith('"') and body.endswith('"'):
            kind, value = "quoted_symbol", body[1:-1]
            if not _TOKEN.fullmatch(value):
                raise ValueError(f"line {line_number}: unsupported quoted symbol")
        elif _TOKEN.fullmatch(body):
            kind, value = "bare_symbol", body
        else:
            raise ValueError(f"line {line_number}: unsupported PGC record syntax")
        records.append({
            "line_number": line_number,
            "byte_offset": byte_offset,
            "kind": kind,
            "value": value,
            "raw_line": body,
            "line_ending": ending,
        })
        byte_offset += len(part.encode("ascii"))
    if byte_offset != len(raw):
        raise ValueError(f"line accounting consumed {byte_offset} of {len(raw)} source bytes")
    return {
        "schema": "autocad-express-pgc-static-index-v1",
        "source_name": path.name,
        "source_size_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "encoding": "ascii",
        "record_count": len(records),
        "records": records,
    }


def rust_source(index: dict) -> str:
    quote = lambda value: json.dumps(value, ensure_ascii=True)
    records = "\n".join(
        "    PgcRecord { line_number: %d, byte_offset: %d, kind: %s, value: %s, raw_line: %s, line_ending: %s },"
        % (row["line_number"], row["byte_offset"], quote(row["kind"]), quote(row["value"]), quote(row["raw_line"]), quote(row["line_ending"]))
        for row in index["records"]
    )
    source_text = "".join(row["raw_line"] + row["line_ending"] for row in index["records"])
    return (
        "// Generated from real AutoCAD Express PGC source. Source SHA-256: " + index["source_sha256"] + "\n"
        + "#[derive(Clone, Copy, Debug)]\npub struct PgcRecord { pub line_number: usize, pub byte_offset: usize, pub kind: &'static str, pub value: &'static str, pub raw_line: &'static str, pub line_ending: &'static str }\n"
        + "pub const SOURCE_SHA256: &str = " + quote(index["source_sha256"]) + ";\n"
        + "pub const SOURCE_SIZE_BYTES: usize = " + str(index["source_size_bytes"]) + ";\n"
        + "pub const SOURCE_TEXT: &str = " + quote(source_text) + ";\n"
        + "pub static PGC_RECORDS: &[PgcRecord] = &[\n" + records + "\n];\n"
    )


def write_new(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--json-out", required=True, type=Path)
    parser.add_argument("--rust-out", type=Path,
                        help="Optional Rust static-data output; omit during phase-one extraction")
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest for JSON-only indexing")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    json_out = args.json_out.resolve(strict=False)
    run_manifest_path = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest_path is not None and args.rust_out is not None:
        parser.error("--rust-out is not allowed with --run-manifest during phase-one extraction")
    if run_manifest_path is not None:
        if args.coverage is None:
            parser.error("--coverage is required with --run-manifest")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        source_root = Path(coverage["source_root"]).resolve(strict=True)
        if json_out.is_relative_to(source_root) or run_manifest_path.is_relative_to(source_root):
            parser.error("index and run-manifest outputs must be outside source_root")
        if run_manifest_path == json_out:
            parser.error("--run-manifest must be separate from --json-out")
        relative_source = source.relative_to(source_root).as_posix()
        inventory = {str(row["relative_path"]).casefold(): row for row in coverage.get("files", [])}
        row = inventory.get(relative_source.casefold())
        if row is None or "autocad-express-pgc-static-indexer" not in row.get("available_routes", []):
            parser.error("source path is not a PGC source in the supplied coverage inventory")
    index = parse_source(source)
    if run_manifest_path is not None and (
            index["source_size_bytes"] != row["size_bytes"]
            or index["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
        raise ValueError(f"source changed since coverage inventory: {relative_source}")
    write_new(args.json_out, json.dumps(index, ensure_ascii=False, indent=2) + "\n")
    if args.rust_out is not None:
        write_new(args.rust_out, rust_source(index))
    if run_manifest_path is not None:
        output = json_out.resolve(strict=True)
        run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        completed = datetime.now(timezone.utc)
        tool_path = Path(__file__).resolve(strict=True)
        manifest = {
            "schema": "toolkit-extraction-run-v1",
            "run_id": "autocad-pgc-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
            "route_id": "autocad-express-pgc-static-indexer",
            "source_root": str(source_root),
            "output_root": str(output.parent),
            "tools": [{"path": str(tool_path), "sha256": hashlib.sha256(tool_path.read_bytes()).hexdigest()}],
            "records": [{
                "source_relative_path": relative_source,
                "source_size_bytes": index["source_size_bytes"],
                "source_sha256": index["source_sha256"],
                "status": "complete",
                "scope": "Strict PGC record index only; no Rust output is generated in this phase-one mode. Application command behavior remains unimplemented.",
                "outputs": [{"path": output.name, "size_bytes": output.stat().st_size,
                             "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}],
            }],
            "completed_utc": completed.isoformat(),
        }
        with run_manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_manifest_path.read_text(encoding="utf-8")) != manifest:
            raise ValueError("run manifest readback mismatch")
        print(json.dumps({"run_manifest": str(run_manifest_path)}, ensure_ascii=False))
    print(f"indexed {index['record_count']} lines; source sha256 {index['source_sha256']}")
    print(f"json: {args.json_out} ({args.json_out.stat().st_size} bytes)")
    if args.rust_out is not None:
        print(f"rust: {args.rust_out} ({args.rust_out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
