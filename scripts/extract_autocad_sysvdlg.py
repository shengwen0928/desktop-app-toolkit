#!/usr/bin/env python3
"""Index AutoCAD Express sysvdlg.dat records; Rust output is optional."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def parse_source(path: Path) -> dict:
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="strict")
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if len(lines) % 2:
        raise ValueError(f"expected alternating header/description lines, got {len(lines)} lines")

    records = []
    seen_names = set()
    for offset in range(0, len(lines), 2):
        header, description = lines[offset], lines[offset + 1]
        if not header.startswith(("!", "#")):
            raise ValueError(f"line {offset + 1}: expected ! or # record marker")
        fields = header.split("|")
        if len(fields) != 4 or not fields[0][1:]:
            raise ValueError(f"line {offset + 1}: expected marker/name plus three pipe-delimited fields")
        if fields[0] in seen_names:
            raise ValueError(f"line {offset + 1}: duplicate record name {fields[0]!r}")
        seen_names.add(fields[0])
        records.append({
            "record_index": len(records),
            "source_line": offset + 1,
            "marker": fields[0][0],
            "name": fields[0][1:],
            "raw_header": header,
            "data_type": fields[1],
            "storage": fields[2],
            "default_value": fields[3],
            "description": description,
        })

    return {
        "schema": "autocad-sysvdlg-source-index-v1",
        "source_name": path.name,
        "source_size_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "encoding": "utf-8",
        "record_count": len(records),
        "records": records,
    }


def rust_source(index: dict) -> str:
    # This current source is ASCII. Reject other encodings until their Rust escaping
    # and source preservation are backed by real-source evidence.
    values = [index["source_name"]]
    for row in index["records"]:
        values.extend(row[key] for key in ("marker", "name", "raw_header", "data_type", "storage", "default_value", "description"))
    if any(not value.isascii() for value in values):
        raise ValueError("non-ASCII source content is not yet supported by this Rust emitter")

    quote = lambda value: json.dumps(value, ensure_ascii=True)
    rows = []
    for row in index["records"]:
        fields = ("record_index", "source_line", "marker", "name", "raw_header", "data_type", "storage", "default_value", "description")
        rows.append("    SysvarRecord { " + ", ".join(f"{field}: {quote(row[field])}" if isinstance(row[field], str) else f"{field}: {row[field]}" for field in fields) + " },")
    return (
        "// Generated from the real AutoCAD sysvdlg.dat source. Source SHA-256: "
        + index["source_sha256"]
        + "\n#[derive(Clone, Copy, Debug)]\n"
        + "pub struct SysvarRecord { pub record_index: usize, pub source_line: usize, pub marker: &'static str, pub name: &'static str, pub raw_header: &'static str, pub data_type: &'static str, pub storage: &'static str, pub default_value: &'static str, pub description: &'static str }\n"
        + "pub const SOURCE_SHA256: &str = " + quote(index["source_sha256"]) + ";\n"
        + "pub const SOURCE_SIZE_BYTES: usize = " + str(index["source_size_bytes"]) + ";\n"
        + "pub static SYSVAR_RECORDS: &[SysvarRecord] = &[\n"
        + "\n".join(rows)
        + "\n];\n"
    )


def write_new(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(contents)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--json-out", required=True, type=Path)
    parser.add_argument("--rust-out", type=Path, help="Optional Rust output; omit in phase one")
    parser.add_argument("--coverage", type=Path, help="Required with --run-manifest")
    parser.add_argument("--run-manifest", type=Path, help="Optional standard route-run evidence manifest")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    json_out = args.json_out.resolve(strict=False)
    run_manifest_path = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    row = None
    source_root = None
    if run_manifest_path is not None:
        if args.rust_out is not None or args.coverage is None:
            parser.error("phase-one --run-manifest requires --coverage and forbids --rust-out")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        source_root = Path(coverage["source_root"]).resolve(strict=True)
        if json_out.is_relative_to(source_root) or run_manifest_path.is_relative_to(source_root):
            parser.error("outputs must be outside source_root")
        if run_manifest_path == json_out:
            parser.error("--run-manifest must be separate from --json-out")
        relative_source = source.relative_to(source_root).as_posix()
        row = next((item for item in coverage.get("files", [])
                    if str(item["relative_path"]).casefold() == relative_source.casefold()), None)
        if row is None or "autocad-sysvar-catalog-parser" not in row.get("available_routes", []):
            parser.error("source path is not sysvdlg.dat in the supplied coverage inventory")
    index = parse_source(source)
    if row is not None and (index["source_size_bytes"] != row["size_bytes"]
                            or index["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
        raise ValueError("source changed since coverage inventory")
    write_new(args.json_out, json.dumps(index, ensure_ascii=False, indent=2) + "\n")
    if args.rust_out is not None:
        write_new(args.rust_out, rust_source(index))
    if run_manifest_path is not None and source_root is not None:
        output = json_out.resolve(strict=True)
        completed = datetime.now(timezone.utc)
        tool_path = Path(__file__).resolve(strict=True)
        manifest = {"schema": "toolkit-extraction-run-v1",
                    "run_id": "autocad-sysvdlg-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                    "route_id": "autocad-sysvar-catalog-parser",
                    "source_root": str(source_root), "output_root": str(output.parent),
                    "tools": [{"path": str(tool_path), "sha256": hashlib.sha256(tool_path.read_bytes()).hexdigest()}],
                    "records": [{"source_relative_path": relative_source,
                                 "source_size_bytes": index["source_size_bytes"],
                                 "source_sha256": index["source_sha256"], "status": "complete",
                                 "scope": "Indexes actual sysvdlg.dat records only; does not generate Rust or implement system-variable behavior.",
                                 "outputs": [{"path": output.name, "size_bytes": output.stat().st_size,
                                              "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}]}],
                    "completed_utc": completed.isoformat()}
        run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_manifest_path.read_text(encoding="utf-8")) != manifest:
            raise ValueError("run manifest readback mismatch")
        print(json.dumps({"run_manifest": str(run_manifest_path), "rust_output": False}, ensure_ascii=False))
    print(f"indexed {index['record_count']} records; source sha256 {index['source_sha256']}")
    print(f"json: {args.json_out} ({args.json_out.stat().st_size} bytes)")
    if args.rust_out is not None:
        print(f"rust: {args.rust_out} ({args.rust_out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
