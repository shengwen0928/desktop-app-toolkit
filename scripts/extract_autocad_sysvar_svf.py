#!/usr/bin/env python3
"""Index AutoCAD system-variable SVF rows; Rust output is optional."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path


_ROW = re.compile(rb"(_[^ \t]+)([ \t])(.*)\Z")


def parse_source(path: Path) -> dict:
    raw = path.read_bytes()
    raw.decode("ascii", errors="strict")
    parts = raw.splitlines(keepends=True)
    records = []
    trailer = b""
    byte_offset = 0
    seen = set()
    for line_number, part in enumerate(parts, 1):
        if part.endswith(b"\r\n"):
            body, ending = part[:-2], b"\r\n"
        elif part.endswith((b"\n", b"\r")):
            body, ending = part[:-1], part[-1:]
        else:
            body, ending = part, b""
        if not body:
            if line_number != len(parts):
                raise ValueError(f"line {line_number}: empty line before end of source")
            trailer = part
            byte_offset += len(part)
            continue
        match = _ROW.fullmatch(body)
        if not match:
            raise ValueError(f"line {line_number}: expected _VARIABLE followed by a space or tab and raw value")
        token = match.group(1).decode("ascii")
        folded = token.casefold()
        if folded in seen:
            raise ValueError(f"line {line_number}: duplicate variable token {token!r}")
        seen.add(folded)
        records.append({
            "record_index": len(records),
            "line_number": line_number,
            "byte_offset": byte_offset,
            "variable_token": token,
            "separator": match.group(2).decode("ascii"),
            "raw_value": match.group(3).decode("ascii"),
            "raw_line": body.decode("ascii"),
            "line_ending": ending.decode("ascii"),
        })
        byte_offset += len(part)
    if byte_offset != len(raw):
        raise ValueError(f"line accounting consumed {byte_offset} of {len(raw)} source bytes")
    return {
        "schema": "autocad-system-variable-svf-index-v1",
        "source_name": path.name,
        "source_size_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "encoding": "ascii",
        "line_count": len(parts),
        "record_count": len(records),
        "empty_value_count": sum(not row["raw_value"] for row in records),
        "trailing_bytes": trailer.decode("ascii"),
        "records": records,
    }


def rust_source(index: dict) -> str:
    quote = lambda value: json.dumps(value, ensure_ascii=True)
    rows = "\n".join(
        "    SfvRecord { record_index: %d, line_number: %d, byte_offset: %d, variable_token: %s, separator: %s, raw_value: %s, raw_line: %s, line_ending: %s },"
        % (row["record_index"], row["line_number"], row["byte_offset"], quote(row["variable_token"]), quote(row["separator"]), quote(row["raw_value"]), quote(row["raw_line"]), quote(row["line_ending"]))
        for row in index["records"]
    )
    source_text = "".join(row["raw_line"] + row["line_ending"] for row in index["records"]) + index["trailing_bytes"]
    return (
        "// Generated from real AutoCAD SVF source. Source SHA-256: " + index["source_sha256"] + "\n"
        + "#[derive(Clone, Copy, Debug)]\npub struct SfvRecord { pub record_index: usize, pub line_number: usize, pub byte_offset: usize, pub variable_token: &'static str, pub separator: &'static str, pub raw_value: &'static str, pub raw_line: &'static str, pub line_ending: &'static str }\n"
        + "pub const SOURCE_SHA256: &str = " + quote(index["source_sha256"]) + ";\n"
        + "pub const SOURCE_SIZE_BYTES: usize = " + str(index["source_size_bytes"]) + ";\n"
        + "pub const SOURCE_TEXT: &str = " + quote(source_text) + ";\n"
        + "pub static SVF_RECORDS: &[SfvRecord] = &[\n" + rows + "\n];\n"
    )


def write_new(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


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
        if row is None or "autocad-system-variable-svf-indexer" not in row.get("available_routes", []):
            parser.error("source path is not an SVF source in the supplied coverage inventory")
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
                    "run_id": "autocad-svf-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                    "route_id": "autocad-system-variable-svf-indexer",
                    "source_root": str(source_root), "output_root": str(output.parent),
                    "tools": [{"path": str(tool_path), "sha256": hashlib.sha256(tool_path.read_bytes()).hexdigest()}],
                    "records": [{"source_relative_path": relative_source,
                                 "source_size_bytes": index["source_size_bytes"],
                                 "source_sha256": index["source_sha256"], "status": "complete",
                                 "scope": "Indexes exact SVF source lines and variable/value fields only; does not generate Rust or implement system-variable behavior.",
                                 "outputs": [{"path": output.name, "size_bytes": output.stat().st_size,
                                              "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}]}],
                    "completed_utc": completed.isoformat()}
        run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_manifest_path.read_text(encoding="utf-8")) != manifest:
            raise ValueError("run manifest readback mismatch")
        print(json.dumps({"run_manifest": str(run_manifest_path), "rust_output": False}, ensure_ascii=False))
    print(f"indexed {index['record_count']} variables from {index['line_count']} lines; source sha256 {index['source_sha256']}")
    print(f"json: {args.json_out} ({args.json_out.stat().st_size} bytes)")
    if args.rust_out is not None:
        print(f"rust: {args.rust_out} ({args.rust_out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
