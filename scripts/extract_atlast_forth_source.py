#!/usr/bin/env python3
"""Preserve and index real ATLAST/Forth source without claiming translation."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.read_bytes() == data:
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def index_source(data: bytes) -> dict[str, Any]:
    text = data.decode("ascii", errors="strict")
    if b"\x00" in data:
        raise ValueError("NUL byte in ATLAST source")
    lines = text.splitlines(keepends=True)
    definitions: list[dict[str, Any]] = []
    offset = 0
    open_definition: dict[str, Any] | None = None
    for line_number, line in enumerate(lines, 1):
        code = line.split("\\", 1)[0]
        for match in re.finditer(r"(?<!\S):\s+([A-Za-z0-9_*.$:+!?/-]+)", code):
            if open_definition is not None:
                raise ValueError(f"nested/unclosed definition before line {line_number}")
            open_definition = {"name": match.group(1), "start_line": line_number, "start_byte": offset + len(line[:match.start()].encode("ascii"))}
        if open_definition is not None and re.search(r";", code):
            open_definition.update({"end_line": line_number, "end_byte_exclusive": offset + len(line.encode("ascii"))})
            definitions.append(open_definition)
            open_definition = None
        offset += len(line.encode("ascii"))
    if open_definition is not None:
        raise ValueError(f"unclosed definition {open_definition['name']}")
    return {
        "format": "ATLAST_FORTH_SOURCE",
        "encoding": "ASCII",
        "source_bytes": len(data),
        "source_lines": len(lines),
        "colon_definitions": len(definitions),
        "definitions": definitions,
        "line_comment_marker": "\\ (line remainder)",
        "limitations": "Lossless source preservation and declaration indexing only. No Forth grammar, stack semantics, runtime, or Rust translation is implemented.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--coverage", type=Path)
    parser.add_argument("--run-manifest", type=Path)
    args = parser.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    if not source.is_file():
        parser.error(f"not a source file: {source}")
    if output == source or output.is_relative_to(source.parent):
        parser.error("output must be outside the source directory")
    data = source.read_bytes()
    signature_text = data.upper()
    if not data.startswith(b"\\") or b"DXF:TRANSLATE" not in signature_text or b"AC1009" not in signature_text:
        parser.error("source does not match the observed ATLAST/Forth DXF rule signature")
    index = index_source(data)
    raw_path = output / (source.name + ".source")
    index_path = output / (source.name + ".index.json")
    write_exact(raw_path, data)
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source), "source_size_bytes": len(data), "source_sha256": sha(data),
        "preserved_source_path": raw_path.name, "preserved_source_sha256": sha(raw_path.read_bytes()),
        **index,
    }
    encoded = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_exact(index_path, encoded)
    if args.run_manifest:
        if args.coverage is None:
            parser.error("--run-manifest requires --coverage")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        source_root = Path(coverage["source_root"]).resolve(strict=True)
        if source.parent.resolve(strict=True) != source_root:
            parser.error("source must be a direct member of coverage source_root")
        route_id = "atlast-forth-source-indexer"
        rows = [row for row in coverage.get("files", [])
                if str(row.get("relative_path", "")).casefold() == source.name.casefold()
                and route_id in row.get("available_routes", [])]
        if len(rows) != 1:
            parser.error("source must uniquely match an ATLAST/Forth coverage candidate")
        row = rows[0]
        if len(data) != row["size_bytes"] or sha(data).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError("source differs from coverage inventory")
        run_path = args.run_manifest.resolve(strict=False)
        output_root = output.resolve(strict=True)
        if run_path.exists() or run_path.is_relative_to(source_root) or run_path.is_relative_to(output_root):
            parser.error("--run-manifest must be new and outside source/output trees")
        outputs = []
        for item in (raw_path, index_path):
            outputs.append({"path": item.relative_to(output_root).as_posix(),
                            "size_bytes": item.stat().st_size, "sha256": sha(item.read_bytes())})
        completed = datetime.now(timezone.utc)
        tool_path = Path(__file__).resolve(strict=True)
        route = {"schema": "toolkit-extraction-run-v1",
                 "run_id": "atlast-forth-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                 "route_id": route_id, "source_root": str(source_root),
                 "output_root": str(output_root),
                 "tools": [{"path": str(tool_path), "sha256": sha(tool_path.read_bytes())}],
                 "records": [{"source_relative_path": row["relative_path"],
                              "source_size_bytes": len(data), "source_sha256": sha(data),
                              "status": "complete",
                              "scope": "Preserves ATLAST/Forth source bytes and indexes observed colon-definition boundaries only; does not implement Forth semantics/runtime or translate to Rust.",
                              "outputs": outputs}], "completed_utc": completed.isoformat()}
        run_path.parent.mkdir(parents=True, exist_ok=True)
        with run_path.open("xb") as stream:
            stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_path.read_text(encoding="utf-8")) != route:
            raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"source_sha256": report["source_sha256"], "preserved_sha256": report["preserved_source_sha256"], "colon_definitions": index["colon_definitions"], "source_lines": index["source_lines"], "errors": 0}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
