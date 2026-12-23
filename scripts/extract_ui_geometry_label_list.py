#!/usr/bin/env python3
"""Preserve and index real flat UI geometry/label records from text sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROW = re.compile(r"^(?P<control>[^\t\r\n]+)\t\[(?P<x>-?\d+),(?P<y>-?\d+) (?P<width>\d+)x(?P<height>\d+)\](?:\t(?P<label>.*))?$")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse(data: bytes) -> dict[str, Any]:
    bom = data.startswith(b"\xef\xbb\xbf")
    text = data.decode("utf-8-sig", errors="strict")
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    offset = 3 if bom else 0
    for line_number, line in enumerate(text.splitlines(keepends=True), start=1):
        content = line.rstrip("\r\n")
        if not content:
            offset += len(line.encode("utf-8"))
            continue
        match = ROW.fullmatch(content)
        raw = line.encode("utf-8")
        if match is None:
            errors.append({"line_number": line_number, "byte_offset": offset, "raw_line": content})
        else:
            rows.append({
                "line_number": line_number,
                "byte_offset": offset,
                "control_type": match.group("control"),
                "rect": [int(match.group("x")), int(match.group("y")), int(match.group("width")), int(match.group("height"))],
                "label": match.group("label") or "",
                "raw_line": content,
                "raw_line_sha256": sha(raw.rstrip(b"\r\n")),
            })
        offset += len(raw)
    if offset != len(data):
        raise ValueError(f"line byte accounting mismatch: indexed={offset}, source={len(data)}")
    if errors:
        raise ValueError(f"{len(errors)} non-record source lines; first={errors[0]!r}")
    return {
        "format": "FLAT_UI_GEOMETRY_LABEL_LIST",
        "encoding": "UTF-8" if not bom else "UTF-8 with BOM",
        "source_bytes": len(data),
        "source_lines": len(rows),
        "record_count": len(rows),
        "records": rows,
        "limitations": "Flat record order, control type, rectangle integers and labels only. No parent/child hierarchy, DPI mapping, visibility state, event behavior, or rendered UI equivalence is inferred.",
    }


def write_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.read_bytes() == data:
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve(strict=False)
    if not source.is_file() or output == source or output.is_relative_to(source.parent):
        parser.error("source must be a file and output must be outside its parent directory")
    data = source.read_bytes()
    if len(data) < 3 or not data.startswith(b"\xef\xbb\xbf"):
        parser.error("expected a UTF-8 BOM flat geometry list")
    parsed = parse(data)
    copy_path = output / (source.name + ".source")
    write_exact(copy_path, data)
    report = {
        "schema": "flat-ui-geometry-label-list-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source),
        "source_size_bytes": len(data),
        "source_sha256": sha(data),
        "preserved_source_path": copy_path.name,
        "preserved_source_sha256": sha(copy_path.read_bytes()),
        **parsed,
    }
    encoded = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    index_path = output / (source.name + ".geometry.json")
    write_exact(index_path, encoded)
    print(json.dumps({"source_sha256": report["source_sha256"], "preserved_sha256": report["preserved_source_sha256"], "records": parsed["record_count"], "errors": 0}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
