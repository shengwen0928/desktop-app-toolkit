#!/usr/bin/env python3
"""Preserve and index the observed encrypted Visual LISP FSL envelope."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


FSL_HEADER = re.compile(rb"^(?:\r\n|\n)?#1Y#[^\r\n]*(?:\r\n|\n|$)")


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


def index_fsl(data: bytes) -> dict[str, Any]:
    match = FSL_HEADER.match(data)
    if not match:
        raise ValueError("FSL signature/header not recognized; expected optional initial newline followed by #1Y#")
    header = match.group(0)
    if header.endswith(b"\r\n"):
        body_offset = len(header)
        line_ending = "CRLF"
    elif header.endswith(b"\n"):
        body_offset = len(header)
        line_ending = "LF"
    else:
        body_offset = len(header)
        line_ending = "NONE"
    body = data[body_offset:]
    return {
        "format": "VISUAL_LISP_FSL_ENCRYPTED_BYTECODE",
        "format_marker_observed": "#1Y#",
        "source_bytes": len(data),
        "header_bytes": len(header),
        "header_hex": header.hex().upper(),
        "header_line_ending": line_ending,
        "body_offset": body_offset,
        "body_bytes": len(body),
        "body_sha256": sha(body),
        "limitations": (
            "Exact opaque-byte preservation and envelope/header indexing only. The body is not decrypted, "
            "disassembled, translated, or executed; the observed header fields are not assigned semantics."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    if not source.is_file():
        parser.error(f"not a source file: {source}")
    if output == source or output.is_relative_to(source.parent):
        parser.error("output must be outside the source directory")
    data = source.read_bytes()
    try:
        index = index_fsl(data)
    except ValueError as exc:
        parser.error(str(exc))
    raw_path = output / (source.name + ".source")
    index_path = output / (source.name + ".index.json")
    write_exact(raw_path, data)
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source),
        "source_size_bytes": len(data),
        "source_sha256": sha(data),
        "preserved_source_path": raw_path.name,
        "preserved_source_sha256": sha(raw_path.read_bytes()),
        **index,
    }
    encoded = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_exact(index_path, encoded)
    print(json.dumps({
        "format": index["format"],
        "source_sha256": report["source_sha256"],
        "preserved_sha256": report["preserved_source_sha256"],
        "source_bytes": len(data),
        "header_bytes": index["header_bytes"],
        "body_bytes": index["body_bytes"],
        "errors": 0,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
