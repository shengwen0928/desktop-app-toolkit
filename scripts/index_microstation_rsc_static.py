#!/usr/bin/env python3
"""Index signatures and printable ASCII runs in real MicroStation RSC files.

This is a static evidence index, not an RSC resource decoder. It never modifies
the source and deliberately leaves resource-directory and payload semantics
uninterpreted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SIGNATURES = (
    (b"MicroStation Resource File - Version 5.0", "MICROSTATION_RSC_V5"),
    (b"MicroStation Symbology Resources\x1a", "MICROSTATION_RSC_SYMBOLOGY"),
)
ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
MAX_SIGNATURE_LENGTH = max(len(signature) for signature, _ in SIGNATURES)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def index_file(path: Path, source_root: Path) -> dict[str, Any]:
    data = path.read_bytes()
    signature = next(((raw, name) for raw, name in SIGNATURES if data.startswith(raw)), None)
    signature_bytes, signature_name = signature if signature is not None else (None, "UNRECOGNIZED_PREFIX")
    try:
        relative = path.relative_to(source_root).as_posix()
    except ValueError as exc:
        raise ValueError(f"source is outside --source: {path}") from exc
    return {
        "relative_path": relative,
        "source_sha256": sha256(data),
        "source_size_bytes": len(data),
        "format_signature": signature_name,
        "recognized_signature": signature is not None,
        "signature_bytes_hex": signature_bytes.hex() if signature_bytes is not None else None,
        "first_128_bytes_hex": data[:128].hex(),
        "printable_ascii_runs_min_length_4": [
            {"offset": match.start(), "length": len(match.group()), "text": match.group().decode("ascii")}
            for match in ASCII_RUN.finditer(data)
        ],
        "scope": "Signature, first 128 raw bytes, and printable ASCII runs >= 4 bytes; resource table and payload semantics are not decoded.",
    }


def index_source(source: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    if not source.is_dir():
        raise ValueError(f"--source is not a directory: {source}")
    files = []
    for path in sorted(source.rglob("*"), key=lambda item: item.relative_to(source).as_posix().casefold()):
        if not path.is_file():
            continue
        if path.suffix.casefold() == ".rsc":
            files.append(index_file(path, source))
            continue
        try:
            with path.open("rb") as stream:
                prefix = stream.read(MAX_SIGNATURE_LENGTH)
        except OSError:
            continue
        if any(prefix.startswith(signature) for signature, _ in SIGNATURES):
            files.append(index_file(path, source))
    return {
        "schema": "microstation-rsc-static-index-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source),
        "scope_limit": "Every .rsc path plus every file with a known RSC signature is indexed; an unknown .rsc prefix is not thereby proven not to be RSC.",
        "file_count": len(files),
        "recognized_signature_count": sum(item["recognized_signature"] for item in files),
        "files": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Root containing real .rsc source files")
    parser.add_argument("--output", type=Path, required=True, help="New JSON evidence-index path")
    args = parser.parse_args()
    result = index_source(args.source)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Indexed {result['file_count']} RSC files ({result['recognized_signature_count']} recognized prefixes) to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
