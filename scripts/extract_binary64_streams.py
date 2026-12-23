#!/usr/bin/env python3
"""Preserve and index real binary64 streams without assigning domain semantics."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class Binary64StreamError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_stream(raw: bytes, byte_order: str = "little") -> dict[str, Any]:
    if not raw or len(raw) % 8:
        raise Binary64StreamError("input must be non-empty and aligned to 8-byte binary64 words")
    prefix = "<" if byte_order == "little" else ">"
    values: list[dict[str, Any]] = []
    for index, (value,) in enumerate(struct.iter_unpack(prefix + "d", raw)):
        offset = index * 8
        if not math.isfinite(value):
            raise Binary64StreamError(f"non-finite binary64 value at byte offset {offset}")
        bits = raw[offset:offset + 8]
        values.append({"index": index, "byte_offset": offset, "ieee754_hex": bits.hex(), "value": value})
    return {"schema": "binary64-stream-index-v1", "byte_order": byte_order, "word_count": len(values),
            "source_size_bytes": len(raw), "source_sha256": sha256(raw), "values": values,
            "limitations": ["Values are decoded as IEEE-754 binary64 words and retain their exact bits.",
                            "Record boundaries, coordinate axis meaning, headers, sentinels, and application semantics are not inferred."]}


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path, extensions: list[str], byte_order: str) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise Binary64StreamError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise Binary64StreamError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise Binary64StreamError("output paths must be outside source tree")
    suffixes = {value.casefold() if value.startswith(".") else "." + value.casefold() for value in extensions}
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.casefold() in suffixes),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise Binary64StreamError("no files with requested extensions were found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = parse_stream(raw, byte_order)
            index["source_relative_path"] = relative.as_posix()
            index_bytes = (json.dumps(index, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
            base = out_dir / relative
            source_output = base.with_suffix(base.suffix + ".source")
            index_output = base.with_suffix(base.suffix + ".binary64.json")
            write_new(source_output, raw)
            write_new(index_output, index_bytes)
            decoded = json.loads(index_output.read_text(encoding="utf-8"))
            roundtrip = b"".join(bytes.fromhex(item["ieee754_hex"]) for item in decoded["values"])
            if source_output.read_bytes() != raw or roundtrip != raw or decoded != index:
                raise Binary64StreamError("source/index/IEEE-754 byte roundtrip mismatch")
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "word_count": index["word_count"],
                          "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_output), "kind": "binary64_bit_exact_index", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})
    manifest = {"schema": "binary64-stream-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "extensions": sorted(suffixes),
                "candidate_count": len(candidates), "parsed_count": len(files),
                "output_file_count": sum(len(item["outputs"]) for item in files),
                "word_count": sum(item["word_count"] for item in files), "error_count": len(errors),
                "errors": errors, "files": files}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise Binary64StreamError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--extensions", nargs="+", required=True, help="File extensions to scan")
    parser.add_argument("--byte-order", choices=("little", "big"), default="little")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest, args.extensions, args.byte_order)
    keys = ("candidate_count", "parsed_count", "output_file_count", "word_count", "error_count")
    print(json.dumps({key: report[key] for key in keys}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
