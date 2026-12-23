#!/usr/bin/env python3
"""Index an AppxBlockMap.xml without treating block hashes as file hashes.

The tool preserves package member paths, compressed-block records, optional
whole-file SHA-256 values, and provenance for real package metadata. It does
not need or extract the associated package archive.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_digest(value: str, label: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"{label}: invalid base64 digest") from exc
    if len(raw) != 32:
        raise ValueError(f"{label}: expected a 32-byte SHA-256 digest")
    return raw.hex()


def parse_blockmap(source: Path) -> dict[str, Any]:
    try:
        raw = source.read_bytes()
        root = ET.fromstring(raw)
    except (OSError, ET.ParseError) as exc:
        raise ValueError(f"cannot read AppxBlockMap XML {source}: {exc}") from exc
    if local_name(root.tag) != "BlockMap":
        raise ValueError(f"{source}: XML root is not BlockMap")

    files: list[dict[str, Any]] = []
    seen: set[str] = set()
    for number, element in enumerate(root):
        if local_name(element.tag) != "File":
            continue
        name = element.attrib.get("Name", "")
        normalized = name.replace("\\", "/").casefold()
        member = PurePosixPath(name.replace("\\", "/"))
        if (not name or member.is_absolute() or ".." in member.parts
                or re.match(r"^[A-Za-z]:", name) or normalized in seen):
            raise ValueError(f"{source}: unsafe or duplicate File Name at entry {number}: {name!r}")
        seen.add(normalized)
        try:
            uncompressed_size = int(element.attrib["Size"])
            lfh_size = int(element.attrib["LfhSize"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{source}: invalid Size/LfhSize for {name!r}") from exc
        if uncompressed_size < 0 or lfh_size < 0:
            raise ValueError(f"{source}: negative Size/LfhSize for {name!r}")

        blocks = []
        whole_file_sha256 = None
        for child in element:
            kind = local_name(child.tag)
            if kind == "Block":
                try:
                    compressed_size = int(child.attrib["Size"]) if "Size" in child.attrib else None
                    digest = parse_digest(child.attrib["Hash"], f"{name} block {len(blocks)}")
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError(f"{source}: invalid block metadata for {name!r}: {exc}") from exc
                if compressed_size is not None and compressed_size < 0:
                    raise ValueError(f"{source}: negative compressed block size for {name!r}")
                blocks.append({"compressed_size": compressed_size, "sha256": digest})
            elif kind == "FileHash":
                if whole_file_sha256 is not None:
                    raise ValueError(f"{source}: duplicate FileHash for {name!r}")
                whole_file_sha256 = parse_digest(child.attrib.get("Hash", ""), f"{name} FileHash")

        files.append({
            "package_member_path": name,
            "uncompressed_bytes": uncompressed_size,
            "local_file_header_bytes": lfh_size,
            "whole_file_sha256": whole_file_sha256,
            "compressed_blocks": blocks,
        })

    return {
        "schema": "appx-blockmap-index.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source.resolve()),
        "source_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "root_attributes": root.attrib,
        "file_count": len(files),
        "whole_file_sha256_count": sum(f["whole_file_sha256"] is not None for f in files),
        "block_count": sum(len(f["compressed_blocks"]) for f in files),
        "files": files,
        "limitations": [
            "Block SHA-256 values describe compressed package blocks; they are not whole-file SHA-256 values.",
            "A missing FileHash is unknown whole-file content, not an empty file or a verified match.",
            "Indexing block metadata does not verify the associated package payload or installation history.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--blockmap", required=True, type=Path, help="path to AppxBlockMap.xml")
    parser.add_argument("--out", required=True, type=Path, help="new JSON output path")
    args = parser.parse_args()
    if args.out.exists():
        print(f"error: refusing to overwrite existing output: {args.out}", file=sys.stderr)
        return 2
    try:
        result = parse_blockmap(args.blockmap)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({k: result[k] for k in ("source_sha256", "file_count", "whole_file_sha256_count", "block_count")}, ensure_ascii=False))
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
