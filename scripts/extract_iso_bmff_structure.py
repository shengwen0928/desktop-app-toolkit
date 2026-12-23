#!/usr/bin/env python3
"""Preserve and index ISO BMFF boxes in real MP4/MOV media sources."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"udta", b"mvex", b"moof", b"traf", b"mfra", b"tref", b"ipro", b"sinf", b"schi", b"ilst", b"strk"}
FULLBOX_CONTAINERS = {b"meta": 4, b"dref": 8, b"stsd": 8}
VISUAL_SAMPLE_ENTRIES = {b"avc1", b"avc2", b"avc3", b"avc4", b"hvc1", b"hev1", b"mp4v", b"encv"}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_boxes(data: bytes, start: int = 0, end: int | None = None, *, depth: int = 0, parent_type: bytes | None = None) -> list[dict[str, Any]]:
    end = len(data) if end is None else end
    if depth > 32:
        raise ValueError("box nesting exceeds 32 levels")
    boxes: list[dict[str, Any]] = []
    offset = start
    while offset < end:
        if end - offset < 8:
            raise ValueError(f"trailing {end - offset} bytes cannot form a box header at offset {offset}")
        size32, type_bytes = struct.unpack_from(">I4s", data, offset)
        header_size = 8
        if size32 == 1:
            if end - offset < 16:
                raise ValueError(f"truncated extended-size header at offset {offset}")
            size = struct.unpack_from(">Q", data, offset + 8)[0]
            header_size = 16
        elif size32 == 0:
            size = end - offset
        else:
            size = size32
        if type_bytes == b"uuid":
            header_size += 16
        if size < header_size or size > end - offset:
            raise ValueError(f"invalid {type_bytes!r} box size {size} at offset {offset} (parent end {end})")
        box_end = offset + size
        payload_start = offset + header_size
        box_type = type_bytes.decode("latin-1")
        row: dict[str, Any] = {
            "type": box_type, "offset": offset, "size": size,
            "header_size": header_size, "payload_offset": payload_start,
            "payload_size": box_end - payload_start,
            "box_sha256": sha(data[offset:box_end]),
        }
        is_container = type_bytes in CONTAINERS or type_bytes in FULLBOX_CONTAINERS or parent_type == b"ilst" or type_bytes in VISUAL_SAMPLE_ENTRIES
        child_prefix = FULLBOX_CONTAINERS.get(type_bytes, 0)
        if type_bytes in VISUAL_SAMPLE_ENTRIES:
            child_prefix = 78
        elif type_bytes in {b"mp4a", b"enca"} and payload_start + 10 <= box_end:
            audio_version = struct.unpack_from(">H", data, payload_start + 8)[0]
            child_prefix = {0: 28, 1: 44, 2: 64}.get(audio_version, 28)
            is_container = True
        child_start = payload_start + child_prefix
        if is_container:
            if child_start > box_end:
                raise ValueError(f"truncated full-box header in {box_type} at offset {offset}")
            children = parse_boxes(data, child_start, box_end, depth=depth + 1, parent_type=type_bytes)
            row["children"] = children
            if type_bytes in {b"dref", b"stsd"}:
                declared_count = struct.unpack_from(">I", data, payload_start + 4)[0]
                row["declared_child_count"] = declared_count
                if declared_count != len(children):
                    raise ValueError(f"{box_type} declares {declared_count} entries but contains {len(children)} at offset {offset}")
        boxes.append(row)
        offset = box_end
    if offset != end:
        raise ValueError(f"box traversal ended at {offset}, expected {end}")
    return boxes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve(strict=False)
    if not source.is_file():
        parser.error(f"not a media file: {source}")
    if output == source or output.is_relative_to(source.parent):
        parser.error("output directory must be outside the source directory")
    data = source.read_bytes()
    if len(data) < 12 or data[4:8] != b"ftyp":
        parser.error("missing ISO BMFF ftyp box signature")
    boxes = parse_boxes(data)
    if not boxes or boxes[0]["type"] != "ftyp":
        parser.error("ISO BMFF first box is not ftyp")
    brands = data[8:boxes[0]["offset"] + boxes[0]["size"]]
    if len(brands) < 8 or (len(brands) - 8) % 4:
        parser.error("malformed ftyp brand/version payload")
    source_copy = output / (source.name + ".source")
    copy_hash = sha(data)
    if source_copy.exists():
        if not source_copy.is_file() or sha(source_copy.read_bytes()) != copy_hash:
            parser.error(f"refusing to replace non-matching output: {source_copy}")
    else:
        source_copy.parent.mkdir(parents=True, exist_ok=True)
        with source_copy.open("xb") as stream:
            stream.write(data)
    report = {
        "schema": "iso-bmff-box-index-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source), "source_size_bytes": len(data), "source_sha256": copy_hash,
        "preserved_source_path": source_copy.name,
        "preserved_source_sha256": sha(source_copy.read_bytes()),
        "major_brand": brands[:4].decode("latin-1"),
        "minor_version_raw_hex": brands[4:8].hex(),
        "compatible_brands": [brands[i:i + 4].decode("latin-1") for i in range(8, len(brands) - 3, 4)],
        "top_level_box_count": len(boxes), "boxes": boxes,
        "limitations": "Indexes ISO BMFF box boundaries and hashes only. Codec bitstreams and application playback behavior are not decoded.",
    }
    encoded = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    index_path = output / (source.name + ".boxes.json")
    if index_path.exists():
        try:
            existing = json.loads(index_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            parser.error(f"existing index cannot be verified: {error}")
        existing.pop("generated_at_utc", None)
        comparable = dict(report)
        comparable.pop("generated_at_utc", None)
        if existing != comparable:
            parser.error(f"refusing to replace non-matching index: {index_path}")
    else:
        index_path.parent.mkdir(parents=True, exist_ok=True)
        with index_path.open("xb") as stream:
            stream.write(encoded)
    print(json.dumps({"source_sha256": copy_hash, "preserved_sha256": report["preserved_source_sha256"], "top_level_box_count": len(boxes), "bytes_covered_by_top_level_boxes": sum(item["size"] for item in boxes), "errors": 0}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
