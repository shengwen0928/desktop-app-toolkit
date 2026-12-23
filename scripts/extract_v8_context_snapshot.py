#!/usr/bin/env python3
"""Preserve and segment a V8 14.0.365.10 context snapshot by verified offsets."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SUPPORTED_VERSION = "14.0.365.10"
POINTER_ALIGNMENT = 8
VERSION_OFFSET = 16
VERSION_SIZE = 64
READ_ONLY_OFFSET_FIELD = 80
SHARED_HEAP_OFFSET_FIELD = 84
CONTEXT_OFFSETS_FIELD = 88


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def write_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.read_bytes() == data:
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def parse_snapshot(data: bytes) -> dict[str, Any]:
    if len(data) < CONTEXT_OFFSETS_FIELD:
        raise ValueError("snapshot is shorter than the fixed V8 header")
    count, rehashability, checksum, readonly_checksum = struct.unpack_from("<4I", data, 0)
    if count == 0 or count > 4096:
        raise ValueError(f"implausible context count: {count}")
    version_raw = data[VERSION_OFFSET:VERSION_OFFSET + VERSION_SIZE]
    if len(version_raw) != VERSION_SIZE or b"\0" not in version_raw:
        raise ValueError("version field is not a NUL-terminated 64-byte field")
    version_bytes = version_raw.split(b"\0", 1)[0]
    try:
        version = version_bytes.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("V8 version field is not ASCII") from exc
    if version != SUPPORTED_VERSION:
        raise ValueError(f"unsupported V8 snapshot version {version!r}; supported: {SUPPORTED_VERSION}")
    if any(version_raw[len(version_bytes) + 1:]):
        raise ValueError("nonzero bytes follow the version-field terminator")
    if rehashability not in (0, 1):
        raise ValueError(f"unsupported rehashability value: {rehashability}")

    table_end = CONTEXT_OFFSETS_FIELD + count * 4
    if table_end > len(data):
        raise ValueError("context-offset table extends past EOF")
    readonly_offset = struct.unpack_from("<I", data, READ_ONLY_OFFSET_FIELD)[0]
    shared_heap_offset = struct.unpack_from("<I", data, SHARED_HEAP_OFFSET_FIELD)[0]
    context_offsets = list(struct.unpack_from(f"<{count}I", data, CONTEXT_OFFSETS_FIELD))
    startup_offset = align(table_end, POINTER_ALIGNMENT)
    offsets = [startup_offset, readonly_offset, shared_heap_offset, *context_offsets, len(data)]
    if any(offset < startup_offset or offset > len(data) for offset in offsets):
        raise ValueError("one or more segment offsets fall outside the payload")
    if any(left >= right for left, right in zip(offsets, offsets[1:])):
        raise ValueError("segment offsets are not strictly increasing or do not end at EOF")
    boundaries = [
        ("startup", startup_offset, readonly_offset),
        ("read_only", readonly_offset, shared_heap_offset),
        ("shared_heap", shared_heap_offset, context_offsets[0]),
    ]
    boundaries.extend(
        (f"context_{index}", start, context_offsets[index + 1] if index + 1 < count else len(data))
        for index, start in enumerate(context_offsets)
    )
    segments = [
        {"name": name, "offset": start, "end_offset": end, "size_bytes": end - start,
         "sha256": sha(data[start:end])}
        for name, start, end in boundaries
    ]
    if boundaries[0][1] != startup_offset or boundaries[-1][2] != len(data):
        raise ValueError("segment table does not cover the complete file")
    return {
        "format": "V8_CONTEXT_SNAPSHOT",
        "v8_version": version,
        "header": {
            "context_count": count,
            "rehashability": rehashability,
            "global_checksum_u32": checksum,
            "read_only_checksum_u32": readonly_checksum,
            "version_field_offset": VERSION_OFFSET,
            "version_field_size": VERSION_SIZE,
            "read_only_offset": readonly_offset,
            "shared_heap_offset": shared_heap_offset,
            "context_offsets": context_offsets,
            "startup_offset": startup_offset,
            "context_offset_table_end": table_end,
            "pointer_alignment_assumed": POINTER_ALIGNMENT,
        },
        "segments": segments,
        "limitations": (
            "Version-gated structural segmentation and exact-byte preservation only. Checksums are recorded but not recomputed; "
            "snapshot object graphs, JavaScript semantics, deserialization/runtime behavior, and application behavior are not decoded."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    if not source.is_file():
        parser.error(f"not a source file: {source}")
    if output == source or output.is_relative_to(source.parent):
        parser.error("output must be outside the source directory")
    data = source.read_bytes()
    try:
        index = parse_snapshot(data)
    except ValueError as exc:
        parser.error(str(exc))

    preserved_name = source.name + ".source"
    write_exact(output / preserved_name, data)
    for segment in index["segments"]:
        part = data[segment["offset"]:segment["end_offset"]]
        if len(part) != segment["size_bytes"] or sha(part) != segment["sha256"]:
            raise RuntimeError(f"in-memory segment verification failed: {segment['name']}")
        write_exact(output / f"segment_{segment['name']}.bin", part)
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source),
        "source_size_bytes": len(data),
        "source_sha256": sha(data),
        "preserved_source_path": preserved_name,
        "preserved_source_sha256": sha((output / preserved_name).read_bytes()),
        **index,
    }
    report_bytes = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_exact(output / "v8_snapshot_index.json", report_bytes)
    if args.run_manifest:
        if args.coverage is None:
            parser.error("--run-manifest requires --coverage")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        source_root = Path(coverage["source_root"]).resolve(strict=True)
        try:
            source_relative = source.relative_to(source_root).as_posix()
        except ValueError:
            parser.error("source must be inside coverage source_root")
        route_id = "v8-context-snapshot-segment-extractor"
        candidates = [row for row in coverage.get("files", [])
                      if str(row.get("relative_path", "")).casefold() == source_relative.casefold()
                      and route_id in row.get("available_routes", [])]
        if len(candidates) != 1:
            parser.error("source must uniquely match a V8 snapshot route candidate")
        row = candidates[0]
        if len(data) != row["size_bytes"] or sha(data).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError("source differs from coverage inventory")
        run_path = args.run_manifest.resolve(strict=False)
        output_root = output.resolve(strict=True)
        if run_path.exists() or run_path.is_relative_to(source_root) or run_path.is_relative_to(output_root):
            parser.error("--run-manifest must be new and outside source/output trees")
        output_paths = sorted((item for item in output_root.iterdir() if item.is_file()),
                              key=lambda item: item.name.casefold())
        outputs = [{"path": item.name, "size_bytes": item.stat().st_size, "sha256": sha(item.read_bytes())}
                   for item in output_paths]
        if not any(item["path"] == preserved_name and item["sha256"].casefold() == str(row["source_sha256"]).casefold()
                   for item in outputs):
            raise ValueError("exact source copy is missing or differs from coverage")
        completed = datetime.now(timezone.utc)
        tool_path = Path(__file__).resolve(strict=True)
        route = {"schema": "toolkit-extraction-run-v1",
                 "run_id": "v8-snapshot-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                 "route_id": route_id, "source_root": str(source_root),
                 "output_root": str(output_root),
                 "tools": [{"path": str(tool_path), "sha256": sha(tool_path.read_bytes())}],
                 "records": [{"source_relative_path": row["relative_path"],
                              "source_size_bytes": len(data), "source_sha256": sha(data),
                              "status": "complete",
                              "scope": "Version-gated V8 header/segment boundaries and exact raw-byte extraction only; checksums are not recomputed and no Rust/runtime behavior is generated or implemented.",
                              "outputs": outputs}], "completed_utc": completed.isoformat()}
        run_path.parent.mkdir(parents=True, exist_ok=True)
        with run_path.open("xb") as stream:
            stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_path.read_text(encoding="utf-8")) != route:
            raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({
        "format": index["format"], "v8_version": index["v8_version"],
        "source_bytes": len(data), "source_sha256": report["source_sha256"],
        "segments": len(index["segments"]),
        "preserved_source_sha256": report["preserved_source_sha256"],
        "errors": 0,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
