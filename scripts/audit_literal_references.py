#!/usr/bin/env python3
"""Search real application trees for byte-exact string literals with provenance."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CHUNK_SIZE = 1024 * 1024
ENCODINGS = ("ascii", "utf-8", "utf-16le", "utf-16be")


def build_queries(literals: list[str], encodings: list[str], ignore_case: bool) -> list[dict[str, Any]]:
    queries = []
    seen = set()
    for literal in literals:
        if not literal:
            raise ValueError("literal strings must be non-empty")
        for encoding in encodings:
            try:
                needle = literal.encode(encoding, errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(f"literal {literal!r} cannot be encoded as {encoding}") from exc
            key = (literal, encoding)
            if key in seen:
                continue
            seen.add(key)
            queries.append({
                "literal": literal,
                "encoding": encoding,
                "needle": needle,
                "comparison_needle": needle.lower() if ignore_case else needle,
                "alignment_bytes": 2 if encoding.startswith("utf-16") else 1,
                "match_count": 0,
            })
    return queries


def scan_file(path: Path, root_index: int, root: Path, queries: list[dict[str, Any]],
              ignore_case: bool, max_offsets_per_query_file: int) -> tuple[dict[str, Any] | None, int]:
    digest = hashlib.sha256()
    counts = [0] * len(queries)
    offsets: list[list[int]] = [[] for _ in queries]
    max_needle = max(len(query["needle"]) for query in queries)
    tail = b""
    consumed = 0
    byte_count = 0
    with path.open("rb") as stream:
        while True:
            block = stream.read(CHUNK_SIZE)
            if not block:
                break
            digest.update(block)
            byte_count += len(block)
            searchable = tail + block
            folded = searchable.lower() if ignore_case else searchable
            base_offset = consumed - len(tail)
            for query_index, query in enumerate(queries):
                haystack = folded
                needle = query["comparison_needle"]
                search_from = 0
                while True:
                    position = haystack.find(needle, search_from)
                    if position < 0:
                        break
                    absolute_offset = base_offset + position
                    aligned = absolute_offset % query["alignment_bytes"] == 0
                    if aligned and absolute_offset + len(needle) > consumed:
                        counts[query_index] += 1
                        if len(offsets[query_index]) < max_offsets_per_query_file:
                            offsets[query_index].append(absolute_offset)
                    search_from = position + 1
            consumed += len(block)
            tail = searchable[-(max_needle - 1):] if max_needle > 1 else b""

    matched = []
    for query_index, count in enumerate(counts):
        if not count:
            continue
        query = queries[query_index]
        query["match_count"] += count
        matched.append({
            "literal": query["literal"],
            "encoding": query["encoding"],
            "match_count": count,
            "offsets_bytes": offsets[query_index],
            "offsets_truncated": count > len(offsets[query_index]),
        })
    if not matched:
        return None, byte_count
    stat = path.stat()
    return {
        "root_index": root_index,
        "relative_path": path.relative_to(root).as_posix(),
        "size_bytes": stat.st_size,
        "sha256": digest.hexdigest(),
        "matches": matched,
    }, byte_count


def audit(roots: list[Path], output: Path, literals: list[str], encodings: list[str],
          ignore_case: bool, max_offsets_per_query_file: int, progress_every: int,
          include_extensions: list[str] | None = None) -> dict[str, Any]:
    output_resolved = output.resolve(strict=False)
    for root in roots:
        if output_resolved.is_relative_to(root):
            raise ValueError("output file must be outside every scanned root")
    queries = build_queries(literals, encodings, ignore_case)
    normalized_extensions = sorted({extension.lower() for extension in (include_extensions or [])})
    file_count = 0
    bytes_scanned = 0
    matched_files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for root_index, root in enumerate(roots):
        def on_walk_error(exc: OSError) -> None:
            errors.append({"path": str(exc.filename or root), "error": f"{type(exc).__name__}: {exc}"})

        for directory, dirs, names in os.walk(root, topdown=True, followlinks=False, onerror=on_walk_error):
            dirs[:] = sorted((name for name in dirs if not (Path(directory) / name).is_symlink()), key=str.casefold)
            for name in sorted(names, key=str.casefold):
                path = Path(directory) / name
                if normalized_extensions and path.suffix.lower() not in normalized_extensions:
                    continue
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    record, byte_count = scan_file(path, root_index, root, queries, ignore_case,
                                                   max_offsets_per_query_file)
                    file_count += 1
                    bytes_scanned += byte_count
                    if record is not None:
                        matched_files.append(record)
                except OSError as exc:
                    errors.append({"path": str(path), "error": f"{type(exc).__name__}: {exc}"})
                if progress_every and file_count and file_count % progress_every == 0:
                    print(json.dumps({"files_scanned": file_count, "bytes_scanned": bytes_scanned},
                                     separators=(",", ":")), file=sys.stderr, flush=True)

    matched_files.sort(key=lambda record: (record["root_index"], record["relative_path"].casefold()))
    query_summary = [{key: value for key, value in query.items()
                      if key not in {"needle", "comparison_needle"}}
                     for query in queries]
    return {
        "schema": "desktop-app-toolkit.literal-reference-audit.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "roots": [str(root) for root in roots],
        "output_file": str(output_resolved),
        "encodings": encodings,
        "include_extensions": normalized_extensions,
        "ignore_case_ascii_bytes": ignore_case,
        "max_offsets_per_query_file": max_offsets_per_query_file,
        "files_scanned": file_count,
        "bytes_scanned": bytes_scanned,
        "matched_files": len(matched_files),
        "queries": query_summary,
        "read_errors": errors,
        "files": matched_files,
        "interpretation_limit": (
            "This is a byte-literal search only. A match does not prove a path, call, loader, or runtime use; "
            "no match does not rule out computed, compressed, encrypted, transformed, or indirect references. "
            "Reported offsets are byte offsets. Case-insensitive matching folds ASCII A-Z bytes only."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", action="append", type=Path, required=True,
                        help="Real application or unpacked directory; repeat for multiple trees")
    parser.add_argument("--literal", action="append", required=True,
                        help="Exact string to search; repeat for multiple literals")
    parser.add_argument("--encoding", action="append", choices=ENCODINGS,
                        help=f"Literal encoding to search (default: ascii and utf-16le; choices: {', '.join(ENCODINGS)})")
    parser.add_argument("--case-sensitive", action="store_true", help="Disable ASCII byte case-folding")
    parser.add_argument("--max-offsets-per-query-file", type=int, default=128,
                        help="Maximum offsets recorded per literal/encoding/file; counts remain complete")
    parser.add_argument("--progress-every", type=int, default=5000,
                        help="Write scan progress to stderr every N files; 0 disables progress")
    parser.add_argument("--include-extension", action="append", default=[],
                        help="Restrict scanning to this case-insensitive file suffix (include the dot); repeat as needed")
    parser.add_argument("--output", type=Path, required=True, help="New JSON report outside every scanned root")
    args = parser.parse_args()
    if args.max_offsets_per_query_file < 0 or args.progress_every < 0:
        parser.error("offset limit and progress interval must be non-negative")
    if any(not extension.startswith(".") or len(extension) < 2 for extension in args.include_extension):
        parser.error("--include-extension values must be file suffixes beginning with a dot, such as .cs")
    roots = []
    for root in args.root:
        resolved = root.resolve(strict=True)
        if not resolved.is_dir():
            parser.error(f"--root must be a directory: {resolved}")
        if resolved not in roots:
            roots.append(resolved)
    output = args.output.resolve(strict=False)
    if output.exists():
        parser.error("--output must be a new path")
    encodings = args.encoding or ["ascii", "utf-16le"]
    try:
        report = audit(roots, output, args.literal, encodings, not args.case_sensitive,
                       args.max_offsets_per_query_file, args.progress_every, args.include_extension)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"output": str(output), "files_scanned": report["files_scanned"],
                      "bytes_scanned": report["bytes_scanned"], "matched_files": report["matched_files"],
                      "read_errors": len(report["read_errors"]),
                      "queries": report["queries"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
