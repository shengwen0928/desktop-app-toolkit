#!/usr/bin/env python3
"""Build a hash-addressed, read-only inventory of opaque binary assets."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def entropy(data: bytes) -> float | None:
    if not data:
        return None
    counts = Counter(data)
    length = len(data)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 6)


def printable_runs(data: bytes, minimum: int) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    start = None
    for index, byte in enumerate(data + b"\0"):
        if 0x20 <= byte <= 0x7E:
            if start is None:
                start = index
        elif start is not None:
            if index - start >= minimum:
                runs.append({"offset": start, "text": data[start:index].decode("ascii")})
            start = None
    return runs


def single_byte_xor_probe(data: bytes) -> dict[str, Any] | None:
    """Rank one-byte XOR views by printable-byte yield; this is not decoding."""
    if not data:
        return None
    counts = Counter(data)
    printable_values = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}
    best_count = -1
    best_keys: list[int] = []
    best_previews: dict[int, str] = {}
    for key in range(256):
        printable_count = sum(count for byte, count in counts.items() if (byte ^ key) in printable_values)
        if printable_count > best_count:
            best_count = printable_count
            best_keys = [key]
            transformed_prefix = bytes(byte ^ key for byte in data[:96])
            best_previews = {key: transformed_prefix.decode("ascii", errors="replace")}
        elif printable_count == best_count:
            best_keys.append(key)
            if len(best_previews) < 8:
                transformed_prefix = bytes(byte ^ key for byte in data[:96])
                best_previews[key] = transformed_prefix.decode("ascii", errors="replace")
    return {
        "best_printable_byte_ratio": round(best_count / len(data), 6),
        "best_key_count": len(best_keys),
        "best_keys_hex_first_16": [f"0x{key:02x}" for key in best_keys[:16]],
        "best_key_list_truncated": len(best_keys) > 16,
        "first_key_preview": best_previews[best_keys[0]],
        "interpretation_limit": "A high printable-byte ratio is only a one-byte XOR hypothesis. It does not identify a key, encoding, file format, plaintext, or successful decode.",
    }


def audit(source: Path, output: Path, extensions: set[str], include_no_extension: bool,
          only_no_extension: bool,
          prefix_bytes: int, min_string: int, probe_single_byte_xor: bool) -> dict[str, Any]:
    output_resolved = output.resolve(strict=False)
    if output_resolved.is_relative_to(source):
        raise ValueError("output file must be outside the source tree")
    def selected(path: Path) -> bool:
        if only_no_extension:
            return not path.suffix
        if path.suffix:
            return not extensions or path.suffix.casefold() in extensions
        return include_no_extension or not extensions

    paths = sorted(
        (path for path in source.rglob("*") if path.is_file() and not path.is_symlink() and selected(path)),
        key=lambda path: path.relative_to(source).as_posix().casefold(),
    )
    records: list[dict[str, Any]] = []
    prefix_groups: dict[str, list[str]] = defaultdict(list)
    hash_groups: dict[str, list[str]] = defaultdict(list)
    for path in paths:
        data = path.read_bytes()
        relative = path.relative_to(source).as_posix()
        prefix = data[:prefix_bytes]
        digest = sha256(data)
        prefix_groups[prefix.hex()].append(relative)
        hash_groups[digest].append(relative)
        record = {
            "relative_path": relative,
            "size_bytes": len(data),
            "sha256": digest,
            "prefix_hex": prefix.hex(),
            "prefix_ascii": prefix.decode("latin1"),
            "entropy_bits_per_byte": entropy(data),
            "printable_ascii_runs": printable_runs(data, min_string),
        }
        if probe_single_byte_xor:
            record["single_byte_xor_probe"] = single_byte_xor_probe(data)
        records.append(record)
    shared_prefixes = [
        {"prefix_hex": prefix, "file_count": len(members), "members": members}
        for prefix, members in sorted(prefix_groups.items()) if len(members) > 1
    ]
    duplicates = [
        {"sha256": digest, "file_count": len(members), "members": members}
        for digest, members in sorted(hash_groups.items()) if len(members) > 1
    ]
    return {
        "schema": "desktop-app-toolkit.opaque-asset-family-audit.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "output_file": str(output_resolved),
        "extensions": sorted(extensions),
        "include_no_extension": include_no_extension,
        "only_no_extension": only_no_extension,
        "prefix_bytes": prefix_bytes,
        "minimum_printable_run": min_string,
        "single_byte_xor_probe_enabled": probe_single_byte_xor,
        "files_scanned": len(records),
        "shared_prefix_groups": shared_prefixes,
        "exact_duplicate_groups": duplicates,
        "files": records,
        "interpretation_limit": "This is static triage evidence only. Prefix similarity, printable strings, entropy, and optional one-byte XOR printable-yield ranking do not establish file format, field meaning, successful decoding, application use, or semantic equivalence.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Real application artifact directory")
    parser.add_argument("--output", type=Path, required=True, help="New JSON report path outside source")
    parser.add_argument("--extensions", default="", help="Optional comma-separated suffix allowlist, e.g. .dct,.bin")
    parser.add_argument("--no-extension", action="store_true", help="Include extensionless files alongside any suffix allowlist")
    parser.add_argument("--only-no-extension", action="store_true", help="Select only extensionless files; cannot be combined with --extensions")
    parser.add_argument("--prefix-bytes", type=int, default=16, help="Number of leading bytes grouped as a signature")
    parser.add_argument("--min-string", type=int, default=5, help="Minimum printable ASCII run length")
    parser.add_argument("--probe-single-byte-xor", action="store_true",
                        help="Rank one-byte XOR views by printable yield; heuristic only, does not decode files")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if not source.is_dir():
        parser.error("--source must be a directory")
    if args.prefix_bytes < 1 or args.prefix_bytes > 256 or args.min_string < 1:
        parser.error("--prefix-bytes must be 1..256 and --min-string must be positive")
    output = args.output.resolve(strict=False)
    if output.exists() or output.is_relative_to(source):
        parser.error("--output must be a new path outside source")
    extensions = {value.strip().casefold() if value.strip().startswith(".") else "." + value.strip().casefold()
                  for value in args.extensions.split(",") if value.strip()}
    if args.only_no_extension and extensions:
        parser.error("--only-no-extension cannot be combined with --extensions")
    report = audit(source, output, extensions, args.no_extension, args.only_no_extension,
                   args.prefix_bytes, args.min_string, args.probe_single_byte_xor)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"output": str(output), "files_scanned": report["files_scanned"],
                      "shared_prefix_group_count": len(report["shared_prefix_groups"]),
                      "exact_duplicate_group_count": len(report["exact_duplicate_groups"])}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
