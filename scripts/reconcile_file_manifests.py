#!/usr/bin/env python3
"""Reconcile two JSON file inventories against the bytes currently installed on disk.

This is a read-only evidence tool. It hashes real installed files and does not
execute, rewrite, or repair any input or target file.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def parse_filter(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("filter must use FIELD=VALUE")
    key, expected = value.split("=", 1)
    if not key:
        raise argparse.ArgumentTypeError("filter field cannot be empty")
    return key, expected


def normalize_path(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("path field must be a non-empty string")
    return value.replace("\\", "/").casefold()


def read_rows(path: Path, rows_key: str, filters: list[tuple[str, str]], path_key: str) -> dict[str, dict[str, Any]]:
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read JSON manifest {path}: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get(rows_key), list):
        raise ValueError(f"{path}: expected an object with array field {rows_key!r}")

    indexed: dict[str, dict[str, Any]] = {}
    for number, row in enumerate(document[rows_key]):
        if not isinstance(row, dict):
            raise ValueError(f"{path}: {rows_key}[{number}] is not an object")
        if any(str(row.get(key)) != expected for key, expected in filters):
            continue
        try:
            key = normalize_path(row.get(path_key))
        except ValueError as exc:
            raise ValueError(f"{path}: {rows_key}[{number}]: {exc}") from exc
        if key in indexed:
            raise ValueError(f"{path}: duplicate normalized path {row.get(path_key)!r}")
        indexed[key] = row
    return indexed


def validate_source(row: dict[str, Any], size_key: str, sha_key: str, label: str) -> tuple[int, str]:
    try:
        size = int(row[size_key])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{label}: invalid or missing size field {size_key!r}") from exc
    sha = row.get(sha_key)
    if size < 0 or not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        raise ValueError(f"{label}: invalid size/SHA-256 fields")
    return size, sha.lower()


def hash_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def source_status(source_size: int, source_sha: str, actual_size: int, actual_sha: str) -> str:
    if source_size != actual_size:
        return "SIZE_MISMATCH"
    return "EXACT" if source_sha == actual_sha else "HASH_MISMATCH"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--left", type=Path, required=True, help="baseline JSON inventory")
    parser.add_argument("--right", type=Path, required=True, help="updated JSON inventory")
    parser.add_argument("--out", type=Path, required=True, help="output reconciliation JSON")
    parser.add_argument("--rows-key", default="files", help="array field in both manifests (default: files)")
    parser.add_argument("--path-key", default="package_relative_path", help="path field used to join rows")
    parser.add_argument("--size-key", default="package_bytes", help="source byte-count field")
    parser.add_argument("--sha256-key", default="package_sha256", help="source SHA-256 field")
    parser.add_argument("--installed-path-key", default="installed_path", help="installed target path in right rows")
    parser.add_argument("--left-filter", action="append", type=parse_filter, default=[], metavar="FIELD=VALUE")
    parser.add_argument("--right-filter", action="append", type=parse_filter, default=[], metavar="FIELD=VALUE")
    parser.add_argument("--path-prefix", default="", help="optional prefix applied to joined paths")
    args = parser.parse_args()

    try:
        left = read_rows(args.left, args.rows_key, args.left_filter, args.path_key)
        right = read_rows(args.right, args.rows_key, args.right_filter, args.path_key)
        prefix = args.path_prefix.replace("\\", "/").casefold()
        if prefix:
            left = {key: row for key, row in left.items() if key.startswith(prefix)}
            right = {key: row for key, row in right.items() if key.startswith(prefix)}

        keys = sorted(set(left) | set(right))
        transitions: collections.Counter[str] = collections.Counter()
        status_counts: collections.Counter[str] = collections.Counter()
        records: list[dict[str, Any]] = []
        for key in keys:
            old, new = left.get(key), right.get(key)
            row: dict[str, Any] = {
                "path_key": key,
                "left_present": old is not None,
                "right_present": new is not None,
            }
            if old is not None:
                old_size, old_sha = validate_source(old, args.size_key, args.sha256_key, f"left {old.get(args.path_key)!r}")
                row["left"] = {"path": old[args.path_key], "bytes": old_size, "sha256": old_sha}
            if new is not None:
                new_size, new_sha = validate_source(new, args.size_key, args.sha256_key, f"right {new.get(args.path_key)!r}")
                installed_value = new.get(args.installed_path_key)
                row["right"] = {"path": new[args.path_key], "bytes": new_size, "sha256": new_sha}
                if not isinstance(installed_value, str) or not installed_value:
                    raise ValueError(f"right {new.get(args.path_key)!r}: missing installed path field {args.installed_path_key!r}")
                installed_path = Path(installed_value)
                row["installed_path"] = str(installed_path)
                if installed_path.is_file():
                    actual_size, actual_sha = hash_file(installed_path)
                    row["installed"] = {"bytes": actual_size, "sha256": actual_sha}
                    right_status = source_status(new_size, new_sha, actual_size, actual_sha)
                    row["right_status"] = right_status
                    status_counts[right_status] += 1
                    if old is not None:
                        old_size, old_sha = validate_source(old, args.size_key, args.sha256_key, f"left {old.get(args.path_key)!r}")
                        left_status = source_status(old_size, old_sha, actual_size, actual_sha)
                        row["left_status"] = left_status
                        transitions[f"{left_status}->{right_status}"] += 1
                else:
                    row["installed"] = None
                    row["right_status"] = "MISSING_INSTALLED"
                    status_counts["MISSING_INSTALLED"] += 1
                    if old is not None:
                        row["left_status"] = "NOT_COMPARED"
                        transitions["NOT_COMPARED->MISSING_INSTALLED"] += 1
            elif old is not None:
                row["left_status"] = "NO_RIGHT_ROW"
                transitions["PRESENT->NO_RIGHT_ROW"] += 1
            records.append(row)

        output = {
            "schema": "desktop-app-file-manifest-reconciliation.v1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "left_manifest": str(args.left.resolve()),
            "left_manifest_sha256": hashlib.sha256(args.left.read_bytes()).hexdigest(),
            "right_manifest": str(args.right.resolve()),
            "right_manifest_sha256": hashlib.sha256(args.right.read_bytes()).hexdigest(),
            "join": {"rows_key": args.rows_key, "path_key": args.path_key, "path_prefix": args.path_prefix},
            "installed_path_key": args.installed_path_key,
            "path_counts": {"left": len(left), "right": len(right), "common": len(set(left) & set(right)), "left_only": len(set(left) - set(right)), "right_only": len(set(right) - set(left))},
            "right_status_counts": dict(sorted(status_counts.items())),
            "left_to_right_status_transitions": dict(sorted(transitions.items())),
            "files": records,
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"reconcile-file-manifests: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({"out": str(args.out), "path_counts": output["path_counts"], "right_status_counts": output["right_status_counts"], "left_to_right_status_transitions": output["left_to_right_status_transitions"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
