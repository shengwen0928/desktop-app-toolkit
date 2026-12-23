#!/usr/bin/env python3
"""Independently re-hash outputs recorded by a native Ghidra batch manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


SCHEMA = "toolkit-native-batch-output-audit-v1"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_relative(root: Path, value: str) -> Path:
    relative = PurePosixPath(value)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"unsafe relative path: {relative}")
    resolved = root.joinpath(*relative.parts).resolve(strict=True)
    resolved.relative_to(root)
    return resolved


def audit_entry(manifest_path: Path, entry_name: str) -> dict[str, Any]:
    manifest_path = manifest_path.resolve(strict=True)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entry = next(
        row for row in manifest["entries"]
        if row["source_relative_path"].casefold() == entry_name.casefold()
    )
    output_root = Path(manifest["config"]["output_root"]).resolve(strict=True)
    source_root = Path(manifest["config"]["source_root"]).resolve(strict=True)
    source_path = resolve_relative(source_root, entry["source_relative_path"])
    source_size = source_path.stat().st_size
    source_hash = sha256(source_path)
    source_verified = (
        source_size == entry["source_size_bytes"]
        and source_hash.casefold() == str(entry["source_sha256"]).casefold()
    )
    verified = mismatched = unreadable = total_bytes = 0
    failures: list[dict[str, str]] = []
    if not source_verified:
        failures.append({
            "path": str(source_path),
            "expected_size_bytes": str(entry["source_size_bytes"]),
            "observed_size_bytes": str(source_size),
            "expected_sha256": str(entry["source_sha256"]),
            "observed_sha256": source_hash,
            "kind": "source",
        })
    outputs = entry.get("outputs", [])
    for row in outputs:
        relative = PurePosixPath(row["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"unsafe output path: {relative}")
        path = output_root.joinpath(*relative.parts)
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(output_root)
            observed_size = resolved.stat().st_size
            observed_hash = sha256(resolved)
        except (OSError, ValueError) as exc:
            unreadable += 1
            if len(failures) < 100:
                failures.append({"path": str(path), "error": str(exc)})
            continue
        total_bytes += observed_size
        if observed_size == row["size_bytes"] and observed_hash.casefold() == str(row["sha256"]).casefold():
            verified += 1
        else:
            mismatched += 1
            if len(failures) < 100:
                failures.append({
                    "path": str(path),
                    "expected_size_bytes": str(row["size_bytes"]),
                    "observed_size_bytes": str(observed_size),
                    "expected_sha256": str(row["sha256"]),
                    "observed_sha256": observed_hash,
                })
    return {
        "manifest": str(manifest_path),
        "manifest_sha256": sha256(manifest_path),
        "run_id": manifest.get("run_id"),
        "route_id": manifest.get("route_id"),
        "module": entry_name,
        "module_status_declared": entry.get("status"),
        "source_relative_path": entry.get("source_relative_path"),
        "source_size_bytes": entry.get("source_size_bytes"),
        "source_sha256": entry.get("source_sha256"),
        "source_size_bytes_observed": source_size,
        "source_sha256_observed": source_hash,
        "source_verified": source_verified,
        "declared_output_count": len(outputs),
        "verified_output_count": verified,
        "mismatched_output_count": mismatched,
        "unreadable_output_count": unreadable,
        "observed_output_bytes": total_bytes,
        "failures_truncated_at": 100,
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, action="append", required=True)
    parser.add_argument("--entry", action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if len(args.manifest) != len(args.entry):
        parser.error("provide one --entry for each --manifest")
    report = {
        "schema": SCHEMA,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "auditor": str(Path(__file__).resolve()),
        "auditor_sha256": sha256(Path(__file__).resolve()),
        "modules": [audit_entry(path, entry) for path, entry in zip(args.manifest, args.entry)],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "output": str(args.output.resolve()),
        "modules": [{key: row[key] for key in (
            "module", "module_status_declared", "source_verified", "declared_output_count",
            "verified_output_count", "mismatched_output_count", "unreadable_output_count",
        )} for row in report["modules"]],
    }, ensure_ascii=False))
    return int(any(
        not row["source_verified"] or row["mismatched_output_count"] or row["unreadable_output_count"]
        for row in report["modules"]
    ))


if __name__ == "__main__":
    raise SystemExit(main())
