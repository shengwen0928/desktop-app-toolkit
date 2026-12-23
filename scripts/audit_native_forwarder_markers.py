#!/usr/bin/env python3
"""Reconcile Ghidra bad-instruction marker comments with PE forwarded exports.

This is a supplemental cross-route audit. A match explains a marker as a PE
forwarder entry; it does not recover a native function body or its semantics.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from audit_native_export_coverage import PEFormatError, parse_exports


def allow_large_csv_fields() -> None:
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_relative(value: Any, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError(f"{label} must be a non-empty POSIX-relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError(f"{label} escapes its root: {value!r}")
    return path


def forwarder_target(text: str) -> str | None:
    match = re.search(r"forwarder\s*->\s*([^\r\n]+)", text, re.IGNORECASE)
    if not match:
        return None
    target = re.sub(r"\s*\*/\s*$", "", match.group(1)).strip()
    if target.endswith(")"):
        target = target[:-1].rstrip()
    return target or None


def reconcile(source_root: Path, manifest_path: Path) -> dict[str, Any]:
    allow_large_csv_fields()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    if manifest.get("schema") != "toolkit-native-ghidra-batch-v1":
        raise ValueError("batch manifest schema must be toolkit-native-ghidra-batch-v1")
    manifest_source = Path(str(manifest.get("config", {}).get("source_root", ""))).resolve(strict=True)
    if manifest_source != source_root.resolve(strict=True):
        raise ValueError("batch manifest source root differs from --source-root")

    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    skipped_live_entries: list[str] = []
    for entry in manifest.get("entries", []):
        try:
            relative = safe_relative(entry.get("source_relative_path"), "source_relative_path")
            source = source_root.joinpath(*relative.parts).resolve(strict=True)
            source.relative_to(source_root.resolve(strict=True))
            output_candidate = Path(str(entry.get("output_directory", "")))
            if not output_candidate.is_dir() and entry.get("status") == "running":
                skipped_live_entries.append(relative.as_posix())
                continue
            output_dir = output_candidate.resolve(strict=True)
            table = output_dir / "functions.tsv"
            if not table.is_file():
                continue
            source_hash = sha256(source)
            if source.stat().st_size != entry.get("source_size_bytes") or source_hash.casefold() != str(entry.get("source_sha256", "")).casefold():
                errors.append({"source": relative.as_posix(), "error": "source size/SHA-256 differs from batch entry"})
                continue
            parsed = parse_exports(source.read_bytes())
            exports = [item for item in parsed.get("exports", []) if item.get("forwarder")]
            with table.open("r", encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream, delimiter="\t"))
            marker_rows = [row for row in rows if (row.get("contains_bad_instruction_marker") or "").casefold() == "true"]
            if not marker_rows:
                continue

            crosswalk = []
            for row in marker_rows:
                output_relative = safe_relative(row.get("decompile_file"), "decompile_file")
                pseudocode = (output_dir / "functions").joinpath(*output_relative.parts)
                if not pseudocode.is_file():
                    pseudocode = output_dir.joinpath(*output_relative.parts)
                if pseudocode.is_file():
                    pseudocode = pseudocode.resolve(strict=True)
                    pseudocode.relative_to(output_dir)
                    text = pseudocode.read_text(encoding="utf-8", errors="replace")
                    pseudocode_size = pseudocode.stat().st_size
                    pseudocode_hash = sha256(pseudocode)
                else:
                    text = ""
                    pseudocode_size = None
                    pseudocode_hash = None
                target = forwarder_target(text)
                matches = [item for item in exports if target and item.get("forwarder") == target]
                crosswalk.append({
                    "ghidra_function_entry": row.get("entry"),
                    "ghidra_function_name": row.get("name"),
                    "decompile_status": row.get("decompile_status"),
                    "forwarder_target": target,
                    "matching_export_count": len(matches),
                    "matching_exports": matches,
                    "pseudocode_path": output_relative.as_posix(),
                    "pseudocode_present": pseudocode_size is not None,
                    "pseudocode_size_bytes": pseudocode_size,
                    "pseudocode_sha256": pseudocode_hash,
                })
            matches = sum(row["matching_export_count"] == 1 for row in crosswalk)
            records.append({
                "source_relative_path": relative.as_posix(),
                "source_size_bytes": source.stat().st_size,
                "source_sha256": source_hash,
                "batch_entry_status": entry.get("status"),
                "functions_tsv_path": str(table),
                "functions_tsv_size_bytes": table.stat().st_size,
                "functions_tsv_sha256": sha256(table),
                "forwarded_export_count": len(exports),
                "bad_instruction_marker_rows": len(marker_rows),
                "exact_one_to_one_matches": matches,
                "unmatched_or_ambiguous_marker_rows": len(marker_rows) - matches,
                "crosswalk": crosswalk,
            })
        except (OSError, ValueError, PEFormatError, json.JSONDecodeError) as error:
            errors.append({
                "source": str(entry.get("source_relative_path", "")),
                "error": f"{type(error).__name__}: {error}",
            })

    total_markers = sum(row["bad_instruction_marker_rows"] for row in records)
    total_matches = sum(row["exact_one_to_one_matches"] for row in records)
    return {
        "schema": "toolkit-native-forwarder-marker-reconciliation-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source_root.resolve(strict=True)),
        "batch_manifest": str(manifest_path.resolve(strict=True)),
        "batch_manifest_sha256": sha256(manifest_path),
        "summary": {
            "modules_with_marker_rows": len(records),
            "skipped_live_entries_without_output": len(skipped_live_entries),
            "bad_instruction_marker_rows": total_markers,
            "exact_one_to_one_forwarder_matches": total_matches,
            "unmatched_or_ambiguous_marker_rows": total_markers - total_matches,
            "integrity_or_parse_errors": len(errors),
            "interpretation": "A match explains a Ghidra marker as a declared PE forwarded export only; it does not recover a body or prove runtime behavior.",
        },
        "records": records,
        "skipped_live_entries": skipped_live_entries,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--batch-manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error(f"refusing to overwrite existing output: {output}")
    report = reconcile(args.source_root.resolve(strict=True), args.batch_manifest.resolve(strict=True))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), "summary": report["summary"]}, ensure_ascii=False))
    return 2 if report["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
