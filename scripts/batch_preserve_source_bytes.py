#!/usr/bin/env python3
"""Preserve unresolved real application source files byte-for-byte for phase one."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from audit_extraction_run_evidence import audit as audit_route_runs


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", required=True, type=Path,
                        help="New extraction-route-coverage-v1 report with exact-source-bytes-preserver route")
    parser.add_argument("--baseline-audit", required=True, type=Path,
                        help="Earlier full route-evidence audit used to select missing source paths")
    parser.add_argument("--verified-run-manifest", action="append", default=[], type=Path,
                        help="Already verified incremental route manifest; repeat to exclude covered paths")
    parser.add_argument("--out-dir", required=True, type=Path, help="New exact-byte output tree outside source_root")
    parser.add_argument("--run-manifest", required=True, type=Path,
                        help="New toolkit-extraction-run-v1 manifest outside source/output")
    args = parser.parse_args()

    coverage = load_json(args.coverage.resolve(strict=True))
    baseline = load_json(args.baseline_audit.resolve(strict=True))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("--coverage must use extraction-route-coverage-v1")
    if baseline.get("schema") != "toolkit-extraction-run-evidence-audit-v1":
        parser.error("--baseline-audit must use toolkit-extraction-run-evidence-audit-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    if Path(baseline["source_root"]).resolve(strict=True) != source_root:
        parser.error("baseline audit and coverage must identify the same source_root")
    output_root = args.out_dir.resolve(strict=False)
    run_manifest_path = args.run_manifest.resolve(strict=False)
    if output_root.exists() or output_root.is_relative_to(source_root):
        parser.error("--out-dir must be a new directory outside source_root")
    if run_manifest_path.exists() or run_manifest_path.is_relative_to(source_root):
        parser.error("--run-manifest must be new and outside source_root")
    if run_manifest_path == output_root or run_manifest_path.is_relative_to(output_root):
        parser.error("--run-manifest must be outside --out-dir")

    inventory: dict[str, dict] = {}
    for row in coverage.get("files", []):
        if "exact-source-bytes-preserver" not in row.get("available_routes", []):
            continue
        relative = str(row["relative_path"])
        key = relative.casefold()
        if key in inventory:
            raise ValueError(f"duplicate coverage path: {relative}")
        inventory[key] = row
    baseline_missing = {
        str(row["relative_path"]).casefold(): row
        for row in baseline.get("files", [])
        if row.get("run_evidence_status") != "VERIFIED_RUN_OUTPUTS"
    }
    excluded: set[str] = set()
    previous_manifests: list[Path] = []
    for manifest_path in args.verified_run_manifest:
        resolved_manifest = manifest_path.resolve(strict=True)
        manifest = load_json(resolved_manifest)
        if manifest.get("schema") != "toolkit-extraction-run-v1":
            parser.error(f"not a toolkit-extraction-run-v1 manifest: {manifest_path}")
        if Path(manifest["source_root"]).resolve() != source_root:
            parser.error(f"verified manifest source_root mismatch: {manifest_path}")
        previous_manifests.append(resolved_manifest)
        excluded.update(str(record["source_relative_path"]).casefold()
                        for record in manifest.get("records", []))
    if previous_manifests:
        previous_audit = audit_route_runs(args.coverage.resolve(strict=True), previous_manifests)
        previous_summary = previous_audit["summary"]
        if (previous_summary["manifest_or_integrity_issues"] != 0
                or previous_summary["verified_run_records"] != previous_summary["declared_run_records"]):
            raise ValueError("one or more supplied prior manifests failed source/tool/output verification")

    selected = sorted((key for key in baseline_missing if key in inventory and key not in excluded))
    if not selected:
        parser.error("no unresolved source files match exact-source-bytes-preserver")

    output_root.mkdir(parents=True)
    records = []
    for key in selected:
        row = inventory[key]
        relative_text = str(row["relative_path"])
        relative = PurePosixPath(relative_text)
        source_path = source_root.joinpath(*relative.parts).resolve(strict=True)
        source_path.relative_to(source_root)
        source_size = source_path.stat().st_size
        source_digest = sha256(source_path)
        if source_size != row["size_bytes"] or source_digest.casefold() != str(row["source_sha256"]).casefold():
            raise ValueError(f"source changed since coverage inventory: {relative_text}")
        output_path = output_root.joinpath(*relative.parts)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, output_path)
        output_size = output_path.stat().st_size
        output_digest = sha256(output_path)
        if output_size != source_size or output_digest.casefold() != source_digest.casefold():
            raise ValueError(f"exact-byte output mismatch: {relative_text}")
        records.append({
            "source_relative_path": relative_text,
            "source_size_bytes": source_size,
            "source_sha256": source_digest,
            "status": "complete",
            "scope": "Exact byte-for-byte source preservation only. No parsing, decompilation, language translation, compilation, semantic claim, or runtime claim.",
            "outputs": [{"path": relative.as_posix(), "size_bytes": output_size,
                         "sha256": output_digest}],
        })

    completed = datetime.now(timezone.utc)
    tool_path = Path(__file__).resolve(strict=True)
    manifest = {
        "schema": "toolkit-extraction-run-v1",
        "run_id": "exact-source-bytes-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
        "route_id": "exact-source-bytes-preserver",
        "source_root": str(source_root),
        "output_root": str(output_root.resolve(strict=True)),
        "tools": [{"path": str(tool_path), "sha256": sha256(tool_path)},
                  {"path": str(Path(audit_route_runs.__code__.co_filename).resolve(strict=True)),
                   "sha256": sha256(Path(audit_route_runs.__code__.co_filename).resolve(strict=True))}],
        "records": records,
        "completed_utc": completed.isoformat(),
    }
    run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with run_manifest_path.open("xb") as stream:
        stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if load_json(run_manifest_path) != manifest:
        raise ValueError("run manifest readback mismatch")
    print(json.dumps({"copied_sources": len(records),
                      "source_and_output_hashes_equal": sum(
                          record["source_sha256"] == record["outputs"][0]["sha256"] for record in records),
                      "output_root": str(output_root), "run_manifest": str(run_manifest_path)},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
