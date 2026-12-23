#!/usr/bin/env python3
"""Extract real PE resource trees for PE candidates without executable sections.

The checkpoint manifest uses toolkit-extraction-run-v1 so it can be audited
against the same source/runner/output hashes as other real extraction routes.
This route preserves and indexes PE resources; it does not infer application
semantics or replace native-code analysis when code exists elsewhere.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


SCHEMA = "toolkit-extraction-run-v1"
BATCH_SCHEMA = "toolkit-pe-resource-batch-v1"
ROUTE_ID = "pe-static-inventory"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def safe_relative(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("relative paths must use non-empty POSIX form")
    relative = PurePosixPath(value)
    if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
        raise ValueError(f"unsafe relative path: {value!r}")
    return relative.as_posix()


def scan_outputs(directory: Path, output_root: Path) -> list[dict[str, Any]]:
    result = []
    for path in sorted(item for item in directory.rglob("*") if item.is_file()):
        resolved = path.resolve(strict=True)
        resolved.relative_to(output_root.resolve(strict=True))
        result.append({
            "path": resolved.relative_to(output_root.resolve()).as_posix(),
            "size_bytes": resolved.stat().st_size,
            "sha256": sha256(resolved),
        })
    return result


def outputs_match(record: dict[str, Any], output_root: Path) -> bool:
    rows = record.get("outputs")
    if not isinstance(rows, list) or not rows:
        return False
    for item in rows:
        try:
            relative = safe_relative(item.get("path"))
            path = (output_root / Path(*PurePosixPath(relative).parts)).resolve(strict=True)
            path.relative_to(output_root.resolve(strict=True))
            if path.stat().st_size != item.get("size_bytes") or sha256(path).casefold() != str(item.get("sha256", "")).casefold():
                return False
        except (AttributeError, OSError, ValueError):
            return False
    return True


def load_targets(inventory_path: Path, selection: str) -> tuple[dict[str, Any], Path, list[dict[str, Any]]]:
    report = json.loads(inventory_path.read_text(encoding="utf-8"))
    if report.get("schema") != "toolkit-pe-code-section-inventory-v1":
        raise ValueError("input must be toolkit-pe-code-section-inventory-v1")
    source_root = Path(report["source_root"]).resolve(strict=True)
    targets = []
    seen: set[str] = set()
    for row in report.get("files", []):
        if not isinstance(row, dict) or not str(row.get("magic", "")).startswith("PE_MZ_"):
            continue
        has_executable_section = bool(row.get("native_code_route_applicable_by_section_flags"))
        if selection == "no-executable" and (not row.get("ghidra_route_candidate") or has_executable_section):
            continue
        if selection == "executable" and not has_executable_section:
            continue
        relative = safe_relative(row.get("relative_path"))
        if relative.casefold() in seen:
            raise ValueError(f"duplicate PE path in inventory: {relative}")
        seen.add(relative.casefold())
        source = (source_root / Path(*PurePosixPath(relative).parts)).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != row.get("size_bytes") or sha256(source).casefold() != str(row.get("source_sha256", "")).casefold():
            raise ValueError(f"source size/SHA-256 differs from section inventory: {relative}")
        targets.append({
            "source_relative_path": relative,
            "source_size_bytes": row["size_bytes"],
            "source_sha256": row["source_sha256"],
            "has_executable_section": has_executable_section,
        })
    if not targets:
        raise ValueError(f"section inventory has no PE files for selection {selection!r}")
    return report, source_root, targets


def verified_existing_sources(manifests: list[Path], source_root: Path, targets: list[dict[str, Any]]) -> tuple[set[str], list[dict[str, Any]]]:
    target_by_path = {row["source_relative_path"].casefold(): row for row in targets}
    skipped: set[str] = set()
    facts = []
    for manifest_path in manifests:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if data.get("schema") != SCHEMA or not isinstance(data.get("records"), list):
            raise ValueError(f"completed route manifest is not toolkit-extraction-run-v1: {manifest_path}")
        if Path(str(data.get("source_root", ""))).resolve() != source_root:
            raise ValueError(f"completed route manifest uses a different source-root: {manifest_path}")
        output_root = Path(str(data.get("output_root", ""))).resolve(strict=True)
        accepted = 0
        for record in data["records"]:
            if not isinstance(record, dict) or record.get("status") != "complete":
                continue
            relative = safe_relative(record.get("source_relative_path"))
            key = relative.casefold()
            target = target_by_path.get(key)
            if target is None or record.get("source_size_bytes") != target["source_size_bytes"]:
                continue
            source = (source_root / Path(*PurePosixPath(relative).parts)).resolve(strict=True)
            source.relative_to(source_root)
            if sha256(source).casefold() != str(target["source_sha256"]).casefold():
                continue
            if outputs_match(record, output_root):
                skipped.add(key)
                accepted += 1
        facts.append({"path": str(manifest_path.resolve()), "sha256": sha256(manifest_path), "complete_sources_verified_for_skip": accepted})
    return skipped, facts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--section-inventory", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--selection", choices=("no-executable", "executable", "all"), default="no-executable",
                        help="PE section group to process; no-executable is the default route group")
    parser.add_argument("--completed-run-manifest", action="append", default=[], type=Path,
                        help="Verified prior toolkit-extraction-run-v1 manifests whose complete source outputs may be skipped")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()

    inventory_path = args.section_inventory.resolve(strict=True)
    inventory, source_root, targets = load_targets(inventory_path, args.selection)
    output_root = args.output_root.resolve()
    manifest_path = args.manifest.resolve()
    if manifest_path == output_root or output_root in manifest_path.parents:
        parser.error("manifest must be outside output-root")
    if manifest_path == source_root or source_root in manifest_path.parents:
        parser.error("manifest must not be inside the source tree")
    toolkit = Path(__file__).with_name("toolkit.py").resolve(strict=True)
    extractor = Path(__file__).with_name("deep_pe_rsrc_extractor.py").resolve(strict=True)
    runner = Path(__file__).resolve(strict=True)
    tools = [{"path": str(path), "sha256": sha256(path)} for path in (toolkit, runner, extractor)]
    skip_sources, skip_facts = verified_existing_sources(
        [path.resolve(strict=True) for path in args.completed_run_manifest], source_root, targets
    )
    config = {
        "section_inventory": str(inventory_path),
        "section_inventory_sha256": sha256(inventory_path),
        "source_root": str(source_root),
        "output_root": str(output_root),
        "selection": args.selection,
        "targets": targets,
        "tools": tools,
        "verified_existing_run_manifests": skip_facts,
    }

    if args.resume:
        if not manifest_path.is_file() or not output_root.is_dir():
            parser.error("--resume requires the recorded manifest and output-root")
        state = json.loads(manifest_path.read_text(encoding="utf-8"))
        if state.get("schema") != SCHEMA or state.get("batch_schema") != BATCH_SCHEMA or state.get("config") != config:
            parser.error("existing manifest does not match inventory, source, tools, or output-root")
        output_root_resolved = output_root.resolve(strict=True)
        completed_sources = {
            str(record.get("source_relative_path", "")).casefold()
            for record in state.get("records", [])
            if record.get("status") == "complete" and outputs_match(record, output_root_resolved)
        }
        completed_sources.update(skip_sources)
    else:
        if manifest_path.exists() or output_root.exists():
            parser.error("refusing to overwrite an existing manifest or output-root; use --resume for the same run")
        output_root.mkdir(parents=True, exist_ok=False)
        state = {
            "schema": SCHEMA,
            "batch_schema": BATCH_SCHEMA,
            "run_id": "autocad-pe-resource-batch-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
            "route_id": ROUTE_ID,
            "source_root": str(source_root),
            "output_root": str(output_root),
            "supporting_root": str(output_root),
            "supporting_files": [],
            "tools": tools,
            "config": config,
            "batch_status": "running",
            "selection": args.selection,
            "target_count": len(targets),
            "skipped_existing_complete_sources": sorted(skip_sources),
            "records": [],
        }
        completed_sources = set(skip_sources)
        write_json(manifest_path, state)

    logs_root = output_root / "logs"
    logs_root.mkdir(parents=True, exist_ok=True)
    record_counts: dict[str, int] = {}
    for index, target in enumerate(targets, 1):
        relative = target["source_relative_path"]
        key = relative.casefold()
        if key in completed_sources:
            continue
        record_counts[key] = sum(
            str(item.get("source_relative_path", "")).casefold() == key
            for item in state.get("records", [])
        )
        attempt = record_counts[key] + 1
        stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", PurePosixPath(relative).stem)[:64] or "pe"
        item_id = f"{index:04d}_{stem}" if attempt == 1 else f"{index:04d}_{stem}_attempt{attempt:02d}"
        item_dir = output_root / "exports" / item_id
        resource_dir = item_dir / "resources"
        report_path = item_dir / "pe-resource-report.json"
        stdout_path = logs_root / f"{item_id}.stdout.log"
        stderr_path = logs_root / f"{item_id}.stderr.log"
        item_dir.mkdir(parents=True, exist_ok=False)
        source = source_root.joinpath(*PurePosixPath(relative).parts)
        command = [sys.executable, str(extractor), "--pe", str(source), "--out", str(report_path), "--dump-resources", str(resource_dir)]
        completed = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        stdout_path.write_text(completed.stdout, encoding="utf-8")
        stderr_path.write_text(completed.stderr, encoding="utf-8")

        failure_reasons = []
        report: dict[str, Any] = {}
        if completed.returncode != 0:
            failure_reasons.append(f"extractor exit code {completed.returncode}")
        if not report_path.is_file():
            failure_reasons.append("resource report missing")
        else:
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
                raw = report.get("raw_resource_dump", {})
                report_source_hash = report.get("source_sha256")
                if report_source_hash and str(report_source_hash).casefold() != target["source_sha256"].casefold():
                    failure_reasons.append("report source SHA-256 mismatch")
                if raw.get("status") not in ("complete", "no_rsrc") or raw.get("errors"):
                    failure_reasons.append("raw PE resource dump is partial or failed")
                if raw.get("source_sha256", "").casefold() != target["source_sha256"].casefold():
                    failure_reasons.append("raw resource dump source SHA-256 mismatch")
                raw_resources = raw.get("resources", [])
                raw_resource_count = raw.get("resource_count", len(raw_resources))
                if raw_resource_count != len(raw_resources):
                    failure_reasons.append("raw resource count differs from listed leaves")
                for payload in raw_resources:
                    payload_path = Path(payload["file"]).resolve(strict=True)
                    payload_path.relative_to(item_dir.resolve(strict=True))
                    if payload_path.stat().st_size != payload.get("size") or sha256(payload_path).casefold() != str(payload.get("sha256", "")).casefold():
                        failure_reasons.append(f"resource payload mismatch: {payload_path.name}")
                        break
            except (OSError, ValueError, KeyError, TypeError) as exc:
                failure_reasons.append(f"resource report validation failed: {exc}")
        outputs = scan_outputs(item_dir, output_root)
        outputs.extend(scan_outputs(logs_root / item_id, output_root) if (logs_root / item_id).is_dir() else [])
        for log_path in (stdout_path, stderr_path):
            outputs.append({
                "path": log_path.resolve(strict=True).relative_to(output_root.resolve()).as_posix(),
                "size_bytes": log_path.stat().st_size,
                "sha256": sha256(log_path),
            })
        record = {
            **target,
            "status": "complete" if not failure_reasons else "partial",
            "scope": "PE resource tree and raw resource-leaf payloads with recorded resource paths/codepages/SHA-256; does not recover native code or application semantics.",
            "exit_code": completed.returncode,
            "attempt": attempt,
            "resource_count": report.get("raw_resource_dump", {}).get("resource_count", len(report.get("raw_resource_dump", {}).get("resources", []))),
            "failure_reasons": failure_reasons,
            "outputs": outputs,
        }
        state["records"].append(record)
        state["batch_status"] = "running"
        write_json(manifest_path, state)
        print(json.dumps({"completed": index, "total": len(targets), "source": relative, "status": record["status"], "resources": record["resource_count"]}, ensure_ascii=False), flush=True)

    latest_by_source: dict[str, dict[str, Any]] = {}
    for record in state["records"]:
        latest_by_source[str(record.get("source_relative_path", "")).casefold()] = record
    state["batch_status"] = "complete" if all(
        target["source_relative_path"].casefold() in skip_sources
        or (
            target["source_relative_path"].casefold() in latest_by_source
            and latest_by_source[target["source_relative_path"].casefold()].get("status") == "complete"
            and outputs_match(latest_by_source[target["source_relative_path"].casefold()], output_root)
        )
        for target in targets
    ) else "partial"
    state["completed_utc"] = datetime.now(timezone.utc).isoformat()
    write_json(manifest_path, state)
    print(json.dumps({"batch_status": state["batch_status"], "target_count": len(targets), "records": len(state["records"])}, ensure_ascii=False))
    return 0 if state["batch_status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
