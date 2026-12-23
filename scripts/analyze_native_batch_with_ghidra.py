#!/usr/bin/env python3
"""Run the real-source Ghidra route across an explicit coverage inventory.

The batch is sequential, hash-bound, checkpointed after every input, and can
resume only the same run. It records route output and function-level status;
it does not claim source recovery or semantic completeness.
"""

from __future__ import annotations

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


SCHEMA = "toolkit-native-ghidra-batch-v1"
RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "ghidra-native-static-decompiler"
csv_limit = sys.maxsize
while True:
    try:
        csv.field_size_limit(csv_limit)
        break
    except OverflowError:
        csv_limit //= 10


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_memory_limit(value: str) -> int:
    match = re.fullmatch(r"([1-9][0-9]*)([KMG])", value, re.IGNORECASE)
    if not match:
        raise ValueError(f"invalid memory limit: {value}")
    return int(match.group(1)) * (1024 ** ("KMG".index(match.group(2).upper()) + 1))


def write_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for attempt in range(12):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:
            if attempt == 11:
                raise
            time.sleep(min(0.5, 0.05 * (attempt + 1)))


def rel_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("source paths in route inventory must be non-empty POSIX-relative paths")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise ValueError(f"unsafe relative path: {value!r}")
    return path.as_posix()


def verified_existing_sources(manifests: list[Path], source_root: Path) -> tuple[set[str], list[dict[str, Any]]]:
    skipped: set[str] = set()
    facts: list[dict[str, Any]] = []
    for manifest_path in manifests:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if data.get("schema") != RUN_SCHEMA or not isinstance(data.get("records"), list):
            raise ValueError(f"invalid completed route-evidence manifest: {manifest_path}")
        manifest_hash = sha256(manifest_path)
        accepted = 0
        for record in data["records"]:
            if not isinstance(record, dict) or record.get("status") != "complete":
                continue
            relative = rel_path(record.get("source_relative_path"))
            source = source_root.joinpath(*PurePosixPath(relative).parts).resolve(strict=True)
            source.relative_to(source_root)
            if source.stat().st_size != record.get("source_size_bytes") or sha256(source).casefold() != str(record.get("source_sha256", "")).casefold():
                continue
            outputs = record.get("outputs")
            if not isinstance(outputs, list) or not outputs:
                continue
            all_outputs_match = True
            output_root = Path(data.get("output_root", "")).resolve(strict=True)
            for output in outputs:
                try:
                    out_rel = rel_path(output.get("path"))
                    out_path = output_root.joinpath(*PurePosixPath(out_rel).parts).resolve(strict=True)
                    out_path.relative_to(output_root)
                    if out_path.stat().st_size != output.get("size_bytes") or sha256(out_path).casefold() != str(output.get("sha256", "")).casefold():
                        all_outputs_match = False
                        break
                except (AttributeError, OSError, ValueError):
                    all_outputs_match = False
                    break
            if all_outputs_match:
                skipped.add(relative.casefold())
                accepted += 1
        facts.append({"path": str(manifest_path.resolve()), "sha256": manifest_hash, "complete_sources_verified_for_skip": accepted})
    return skipped, facts


def scan_output(output_dir: Path, batch_root: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    batch_root_resolved = batch_root.resolve(strict=True)
    paths = sorted(p for p in output_dir.rglob("*") if p.is_file())

    def describe_output(path: Path) -> dict[str, Any]:
        resolved = path.resolve(strict=True)
        resolved.relative_to(batch_root_resolved)
        size_bytes = resolved.stat().st_size
        digest = sha256(resolved)
        if resolved.stat().st_size != size_bytes:
            raise OSError(f"output changed while hashing: {resolved}")
        return {
            "path": resolved.relative_to(batch_root_resolved).as_posix(),
            "size_bytes": size_bytes,
            "sha256": digest,
        }

    outputs = []
    bytes_hashed = 0
    scan_started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=min(8, max(1, os.cpu_count() or 8))) as executor:
        for index, row in enumerate(executor.map(describe_output, paths), start=1):
            outputs.append(row)
            bytes_hashed += row["size_bytes"]
            if index % 1000 == 0 or index == len(paths):
                print(json.dumps({
                    "stage": "hashing_native_outputs",
                    "outputs_hashed": index,
                    "outputs_total": len(paths),
                    "bytes_hashed": bytes_hashed,
                    "elapsed_seconds": round(time.perf_counter() - scan_started, 1),
                }), flush=True)
    status_counts: dict[str, int] = {}
    managed_marker_rows = 0
    bad_instruction_marker_rows = 0
    missing_marker_rows = 0
    table = output_dir / "functions.tsv"
    if table.is_file():
        with table.open("r", encoding="utf-8-sig", newline="") as stream:
            for row in csv.DictReader(stream, delimiter="\t"):
                key = row.get("decompile_status", "missing") or "missing"
                status_counts[key] = status_counts.get(key, 0) + 1
                managed = row.get("contains_managed_clr_marker")
                bad_instruction = row.get("contains_bad_instruction_marker")
                if managed is None or bad_instruction is None:
                    missing_marker_rows += 1
                managed_marker_rows += managed is not None and managed.casefold() == "true"
                bad_instruction_marker_rows += bad_instruction is not None and bad_instruction.casefold() == "true"
    return outputs, {
        "decompile_status_counts": status_counts,
        "managed_clr_marker_rows": managed_marker_rows,
        "bad_instruction_marker_rows": bad_instruction_marker_rows,
        "marker_fields_missing_rows": missing_marker_rows,
    }


def recover_finished_entry(entry: dict[str, Any], batch_root: Path) -> bool:
    """Recover an export whose route process finished before the batch checkpoint."""
    output_dir = Path(str(entry.get("output_directory", "")))
    stdout_path = Path(str(entry.get("stdout_log", "")))
    stderr_path = Path(str(entry.get("stderr_log", "")))
    if not output_dir.is_dir() or not stdout_path.is_file() or not stderr_path.is_file():
        return False
    table = output_dir / "functions.tsv"
    strings = output_dir / "strings.tsv"
    if not table.is_file() or not strings.is_file():
        return False
    log = stdout_path.read_text(encoding="utf-8", errors="replace")
    if "Native static analysis complete; inspect Ghidra logs and outputs at:" not in log:
        return False
    outputs, inventory = scan_output(output_dir, batch_root)
    for path in (stdout_path, stderr_path):
        resolved = path.resolve(strict=True)
        resolved.relative_to(batch_root.resolve(strict=True))
        outputs.append({
            "path": resolved.relative_to(batch_root.resolve()).as_posix(),
            "size_bytes": resolved.stat().st_size,
            "sha256": sha256(resolved),
        })
    counts = inventory["decompile_status_counts"]
    markers_clear = (
        inventory["managed_clr_marker_rows"] == 0
        and inventory["bad_instruction_marker_rows"] == 0
        and inventory["marker_fields_missing_rows"] == 0
    )
    status = "complete" if counts and set(counts) == {"complete"} and markers_clear else "partial"
    entry.update({
        "status": status,
        "exit_code": 0,
        "function_inventory": inventory,
        "outputs": outputs,
        "stdout_size_bytes": stdout_path.stat().st_size,
        "stdout_sha256": sha256(stdout_path),
        "stderr_size_bytes": stderr_path.stat().st_size,
        "stderr_sha256": sha256(stderr_path),
        "recovered_after_route_process_finished": True,
        "completed_utc": datetime.now(timezone.utc).isoformat(),
    })
    return True


def has_java_heap_oom(paths: list[Path]) -> bool:
    """Recognize explicit Java heap exhaustion in route or Ghidra logs."""
    markers = ("outofmemoryerror", "java heap space", "gc overhead limit exceeded")
    for path in paths:
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    lowered = line.casefold()
                    if any(marker in lowered for marker in markers):
                        return True
        except OSError:
            continue
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", required=True, type=Path, help="extraction-route-coverage-v1 JSON")
    parser.add_argument("--output-root", required=True, type=Path, help="New root for per-binary Ghidra exports and logs")
    parser.add_argument("--project-root", required=True, type=Path, help="Root for retained per-binary Ghidra projects")
    parser.add_argument("--manifest", required=True, type=Path, help="Checkpointed batch manifest outside output-root")
    parser.add_argument("--ghidra-install", required=True, type=Path)
    parser.add_argument("--max-memory", help="Optional Ghidra heap limit, e.g. 8G")
    parser.add_argument("--oom-retry-memory", help="Retry once after an explicit Java heap OOM using this larger heap, e.g. 8G")
    parser.add_argument("--max-cpu", type=int, help="Optional Ghidra headless CPU-core limit for each source module")
    parser.add_argument("--decompile-timeout-seconds", type=int, default=60,
                        help="Per-function decompilation timeout in seconds (1..3600; default 60)")
    parser.add_argument("--completed-run-manifest", type=Path, action="append", default=[],
                        help="Existing toolkit-extraction-run-v1 evidence whose complete outputs may be verified and skipped")
    parser.add_argument("--resume", action="store_true", help="Resume the same checkpointed run and identical configuration")
    args = parser.parse_args()

    if args.max_memory and not re.fullmatch(r"[1-9][0-9]*[KMG]", args.max_memory, re.IGNORECASE):
        parser.error("max-memory must be a positive integer followed by K, M, or G")
    if args.oom_retry_memory and not re.fullmatch(r"[1-9][0-9]*[KMG]", args.oom_retry_memory, re.IGNORECASE):
        parser.error("oom-retry-memory must be a positive integer followed by K, M, or G")
    if args.oom_retry_memory and not args.max_memory:
        parser.error("oom-retry-memory requires an explicit max-memory so the retry is provably larger")
    if args.oom_retry_memory and parse_memory_limit(args.oom_retry_memory) <= parse_memory_limit(args.max_memory):
        parser.error("oom-retry-memory must be larger than max-memory")
    if args.max_cpu is not None and args.max_cpu < 1:
        parser.error("max-cpu must be a positive integer")
    if not 1 <= args.decompile_timeout_seconds <= 3600:
        parser.error("decompile-timeout-seconds must be between 1 and 3600")
    coverage_path = args.coverage_report.resolve(strict=True)
    coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("coverage report schema must be extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    ghidra = args.ghidra_install.resolve(strict=True)
    headless = ghidra / "support" / "analyzeHeadless.bat"
    if not headless.is_file():
        parser.error(f"Ghidra headless launcher not found: {headless}")
    runner = Path(__file__).with_name("analyze_native_binary_with_ghidra.py").resolve(strict=True)
    exporter = Path(__file__).with_name("ghidra") / "ExportNativeAudit.java"
    exporter = exporter.resolve(strict=True)
    tools = [
        {"path": str(runner), "sha256": sha256(runner)},
        {"path": str(exporter), "sha256": sha256(exporter)},
        {"path": str(headless.resolve(strict=True)), "sha256": sha256(headless)},
    ]

    targets = []
    seen: set[str] = set()
    for row in coverage.get("files", []):
        if not isinstance(row, dict) or ROUTE_ID not in row.get("available_routes", []):
            continue
        relative = rel_path(row.get("relative_path"))
        if relative.casefold() in seen:
            parser.error(f"duplicate relative path in coverage inventory: {relative}")
        seen.add(relative.casefold())
        source = source_root.joinpath(*PurePosixPath(relative).parts).resolve(strict=True)
        source.relative_to(source_root)
        if source.stat().st_size != row.get("size_bytes") or sha256(source).casefold() != str(row.get("source_sha256", "")).casefold():
            parser.error(f"source size/SHA-256 differs from coverage inventory: {relative}")
        targets.append({
            "source_relative_path": relative,
            "source_size_bytes": row["size_bytes"],
            "source_sha256": row["source_sha256"],
            "magic": row.get("magic"),
        })
    if not targets:
        parser.error(f"coverage inventory has no {ROUTE_ID} candidates")

    skip_sources: set[str] = set()
    skip_facts = []
    for manifest in args.completed_run_manifest:
        found, facts = verified_existing_sources([manifest.resolve(strict=True)], source_root)
        skip_sources.update(found)
        skip_facts.extend(facts)
    targets_to_run = [x for x in targets if x["source_relative_path"].casefold() not in skip_sources]

    output_root = args.output_root.resolve()
    project_root = args.project_root.resolve()
    manifest_path = args.manifest.resolve()
    if manifest_path == output_root or output_root in manifest_path.parents:
        parser.error("batch manifest must be outside output-root")
    if output_root == project_root or output_root in project_root.parents or project_root in output_root.parents:
        parser.error("output-root and project-root must be separate, non-nested directories")
    if manifest_path == project_root or project_root in manifest_path.parents:
        parser.error("batch manifest must be outside project-root")
    config = {
        "coverage_report": str(coverage_path),
        "coverage_sha256": sha256(coverage_path),
        "source_root": str(source_root),
        "output_root": str(output_root),
        "project_root": str(project_root),
        "ghidra_install": str(ghidra),
        "max_memory": args.max_memory,
        "decompile_timeout_seconds": args.decompile_timeout_seconds,
        "tools": tools,
        "targets": targets,
        "verified_existing_run_manifests": skip_facts,
    }
    if args.oom_retry_memory:
        config["oom_retry_memory"] = args.oom_retry_memory
    if args.max_cpu is not None:
        config["max_cpu"] = args.max_cpu
    if args.resume:
        if not manifest_path.is_file():
            parser.error("--resume requires an existing batch manifest")
        state = json.loads(manifest_path.read_text(encoding="utf-8"))
        if state.get("schema") != SCHEMA or state.get("config") != config:
            parser.error("existing batch manifest does not match current source, tools, or configuration")
        for entry in state.get("entries", []):
            if entry.get("status") == "running":
                if not recover_finished_entry(entry, output_root):
                    parser.error(
                        "a prior entry is still running or has incomplete exports; wait for the original process or inspect the output before resuming"
                    )
        write_json(manifest_path, state)
        completed = {
            str(row.get("source_relative_path", "")).casefold()
            for row in state.get("entries", [])
            if row.get("status") in ("complete", "partial")
        }
        if not output_root.is_dir() or not project_root.is_dir():
            parser.error("--resume requires the existing output-root and project-root")
    else:
        if manifest_path.exists() or output_root.exists() or project_root.exists():
            parser.error("refusing to overwrite existing manifest/output/project-root; pass --resume only for the same recorded run")
        output_root.mkdir(parents=True, exist_ok=False)
        project_root.mkdir(parents=True, exist_ok=False)
        state = {
            "schema": SCHEMA,
            "run_id": "autocad-native-ghidra-batch-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "status": "running",
            "route_id": ROUTE_ID,
            "config": config,
            "skipped_existing_complete_sources": sorted(skip_sources),
            "targets_to_run": len(targets_to_run),
            "entries": [],
        }
        write_json(manifest_path, state)
        completed = set()

    logs_root = output_root / "logs"
    logs_root.mkdir(parents=True, exist_ok=True)
    route_index = {x["source_relative_path"].casefold(): i for i, x in enumerate(targets, 1)}
    for target in targets_to_run:
        relative = target["source_relative_path"]
        if relative.casefold() in completed:
            continue
        index = route_index[relative.casefold()]
        stem = PurePosixPath(relative).stem
        safe_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", stem)[:64] or "binary"
        attempt = 1 + sum(str(old.get("source_relative_path", "")).casefold() == relative.casefold() for old in state["entries"])
        item_id = f"{index:04d}_{safe_stem}" if attempt == 1 else f"{index:04d}_{safe_stem}_attempt{attempt:02d}"
        export_dir = output_root / "exports" / item_id
        project_dir = project_root / item_id
        stdout_path = logs_root / f"{item_id}.stdout.log"
        stderr_path = logs_root / f"{item_id}.stderr.log"
        ghidra_log_path = export_dir.with_name(export_dir.name + ".ghidra.log")
        source = source_root.joinpath(*PurePosixPath(relative).parts)
        row = {
            **target,
            "status": "running",
            "output_directory": str(export_dir),
            "project_directory": str(project_dir),
            "stdout_log": str(stdout_path),
            "stderr_log": str(stderr_path),
            "ghidra_log": str(ghidra_log_path),
            "started_utc": datetime.now(timezone.utc).isoformat(),
        }
        state["entries"].append(row)
        write_json(manifest_path, state)
        export_dir.parent.mkdir(parents=True, exist_ok=True)
        command = [
            sys.executable, str(runner), "--binary", str(source),
            "--output", str(export_dir), "--project-dir", str(project_dir),
            "--project-name", item_id, "--ghidra-install", str(ghidra),
        ]
        if args.max_memory:
            command.extend(["--max-memory", args.max_memory])
        if args.max_cpu is not None:
            command.extend(["--max-cpu", str(args.max_cpu)])
        command.extend(["--decompile-timeout-seconds", str(args.decompile_timeout_seconds)])
        try:
            if source.stat().st_size != target["source_size_bytes"] or sha256(source).casefold() != str(target["source_sha256"]).casefold():
                raise ValueError("source changed after the batch pre-scan; Ghidra was not started")
            with stdout_path.open("w", encoding="utf-8", errors="replace") as out_stream, stderr_path.open("w", encoding="utf-8", errors="replace") as err_stream:
                process = subprocess.run(command, stdout=out_stream, stderr=err_stream, check=False)
            first_logs = [stdout_path, stderr_path, ghidra_log_path]
            if args.oom_retry_memory and has_java_heap_oom(first_logs):
                first_outputs, _ = scan_output(export_dir, output_root) if export_dir.is_dir() else ([], {})
                first_outputs.extend({
                    "path": path.relative_to(output_root).as_posix(),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256(path),
                } for path in first_logs if path.is_file())
                row["attempt_history"] = [{
                    "attempt": 1,
                    "reason": "explicit_java_heap_oom",
                    "max_memory": args.max_memory,
                    "exit_code": process.returncode,
                    "output_directory": str(export_dir),
                    "project_directory": str(project_dir),
                    "stdout_log": str(stdout_path),
                    "stderr_log": str(stderr_path),
                    "ghidra_log": str(ghidra_log_path),
                    "outputs": first_outputs,
                }]
                row["retry_recovered_oom"] = True
                row["attempt_count"] = 2
                retry_id = item_id + "_oomretry01"
                export_dir = output_root / "exports" / retry_id
                project_dir = project_root / retry_id
                stdout_path = logs_root / f"{retry_id}.stdout.log"
                stderr_path = logs_root / f"{retry_id}.stderr.log"
                ghidra_log_path = export_dir.with_name(export_dir.name + ".ghidra.log")
                row.update({
                    "output_directory": str(export_dir), "project_directory": str(project_dir),
                    "stdout_log": str(stdout_path), "stderr_log": str(stderr_path),
                    "ghidra_log": str(ghidra_log_path),
                    "oom_retry_memory": args.oom_retry_memory,
                })
                write_json(manifest_path, state)
                retry_command = [
                    sys.executable, str(runner), "--binary", str(source),
                    "--output", str(export_dir), "--project-dir", str(project_dir),
                    "--project-name", retry_id, "--ghidra-install", str(ghidra),
                    "--max-memory", args.oom_retry_memory,
                ]
                if args.max_cpu is not None:
                    retry_command.extend(["--max-cpu", str(args.max_cpu)])
                retry_command.extend(["--decompile-timeout-seconds", str(args.decompile_timeout_seconds)])
                if source.stat().st_size != target["source_size_bytes"] or sha256(source).casefold() != str(target["source_sha256"]).casefold():
                    raise ValueError("source changed before OOM retry; retry was not started")
                with stdout_path.open("w", encoding="utf-8", errors="replace") as out_stream, stderr_path.open("w", encoding="utf-8", errors="replace") as err_stream:
                    process = subprocess.run(retry_command, stdout=out_stream, stderr=err_stream, check=False)
            outputs, function_inventory = scan_output(export_dir, output_root) if export_dir.is_dir() else ([], {
                "decompile_status_counts": {}, "managed_clr_marker_rows": 0,
                "bad_instruction_marker_rows": 0, "marker_fields_missing_rows": 0,
            })
            for prior_attempt in row.get("attempt_history", []):
                outputs.extend(prior_attempt.get("outputs", []))
            for log_path in (stdout_path, stderr_path, ghidra_log_path):
                if log_path.is_file():
                    outputs.append({
                        "path": log_path.relative_to(output_root).as_posix(),
                        "size_bytes": log_path.stat().st_size,
                        "sha256": sha256(log_path),
                    })
            function_status_counts = function_inventory["decompile_status_counts"]
            function_markers_clear = (
                function_inventory["managed_clr_marker_rows"] == 0
                and function_inventory["bad_instruction_marker_rows"] == 0
                and function_inventory["marker_fields_missing_rows"] == 0
            )
            route_status = "complete" if process.returncode == 0 and function_status_counts and set(function_status_counts) == {"complete"} and function_markers_clear else ("partial" if export_dir.is_dir() else "failed")
            row.update({
                "status": route_status,
                "exit_code": process.returncode,
                "function_inventory": function_inventory,
                "outputs": outputs,
                "stdout_size_bytes": stdout_path.stat().st_size,
                "stdout_sha256": sha256(stdout_path),
                "stderr_size_bytes": stderr_path.stat().st_size,
                "stderr_sha256": sha256(stderr_path),
                "completed_utc": datetime.now(timezone.utc).isoformat(),
            })
        except (OSError, ValueError) as error:
            row.update({
                "status": "failed",
                "error": str(error),
                "outputs": [
                    {"path": path.relative_to(output_root).as_posix(), "size_bytes": path.stat().st_size, "sha256": sha256(path)}
                    for path in (stdout_path, stderr_path, ghidra_log_path) if path.is_file()
                ],
                "completed_utc": datetime.now(timezone.utc).isoformat(),
            })
        if row["status"] in ("complete", "partial"):
            completed.add(relative.casefold())
        state["completed_entries"] = len(completed)
        state["status_counts"] = {
            name: sum(entry.get("status") == name for entry in state["entries"])
            for name in ("complete", "partial", "failed", "running")
        }
        write_json(manifest_path, state)
        print(json.dumps({"completed": len(completed), "total": len(targets_to_run), "source": relative, "status": row["status"]}, ensure_ascii=False), flush=True)

    latest_status: dict[str, str] = {}
    for entry in state["entries"]:
        latest_status[str(entry.get("source_relative_path", "")).casefold()] = str(entry.get("status", "running"))
    all_done = len(latest_status) == len(targets_to_run) and all(value != "running" for value in latest_status.values())
    state["completed_utc"] = datetime.now(timezone.utc).isoformat() if all_done else None
    state["status"] = "complete" if all_done else "running"
    state["status_counts"] = {
        name: sum(entry.get("status") == name for entry in state["entries"])
        for name in ("complete", "partial", "failed", "running")
    }
    state["complete_route_records"] = state["status_counts"]["complete"]
    state["partial_route_records"] = state["status_counts"]["partial"]
    state["failed_route_records"] = state["status_counts"]["failed"]
    state["latest_status_counts"] = {
        name: sum(value == name for value in latest_status.values())
        for name in ("complete", "partial", "failed", "running")
    }
    state["latest_status_by_source"] = latest_status
    write_json(manifest_path, state)
    print(json.dumps({"status": state["status"], "targets": len(targets_to_run), "latest_status_counts": state["latest_status_counts"], "manifest": str(manifest_path)}, ensure_ascii=False))
    return 0 if state["status"] == "complete" and state["latest_status_counts"]["partial"] == 0 and state["latest_status_counts"]["failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
