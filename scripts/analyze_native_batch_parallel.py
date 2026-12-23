#!/usr/bin/env python3
"""Run independent real-source Ghidra batches concurrently with isolated checkpoints."""

from __future__ import annotations

import argparse
import copy
import ctypes
import functools
import hashlib
import heapq
import json
import re
import subprocess
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


BATCH_SCHEMA = "toolkit-native-ghidra-batch-v1"
RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "ghidra-native-static-decompiler"
PARALLEL_SCHEMA = "toolkit-native-ghidra-parallel-v1"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, data: dict[str, Any]) -> None:
    import time
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for attempt in range(12):
        try:
            temp.replace(path)
            return
        except PermissionError:
            if attempt == 11:
                raise
            time.sleep(min(0.5, 0.05 * (attempt + 1)))


def safe_relative(value: Any) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError(f"unsafe relative path in evidence: {value!r}")
    result = PurePosixPath(value)
    if result.is_absolute() or any(part in ("", ".", "..") for part in result.parts):
        raise ValueError(f"unsafe relative path in evidence: {value!r}")
    return result


@functools.lru_cache(maxsize=128)
def historical_tool_hash_exists(tool_path: str, expected_hash: str, repo_root_text: str) -> bool:
    path = Path(tool_path)
    try:
        if path.is_file() and sha256(path).casefold() == expected_hash.casefold():
            return True
    except OSError:
        pass
    repo_root = Path(repo_root_text)
    try:
        relative = path.resolve().relative_to(repo_root).as_posix()
    except (OSError, ValueError):
        return False
    try:
        revisions = subprocess.run(
            ["git", "rev-list", "--all", "--", relative], cwd=repo_root,
            capture_output=True, text=True, encoding="utf-8", errors="replace", check=True,
        ).stdout.splitlines()
        for revision in revisions:
            version = subprocess.run(
                ["git", "show", f"{revision}:{relative}"], cwd=repo_root,
                capture_output=True, check=False,
            )
            if version.returncode == 0 and hashlib.sha256(version.stdout).hexdigest().casefold() == expected_hash.casefold():
                return True
    except (OSError, subprocess.SubprocessError):
        return False
    return False


def verified_prior_completions(
    manifests: list[Path],
    source_root: Path,
    candidate_by_path: dict[str, dict[str, Any]],
    workers: int,
    allowed_statuses: set[str] | None = None,
) -> tuple[set[str], list[dict[str, Any]]]:
    reuse_statuses = allowed_statuses or {"complete"}
    reusable: set[str] = set()
    facts: list[dict[str, Any]] = []
    repo_root = Path(__file__).resolve().parents[3]
    for manifest_path in manifests:
        data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        if data.get("schema") == BATCH_SCHEMA and isinstance(data.get("entries"), list):
            records = data["entries"]
            output_root = Path(data["config"]["output_root"]).resolve(strict=True)
            source_root_in_manifest = Path(data["config"]["source_root"]).resolve(strict=True)
            tools = data.get("config", {}).get("tools", [])
        elif data.get("schema") == RUN_SCHEMA and data.get("route_id") == ROUTE_ID and isinstance(data.get("records"), list):
            records = data["records"]
            output_root = Path(data["output_root"]).resolve(strict=True)
            source_root_in_manifest = Path(data["source_root"]).resolve(strict=True)
            tools = data.get("tools", [])
        else:
            raise ValueError(f"not native Ghidra batch or route evidence: {manifest_path}")
        if source_root_in_manifest != source_root:
            raise ValueError(f"prior batch source root differs: {manifest_path}")
        tools_valid = bool(tools) and all(
            isinstance(tool, dict)
            and isinstance(tool.get("path"), str)
            and isinstance(tool.get("sha256"), str)
            and historical_tool_hash_exists(tool["path"], tool["sha256"], str(repo_root))
            for tool in tools
        )
        matched = 0
        rejected = 0
        manifest_hash = sha256(manifest_path)
        if not tools_valid:
            complete_count = sum(entry.get("status") == "complete" for entry in records)
            facts.append({
                "manifest": str(manifest_path.resolve()), "manifest_sha256": manifest_hash,
                "tool_versions_verified": sum(
                    isinstance(tool, dict) and isinstance(tool.get("path"), str) and isinstance(tool.get("sha256"), str)
                    and historical_tool_hash_exists(tool["path"], tool["sha256"], str(repo_root)) for tool in tools
                ),
                "tool_versions_declared": len(tools), "verified_complete_sources": 0,
                "not_reused": complete_count, "reused_outputs_rejected_before_rehash": True,
            })
            continue
        complete_records = [entry for entry in records if entry.get("status") in reuse_statuses]

        def verify_entry(entry: dict[str, Any]) -> tuple[str, bool]:
            relative = str(entry.get("source_relative_path", ""))
            key = relative.casefold()
            candidate = candidate_by_path.get(key)
            if candidate is None or str(entry.get("source_sha256", "")).casefold() != str(candidate.get("source_sha256", "")).casefold():
                return key, False
            try:
                source = source_root.joinpath(*safe_relative(relative).parts).resolve(strict=True)
                source.relative_to(source_root)
                if source.stat().st_size != entry.get("source_size_bytes") or sha256(source).casefold() != str(entry["source_sha256"]).casefold():
                    return key, False
                outputs = entry.get("outputs")
                if not isinstance(outputs, list) or not outputs:
                    return key, False
                for output in outputs:
                    output_path = output_root.joinpath(*safe_relative(output.get("path")).parts).resolve(strict=True)
                    output_path.relative_to(output_root)
                    if output_path.stat().st_size != output.get("size_bytes") or sha256(output_path).casefold() != str(output.get("sha256", "")).casefold():
                        return key, False
                return key, True
            except (OSError, ValueError, TypeError, KeyError):
                return key, False

        with ThreadPoolExecutor(max_workers=workers) as executor:
            verified = list(executor.map(verify_entry, complete_records))
        for key, valid in verified:
            if valid and tools_valid:
                reusable.add(key)
                matched += 1
            else:
                rejected += 1
        facts.append({"manifest": str(manifest_path.resolve()), "manifest_sha256": manifest_hash, "tool_versions_verified": sum(
            isinstance(tool, dict) and isinstance(tool.get("path"), str) and isinstance(tool.get("sha256"), str) and historical_tool_hash_exists(tool["path"], tool["sha256"], str(repo_root)) for tool in tools
        ), "tool_versions_declared": len(tools), "verified_complete_sources": matched, "not_reused": rejected})
    return reusable, facts


def split_balanced(rows: list[dict[str, Any]], workers: int, order: str = "largest-first") -> list[list[dict[str, Any]]]:
    bins: list[tuple[int, int, list[dict[str, Any]]]] = [(0, index, []) for index in range(workers)]
    heapq.heapify(bins)
    for row in sorted(rows, key=lambda item: (-int(item.get("size_bytes", 0)), str(item["relative_path"]).casefold())):
        total, index, items = heapq.heappop(bins)
        items.append(row)
        heapq.heappush(bins, (total + max(1, int(row.get("size_bytes", 0))), index, items))
    shards = [items for _, _, items in sorted(bins, key=lambda item: item[1])]
    if order == "smallest-first":
        for shard in shards:
            shard.sort(key=lambda item: (int(item.get("size_bytes", 0)), str(item["relative_path"]).casefold()))
    return shards


def parse_memory_limit(value: str) -> int:
    match = re.fullmatch(r"([1-9][0-9]*)([KMG])", value, re.IGNORECASE)
    if not match:
        raise ValueError(f"invalid memory limit: {value}")
    return int(match.group(1)) * {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}[match.group(2).upper()]


def available_physical_memory() -> int | None:
    if sys.platform == "win32":
        class MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        status = MemoryStatusEx()
        status.dwLength = ctypes.sizeof(status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullAvailPhys)
        return None
    if hasattr(__import__("os"), "sysconf"):
        import os
        try:
            return int(os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"))
        except (OSError, ValueError):
            return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path, help="New common root; one isolated child output directory per worker")
    parser.add_argument("--project-root", required=True, type=Path, help="New common root; one isolated Ghidra project per worker")
    parser.add_argument("--manifest", required=True, type=Path, help="Coordinator checkpoint outside output-root and project-root")
    parser.add_argument("--ghidra-install", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=2, help="Concurrent isolated Ghidra batch processes (default: 2)")
    parser.add_argument("--max-memory-per-worker", default="4G", help="Per-process Ghidra heap cap (default: 4G)")
    parser.add_argument("--oom-retry-memory-per-worker", help="Optional larger heap for one retry after an explicit Java heap OOM")
    parser.add_argument("--max-cpu-per-worker", type=int, help="Per-process headless CPU-core cap; defaults to logical CPU count divided by workers")
    parser.add_argument("--verification-workers", type=int, default=8, help="Concurrent module-output rehash workers for reuse verification (default: 8)")
    parser.add_argument("--decompile-timeout-seconds", type=int, default=60)
    parser.add_argument("--reuse-complete-batch", type=Path, action="append", default=[], help="Prior native batch whose verified records may be rehashed and reused")
    parser.add_argument("--reuse-complete-run", type=Path, action="append", default=[], help="Prior native route-run evidence whose verified records may be rehashed and reused")
    parser.add_argument("--reuse-statuses", default="complete", help="Comma-separated statuses eligible for verified reuse (default: complete; optional: complete,partial)")
    parser.add_argument("--order", choices=("largest-first", "smallest-first"), default="largest-first", help="Per-worker execution order after size-balanced sharding (default: largest-first)")
    parser.add_argument("--max-source-bytes", type=int, help="Optional upper bound on source binary size in bytes to isolate mega-binaries")
    parser.add_argument("--min-source-bytes", type=int, help="Optional lower bound on source binary size in bytes")
    parser.add_argument("--resume", action="store_true", help="Resume this coordinator with the same coverage and worker configuration")
    args = parser.parse_args()

    if not 1 <= args.workers <= 8:
        parser.error("workers must be between 1 and 8")
    if not re.fullmatch(r"[1-9][0-9]*[KMG]", args.max_memory_per_worker, re.IGNORECASE):
        parser.error("max-memory-per-worker must be a positive integer followed by K, M, or G")
    if args.oom_retry_memory_per_worker and not re.fullmatch(r"[1-9][0-9]*[KMG]", args.oom_retry_memory_per_worker, re.IGNORECASE):
        parser.error("oom-retry-memory-per-worker must be a positive integer followed by K, M, or G")
    if args.oom_retry_memory_per_worker and parse_memory_limit(args.oom_retry_memory_per_worker) <= parse_memory_limit(args.max_memory_per_worker):
        parser.error("oom-retry-memory-per-worker must be larger than max-memory-per-worker")
    available_memory = available_physical_memory()
    requested_memory = args.workers * parse_memory_limit(args.oom_retry_memory_per_worker or args.max_memory_per_worker)
    reserve_memory = 4 * (1 << 30)
    if available_memory is not None and requested_memory + reserve_memory > available_memory:
        parser.error(f"worker heap caps plus 4 GiB reserve exceed available RAM ({available_memory // (1 << 30)} GiB available)")
    if args.max_cpu_per_worker is not None and args.max_cpu_per_worker < 1:
        parser.error("max-cpu-per-worker must be a positive integer")
    if not 1 <= args.verification_workers <= 32:
        parser.error("verification-workers must be between 1 and 32")
    if not 1 <= args.decompile_timeout_seconds <= 3600:
        parser.error("decompile-timeout-seconds must be between 1 and 3600")

    coverage_path = args.coverage_report.resolve(strict=True)
    coverage = json.loads(coverage_path.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "extraction-route-coverage-v1":
        parser.error("coverage report schema must be extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    ghidra = args.ghidra_install.resolve(strict=True)
    batch_script = Path(__file__).with_name("analyze_native_batch_with_ghidra.py").resolve(strict=True)
    if not (ghidra / "support" / "analyzeHeadless.bat").is_file():
        parser.error("Ghidra headless launcher is missing")
    coverage_sha = sha256(coverage_path)

    reuse_statuses = {s.strip() for s in args.reuse_statuses.split(",") if s.strip()}
    if not reuse_statuses or not reuse_statuses <= {"complete", "partial"}:
        parser.error("--reuse-statuses may only contain 'complete' and/or 'partial'")
    candidates = [row for row in coverage.get("files", []) if ROUTE_ID in row.get("available_routes", [])]
    if args.max_source_bytes is not None:
        candidates = [row for row in candidates if int(row.get("size_bytes", 0)) <= args.max_source_bytes]
    if args.min_source_bytes is not None:
        candidates = [row for row in candidates if int(row.get("size_bytes", 0)) >= args.min_source_bytes]
    candidate_by_path = {str(row["relative_path"]).casefold(): row for row in candidates}
    if len(candidate_by_path) != len(candidates):
        parser.error("coverage contains case-insensitive duplicate Ghidra source paths")
    reusable, reuse_facts = verified_prior_completions(
        [p.resolve(strict=True) for p in [*args.reuse_complete_batch, *args.reuse_complete_run]],
        source_root,
        candidate_by_path,
        args.verification_workers,
        allowed_statuses=reuse_statuses,
    )
    pending = [row for row in candidates if str(row["relative_path"]).casefold() not in reusable]
    if not pending:
        parser.error("all Ghidra candidates already have verified complete output records")

    cpu_limit = args.max_cpu_per_worker
    if cpu_limit is None:
        cpu_limit = max(1, (os_cpu_count() or args.workers) // args.workers)
    output_root = args.output_root.resolve()
    project_root = args.project_root.resolve()
    manifest_path = args.manifest.resolve()
    if output_root == project_root or output_root in project_root.parents or project_root in output_root.parents:
        parser.error("output-root and project-root must be separate, non-nested roots")
    if output_root in manifest_path.parents or project_root in manifest_path.parents:
        parser.error("coordinator manifest must be outside output-root and project-root")

    shard_rows = [rows for rows in split_balanced(pending, args.workers, order=args.order) if rows]
    control_root = manifest_path.parent / (manifest_path.stem + "_control")
    config = {
        "coverage_report": str(coverage_path), "coverage_sha256": coverage_sha,
        "source_root": str(source_root), "output_root": str(output_root),
        "project_root": str(project_root), "ghidra_install": str(ghidra),
        "workers": args.workers, "max_memory_per_worker": args.max_memory_per_worker,
        "max_cpu_per_worker": cpu_limit, "decompile_timeout_seconds": args.decompile_timeout_seconds,
        "verification_workers": args.verification_workers,
        "order": args.order,
        "reuse_statuses": sorted(reuse_statuses),
        "reused_complete_sources": sorted(reusable), "reuse_manifests": reuse_facts,
        "pending_sources": [str(row["relative_path"]) for row in pending],
        "tool_sha256": sha256(batch_script),
    }
    if args.max_source_bytes is not None:
        config["max_source_bytes"] = args.max_source_bytes
    if args.min_source_bytes is not None:
        config["min_source_bytes"] = args.min_source_bytes
    if args.oom_retry_memory_per_worker:
        config["oom_retry_memory_per_worker"] = args.oom_retry_memory_per_worker
    if args.resume:
        if not manifest_path.is_file():
            parser.error("--resume requires an existing coordinator manifest")
        state = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        if state.get("schema") != PARALLEL_SCHEMA or state.get("config") != config:
            parser.error("existing coordinator does not match source, tools, or worker settings")
        if not control_root.is_dir():
            parser.error("coordinator control directory is missing")
    else:
        if manifest_path.exists() or control_root.exists() or output_root.exists() or project_root.exists():
            parser.error("refusing to overwrite existing coordinator/output/project directories")
        control_root.mkdir(parents=True, exist_ok=False)
        output_root.mkdir(parents=True, exist_ok=False)
        project_root.mkdir(parents=True, exist_ok=False)
        state = {
            "schema": PARALLEL_SCHEMA, "run_id": "autocad-native-ghidra-parallel-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
            "generated_utc": now(), "status": "running", "config": config, "workers": [],
        }
        for index, rows in enumerate(shard_rows, 1):
            shard_path = control_root / f"worker_{index:02d}.coverage.json"
            shard = copy.deepcopy(coverage)
            shard["files"] = rows
            shard["summary"] = {**shard.get("summary", {}), "source_files_examined": len(rows), "parallel_shard": index, "parallel_shard_count": len(shard_rows)}
            write_json(shard_path, shard)
            child_output = output_root / f"worker_{index:02d}"
            child_project = project_root / f"worker_{index:02d}"
            child_manifest = control_root / f"worker_{index:02d}.manifest.json"
            state["workers"].append({"index": index, "source_count": len(rows), "source_size_bytes": sum(int(row.get("size_bytes", 0)) for row in rows), "coverage_shard": str(shard_path), "coverage_sha256": sha256(shard_path), "output_root": str(child_output), "project_root": str(child_project), "manifest": str(child_manifest), "status": "pending"})
        write_json(manifest_path, state)

    def run_worker(worker: dict[str, Any]) -> tuple[int, str]:
        child_manifest = Path(worker["manifest"])
        route_manifest = control_root / f"worker_{int(worker['index']):02d}.route-run.json"
        stdout_path = control_root / f"worker_{int(worker['index']):02d}.stdout.log"
        stderr_path = control_root / f"worker_{int(worker['index']):02d}.stderr.log"
        command = [sys.executable, str(batch_script),
                   "--coverage-report", worker["coverage_shard"],
                   "--output-root", worker["output_root"], "--project-root", worker["project_root"],
                   "--manifest", worker["manifest"], "--ghidra-install", str(ghidra),
                   "--max-memory", args.max_memory_per_worker, "--max-cpu", str(cpu_limit),
                   "--decompile-timeout-seconds", str(args.decompile_timeout_seconds)]
        if args.oom_retry_memory_per_worker:
            command.extend(["--oom-retry-memory", args.oom_retry_memory_per_worker])
        if child_manifest.is_file():
            command.append("--resume")
        with stdout_path.open("a", encoding="utf-8", errors="replace") as out_stream, stderr_path.open("a", encoding="utf-8", errors="replace") as err_stream:
            result = subprocess.run(command, stdout=out_stream, stderr=err_stream, check=False)
        child = json.loads(child_manifest.read_text(encoding="utf-8-sig")) if child_manifest.is_file() else {}
        normalized_records = []
        for entry in child.get("entries", []):
            rec = dict(entry)
            if not rec.get("scope"):
                inv = rec.get("function_inventory") or {}
                rec["scope"] = (
                    "Ghidra headless static decompilation of native binary functions and strings "
                    f"(function_inventory={json.dumps(inv, ensure_ascii=False, sort_keys=True)}); "
                    "static pseudocode is not original source recovery."
                )
            normalized_records.append(rec)
        base_run_id = child.get("run_id") or f"parallel-worker-{worker['index']}"
        route = {
            "schema": RUN_SCHEMA, "run_id": f"{base_run_id}-w{int(worker['index']):02d}",
            "route_id": ROUTE_ID, "source_root": str(source_root), "output_root": worker["output_root"],
            "tools": child.get("config", {}).get("tools", []),
            "records": normalized_records, "completed_utc": child.get("completed_utc"),
        }
        write_json(route_manifest, route)
        return result.returncode, str(route_manifest)

    worker_results: dict[int, tuple[int, str]] = {}
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {}
        for worker in state["workers"]:
            if worker.get("status") == "complete":
                continue
            worker["status"] = "running"
            worker["started_utc"] = worker.get("started_utc") or now()
            write_json(manifest_path, state)
            futures[executor.submit(run_worker, worker)] = worker
        for future in as_completed(futures):
            worker = futures[future]
            try:
                code, route_manifest = future.result()
                worker["exit_code"] = code
                worker["route_run_manifest"] = route_manifest
                worker["status"] = "complete" if code in (0, 2) else "failed"
                worker["completed_utc"] = now()
                worker_results[int(worker["index"])] = (code, route_manifest)
            except Exception as error:
                worker["status"] = "failed"
                worker["error"] = f"{type(error).__name__}: {error}"
                worker["completed_utc"] = now()
            write_json(manifest_path, state)

    route_counts = {"complete": len(reusable), "partial": 0, "failed": 0, "running": 0}
    for worker in state["workers"]:
        child_path = Path(worker["manifest"])
        if not child_path.is_file():
            continue
        child = json.loads(child_path.read_text(encoding="utf-8-sig"))
        for entry in child.get("entries", []):
            status = entry.get("status")
            if status in route_counts and status in ("complete", "partial", "failed", "running"):
                route_counts[status] += 1
    state["completed_utc"] = now()
    state["status"] = "finished" if all(worker.get("status") == "complete" for worker in state["workers"]) else "incomplete"
    state["summary"] = {
        "candidate_sources": len(candidates), "verified_reused_complete_sources": len(reusable),
        "scheduled_sources": len(pending), "worker_count": len(state["workers"]),
        "route_status_counts": route_counts,
        "route_run_manifests": [worker.get("route_run_manifest") for worker in state["workers"] if worker.get("route_run_manifest")],
    }
    write_json(manifest_path, state)
    print(json.dumps({"status": state["status"], **state["summary"], "manifest": str(manifest_path)}, ensure_ascii=False))
    return 0 if state["status"] == "finished" and route_counts["partial"] == 0 and route_counts["failed"] == 0 else 2


def os_cpu_count() -> int | None:
    import os
    return os.cpu_count()


if __name__ == "__main__":
    raise SystemExit(main())
