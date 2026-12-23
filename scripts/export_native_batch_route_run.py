#!/usr/bin/env python3
"""Verify and export toolkit-native-ghidra-batch-v1 entries into toolkit-extraction-run-v1 manifests.

Reads one or more native Ghidra batch manifests, rehashes every source file,
declared tool file (including git history lookup for repo-tracked tools), and
every listed output artifact in parallel, then emits one verified
`toolkit-extraction-run-v1` manifest per input batch (fail-closed: any entry
with mismatched hashes, missing outputs, or unverified tools is excluded and
reported in the summary).
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

BATCH_SCHEMA = "toolkit-native-ghidra-batch-v1"
RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "ghidra-native-static-decompiler"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_rel(value: Any) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError(f"unsafe relative path: {value!r}")
    rel = PurePosixPath(value)
    if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
        raise ValueError(f"unsafe relative path: {value!r}")
    return rel


@functools.lru_cache(maxsize=128)
def verify_tool_hash(tool_path: str, expected_sha256: str, repo_root_text: str) -> bool:
    path = Path(tool_path)
    try:
        if path.is_file() and sha256_file(path).casefold() == expected_sha256.casefold():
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
            ["git", "rev-list", "--all", "--", relative],
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        ).stdout.splitlines()
        for rev in revisions:
            blob = subprocess.run(
                ["git", "show", f"{rev}:{relative}"],
                cwd=repo_root,
                capture_output=True,
                check=False,
            )
            if blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest().casefold() == expected_sha256.casefold():
                return True
    except (OSError, subprocess.SubprocessError):
        return False
    return False


def verify_entry(
    entry: dict[str, Any],
    source_root: Path,
    output_root: Path,
    allowed_statuses: set[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    rel = str(entry.get("source_relative_path", ""))
    status = str(entry.get("status", ""))
    if status not in allowed_statuses:
        return None, {"source_relative_path": rel, "status": status, "reason": "status_filtered"}
    try:
        source_path = source_root.joinpath(*safe_rel(rel).parts).resolve(strict=True)
        source_path.relative_to(source_root)
        expected_src_size = entry.get("source_size_bytes")
        expected_src_sha = str(entry.get("source_sha256", ""))
        if source_path.stat().st_size != expected_src_size or sha256_file(source_path).casefold() != expected_src_sha.casefold():
            return None, {"source_relative_path": rel, "status": status, "reason": "source_hash_or_size_mismatch"}
        outputs = entry.get("outputs")
        if not isinstance(outputs, list) or not outputs:
            return None, {"source_relative_path": rel, "status": status, "reason": "no_outputs"}
        verified_outputs: list[dict[str, Any]] = []
        for out in outputs:
            out_rel = safe_rel(out.get("path"))
            out_path = output_root.joinpath(*out_rel.parts).resolve(strict=True)
            out_path.relative_to(output_root)
            out_size = out.get("size_bytes")
            out_sha = str(out.get("sha256", ""))
            if out_path.stat().st_size != out_size or sha256_file(out_path).casefold() != out_sha.casefold():
                return None, {
                    "source_relative_path": rel,
                    "status": status,
                    "reason": f"output_mismatch:{out_rel.as_posix()}",
                }
            verified_outputs.append({
                "path": out_rel.as_posix(),
                "size_bytes": out_size,
                "sha256": out_sha,
            })
        inv = entry.get("function_inventory") or {}
        scope = (
            "Ghidra headless static decompilation of native binary functions and strings "
            f"(function_inventory={json.dumps(inv, ensure_ascii=False, sort_keys=True)}); "
            "static pseudocode is not original source recovery."
        )
        record = {
            "source_relative_path": rel,
            "source_size_bytes": expected_src_size,
            "source_sha256": expected_src_sha,
            "status": status,
            "scope": scope,
            "function_inventory": inv,
            "outputs": verified_outputs,
        }
        return record, None
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return None, {"source_relative_path": rel, "status": status, "reason": f"error:{exc}"}


def export_one_batch(
    batch_manifest_path: Path,
    out_manifest_path: Path,
    allowed_statuses: set[str],
    workers: int,
    run_id_override: str | None,
) -> dict[str, Any]:
    repo_root = Path(__file__).resolve().parents[3]
    data = json.loads(batch_manifest_path.read_text(encoding="utf-8-sig"))
    if data.get("schema") != BATCH_SCHEMA or not isinstance(data.get("entries"), list):
        raise ValueError(f"not a {BATCH_SCHEMA} manifest: {batch_manifest_path}")
    cfg = data.get("config") or {}
    source_root = Path(cfg["source_root"]).resolve(strict=True)
    output_root = Path(cfg["output_root"]).resolve(strict=True)
    tools = cfg.get("tools", [])
    if not tools:
        raise ValueError(f"no tools declared in {batch_manifest_path}")
    unverified_tools = [
        t for t in tools
        if not (isinstance(t, dict) and isinstance(t.get("path"), str) and isinstance(t.get("sha256"), str)
                and verify_tool_hash(t["path"], t["sha256"], str(repo_root)))
    ]
    if unverified_tools:
        raise ValueError(f"unverified tools in {batch_manifest_path}: {unverified_tools}")

    entries = data["entries"]
    verified_records: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[str] = set()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda e: verify_entry(e, source_root, output_root, allowed_statuses), entries))

    for rec, rej in results:
        if rec is not None:
            key = rec["source_relative_path"].casefold()
            if key in seen:
                rejected.append({"source_relative_path": rec["source_relative_path"], "status": rec["status"], "reason": "duplicate_in_batch"})
                continue
            seen.add(key)
            verified_records.append(rec)
        elif rej is not None:
            rejected.append(rej)

    run_id = run_id_override or f"{data.get('run_id', batch_manifest_path.stem)}-verified-export"
    route_manifest = {
        "schema": RUN_SCHEMA,
        "run_id": run_id,
        "route_id": ROUTE_ID,
        "source_root": str(source_root),
        "output_root": str(output_root),
        "exported_from_batch_manifest": str(batch_manifest_path.resolve()),
        "exported_from_batch_manifest_sha256": sha256_file(batch_manifest_path),
        "exported_utc": now_utc(),
        "allowed_statuses": sorted(allowed_statuses),
        "tools": tools,
        "records": verified_records,
    }
    out_manifest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_manifest_path.with_name(out_manifest_path.name + ".tmp")
    tmp.write_text(json.dumps(route_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(out_manifest_path)

    status_counts: dict[str, int] = {}
    for rec in verified_records:
        st = rec["status"]
        status_counts[st] = status_counts.get(st, 0) + 1
    return {
        "batch_manifest": str(batch_manifest_path.resolve()),
        "output_manifest": str(out_manifest_path.resolve()),
        "output_manifest_sha256": sha256_file(out_manifest_path),
        "run_id": run_id,
        "total_entries_read": len(entries),
        "verified_records_exported": len(verified_records),
        "status_counts": status_counts,
        "rejected_count": len(rejected),
        "rejected_sample": rejected[:20],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-manifest", required=True, type=Path, help="Input toolkit-native-ghidra-batch-v1 manifest")
    parser.add_argument("--out", required=True, type=Path, help="Output toolkit-extraction-run-v1 manifest path")
    parser.add_argument("--statuses", default="complete,partial", help="Comma-separated entry statuses to verify and export (default: complete,partial)")
    parser.add_argument("--workers", type=int, default=8, help="Parallel rehash workers (default: 8)")
    parser.add_argument("--run-id", help="Optional explicit run_id for the exported route-run manifest")
    args = parser.parse_args()

    allowed = {s.strip() for s in args.statuses.split(",") if s.strip()}
    if not allowed or not allowed <= {"complete", "partial"}:
        parser.error("--statuses may only contain 'complete' and/or 'partial'")
    if not 1 <= args.workers <= 32:
        parser.error("--workers must be between 1 and 32")

    summary = export_one_batch(
        args.batch_manifest.resolve(strict=True),
        args.out.resolve(),
        allowed,
        args.workers,
        args.run_id,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
