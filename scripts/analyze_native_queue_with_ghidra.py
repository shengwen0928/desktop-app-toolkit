#!/usr/bin/env python3
"""Generic Multi-Root Native Binary Queue Ghidra Decompiler.

Reads one or more native binary queue JSON files (such as `external_native_queue.json`
produced by `unpack_external_components.py`), deduplicates targets by exact SHA-256,
and runs `ExportNativeAuditStreaming.java` across a bounded parallel worker pool.

Key capabilities:
  - Works on native binaries scattered across arbitrary install roots (Common Files,
    Plugins, Shared SDKs, etc.) without requiring a single monolithic source root.
  - Uses `ExportNativeAuditStreaming.java` so every function receives either full C
    decompilation (`.c`) or automatic instruction disassembly + raw hex fallback
    (`.fallback.asm`), ensuring 0 blank functions.
  - Crash-safe, thread-safe checkpointing after every completed binary; re-running
    skips already-verified entries whose source SHA-256 and output files match.
  - Full SHA-256 provenance manifest (`toolkit-external-native-ghidra-v1`) recording
    tool hashes, source hashes, output file hashes, and per-binary function stats.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

csv.field_size_limit(100_000_000)

SCHEMA = "toolkit-external-native-ghidra-v1"
SCRIPT_DIR = Path(__file__).resolve().parent
GHIDRA_SCRIPT_DIR = SCRIPT_DIR / "ghidra"
EXPORT_SCRIPT = "ExportNativeAuditStreaming.java"
TUNE_SCRIPT = "TuneLargeBinaryAnalysis.java"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for attempt in range(12):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 11:
                raise
            time.sleep(min(0.5, 0.05 * (attempt + 1)))


def find_analyze_headless(ghidra_install: Path) -> Path:
    for rel in ("support/analyzeHeadless.bat", "support/analyzeHeadless"):
        cand = ghidra_install / rel
        if cand.is_file():
            return cand
    for cand in ghidra_install.glob("*/support/analyzeHeadless.bat"):
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"analyzeHeadless not found under {ghidra_install}")


def safe_slug(label: str, rel_path: str, short_hash: str) -> str:
    raw = f"{label}__{rel_path}"
    clean = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_")
    if len(clean) > 84:
        clean = clean[:84]
    return f"{clean}__{short_hash[:8]}"


def scan_binary_outputs(out_dir: Path, output_root: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    root_res = output_root.resolve()
    files = sorted(p for p in out_dir.rglob("*") if p.is_file())

    def hash_one(fp: Path) -> dict[str, Any]:
        return {
            "path": fp.resolve().relative_to(root_res).as_posix(),
            "size_bytes": fp.stat().st_size,
            "sha256": sha256_file(fp),
        }

    with ThreadPoolExecutor(max_workers=8) as hpool:
        outputs = list(hpool.map(hash_one, files))

    status_counts: dict[str, int] = {}
    fallback_count = 0
    tsv = out_dir / "functions.tsv"
    if tsv.is_file():
        with tsv.open("r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                st = row.get("decompile_status", "missing") or "missing"
                status_counts[st] = status_counts.get(st, 0) + 1
                if str(row.get("fallback_asm_file", "")).strip() or str(row.get("decompile_file", "")).endswith(".fallback.asm"):
                    fallback_count += 1

    string_rows = 0
    stsv = out_dir / "strings.tsv"
    if stsv.is_file():
        with stsv.open("r", encoding="utf-8-sig") as f:
            string_rows = max(0, sum(1 for _ in f) - 1)

    return outputs, {
        "functions_total": sum(status_counts.values()),
        "decompile_status_counts": status_counts,
        "fallback_asm_files": fallback_count,
        "string_rows": string_rows,
        "output_file_count": len(outputs),
        "output_bytes": sum(o["size_bytes"] for o in outputs),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queue-json", type=Path, action="append", required=True, help="Queue JSON (external_native_queue.json)")
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--ghidra-install", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--threads", type=int, default=2, help="DecompInterface worker threads inside each Ghidra JVM")
    parser.add_argument("--max-memory", default="4G")
    parser.add_argument("--max-cpu", type=int, default=2)
    parser.add_argument("--decompile-timeout-seconds", type=int, default=25)
    parser.add_argument("--recycle-every", type=int, default=1500)
    parser.add_argument("--large-threshold-mb", type=float, default=0.5, help="Enable TuneLargeBinaryAnalysis preScript above this size (disables redundant double-decompile analyzers)")
    parser.add_argument("--min-bytes", type=int, default=0, help="Only process binaries with size >= min-bytes")
    parser.add_argument("--max-bytes", type=int, default=0, help="Only process binaries with size <= max-bytes (0 = unlimited)")
    parser.add_argument("--keep-projects", action="store_true", help="Retain temporary Ghidra projects on disk after export")
    parser.add_argument("--run-id", default="external-native-ghidra-queue")
    args = parser.parse_args()

    headless = find_analyze_headless(args.ghidra_install.resolve(strict=True))
    output_root = args.output_root.resolve()
    project_root = args.project_root.resolve()
    manifest_path = args.manifest.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    project_root.mkdir(parents=True, exist_ok=True)

    # Load and deduplicate queue items by SHA-256
    queue_items: list[dict[str, Any]] = []
    seen_sha: set[str] = set()
    for qp in args.queue_json:
        data = json.loads(qp.resolve(strict=True).read_text(encoding="utf-8-sig"))
        for it in data.get("items", []):
            h = str(it.get("sha256", "")).lower()
            fp = Path(it["full_path"])
            if not fp.is_file():
                continue
            if not h:
                h = sha256_file(fp)
            if h in seen_sha:
                continue
            sz = fp.stat().st_size
            if args.min_bytes > 0 and sz < args.min_bytes:
                continue
            if args.max_bytes > 0 and sz > args.max_bytes:
                continue
            seen_sha.add(h)
            entry = dict(it)
            entry["sha256"] = h
            entry["size_bytes"] = sz
            queue_items.append(entry)

    # Sort smallest first so fast binaries complete and checkpoint immediately
    queue_items.sort(key=lambda x: (x["size_bytes"], x["full_path"].casefold()))

    # Load existing manifest for crash-safe resume
    existing_records: dict[str, dict[str, Any]] = {}
    if manifest_path.is_file():
        try:
            prev = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            for rec in prev.get("records", []):
                h = str(rec.get("source_sha256", "")).lower()
                if h and rec.get("status") == "complete":
                    # Quick existence verification of outputs
                    outs = rec.get("outputs", [])
                    if outs and all((output_root / o["path"]).is_file() for o in outs[:5]):
                        existing_records[h] = rec
        except Exception:
            pass

    tools_info = [
        {"name": Path(__file__).name, "path": str(Path(__file__).resolve()), "sha256": sha256_file(Path(__file__).resolve())},
        {"name": EXPORT_SCRIPT, "path": str((GHIDRA_SCRIPT_DIR / EXPORT_SCRIPT).resolve()), "sha256": sha256_file(GHIDRA_SCRIPT_DIR / EXPORT_SCRIPT)},
        {"name": TUNE_SCRIPT, "path": str((GHIDRA_SCRIPT_DIR / TUNE_SCRIPT).resolve()), "sha256": sha256_file(GHIDRA_SCRIPT_DIR / TUNE_SCRIPT)},
    ]

    lock = threading.Lock()
    records_by_sha: dict[str, dict[str, Any]] = dict(existing_records)
    pending = [it for it in queue_items if it["sha256"] not in records_by_sha]
    print(f"Queue total={len(queue_items)}, resumed={len(existing_records)}, pending={len(pending)}", flush=True)

    def save_checkpoint() -> None:
        ordered = [records_by_sha[it["sha256"]] for it in queue_items if it["sha256"] in records_by_sha]
        ok_cnt = sum(1 for r in ordered if r.get("status") == "complete")
        err_cnt = sum(1 for r in ordered if r.get("status") != "complete")
        tot_funcs = sum(r.get("stats", {}).get("functions_total", 0) for r in ordered)
        tot_fb = sum(r.get("stats", {}).get("fallback_asm_files", 0) for r in ordered)
        payload = {
            "schema": SCHEMA,
            "run_id": args.run_id,
            "updated_utc": now_utc(),
            "output_root": str(output_root),
            "tools": tools_info,
            "summary": {
                "queue_total": len(queue_items),
                "processed": len(ordered),
                "complete": ok_cnt,
                "failed": err_cnt,
                "functions_total": tot_funcs,
                "fallback_asm_total": tot_fb,
            },
            "records": ordered,
        }
        write_json_atomic(manifest_path, payload)

    def process_one(idx: int, it: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        src = Path(it["full_path"]).resolve(strict=True)
        src_sha = sha256_file(src)
        src_size = src.stat().st_size
        slug = safe_slug(it.get("label", "ext"), it.get("relative_path", src.name), src_sha)
        out_dir = output_root / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        pdir = project_root / slug
        if pdir.exists():
            shutil.rmtree(pdir, ignore_errors=True)
        pdir.mkdir(parents=True, exist_ok=True)
        pname = f"ext_{src_sha[:12]}"
        log_path = out_dir / "ghidra.log"

        # Windows analyzeHeadless.bat breaks on paths containing cmd.exe batch metacharacters such as '(' or ')' (e.g. Program Files (x86)).
        # Stage a hash-verified temporary copy inside the clean project directory when needed.
        import_path = src
        if any(ch in str(src) for ch in "()&%^!;,"):
            staged = pdir / src.name
            shutil.copy2(src, staged)
            if sha256_file(staged) != src_sha:
                raise RuntimeError(f"staged copy hash mismatch for {src}")
            import_path = staged

        cmd = [
            str(headless),
            str(pdir),
            pname,
            "-import", str(import_path),
            "-overwrite",
            "-scriptPath", str(GHIDRA_SCRIPT_DIR),
            "-max-cpu", str(args.max_cpu),
        ]
        if src_size >= int(args.large_threshold_mb * 1024 * 1024):
            cmd += ["-preScript", TUNE_SCRIPT]
        cmd += [
            "-postScript", EXPORT_SCRIPT,
            str(out_dir),
            str(args.decompile_timeout_seconds),
            str(args.threads),
            str(args.recycle_every),
        ]
        if not args.keep_projects:
            cmd.append("-deleteProject")

        env = os.environ.copy()
        env["MAXMEM"] = args.max_memory
        with log_path.open("w", encoding="utf-8", errors="replace") as lf:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=subprocess.STDOUT,
                env=env,
                check=False,
            )

        if not args.keep_projects:
            shutil.rmtree(pdir, ignore_errors=True)

        tsv_ok = (out_dir / "functions.tsv").is_file() and (out_dir / "strings.tsv").is_file()
        outputs, stats = scan_binary_outputs(out_dir, output_root)
        status = "complete" if (proc.returncode == 0 and tsv_ok) else "failed"
        elapsed = round(time.perf_counter() - started, 2)
        rec = {
            "label": it.get("label", ""),
            "root": it.get("root", ""),
            "relative_path": it.get("relative_path", src.name),
            "full_path": str(src),
            "slug": slug,
            "source_size_bytes": src_size,
            "source_sha256": src_sha,
            "status": status,
            "exit_code": proc.returncode,
            "elapsed_seconds": elapsed,
            "stats": stats,
            "outputs": outputs,
        }
        with lock:
            records_by_sha[src_sha] = rec
            save_checkpoint()
            done_n = len(records_by_sha)
            print(
                f"[{done_n}/{len(queue_items)}] {status.upper()}: {it.get('label')}/{it.get('relative_path')} "
                f"({round(src_size/1024, 1)} KB, funcs={stats['functions_total']}, fb={stats['fallback_asm_files']}, {elapsed}s)",
                flush=True,
            )
        return rec

    save_checkpoint()
    if pending:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = [pool.submit(process_one, i, it) for i, it in enumerate(pending, start=1)]
            for f in as_completed(futs):
                f.result()

    save_checkpoint()
    final = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    print(json.dumps(final["summary"], ensure_ascii=False, indent=2), flush=True)
    return 0 if final["summary"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
