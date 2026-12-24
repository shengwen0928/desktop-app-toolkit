#!/usr/bin/env python3
"""Generic Large-Binary Low-Memory Multi-Threaded Streaming Ghidra Decompiler.

Designed for giant native monoliths (50 MB–500 MB+, e.g. Chromium/QtWebEngine,
Electron, Unreal, Unity GameAssembly) that OOM or stall under single-threaded
default Ghidra headless settings:
  1. Applies `TuneLargeBinaryAnalysis.java` (`-preScript`) to disable OOM/quadratic
     analyzers while keeping PE/ELF/Mach-O exception unwinding, entry disassembly,
     demangling, strings, and call cross-references.
  2. Runs `ExportNativeAuditStreaming.java` (`-postScript`) using a single-JVM
     shared Program + N-thread `DecompInterface` pool with periodic decompiler
     recycling, 256-bucket NTFS subdirectories, crash-safe resume, and automatic
     disassembly fallback for any unavailable function.
  3. Supports `--resume-existing-project` to skip import/analysis when the
     retained Ghidra project already exists (`-process <name> -noanalysis`).
  4. Multithreaded SHA-256 verification and export of a standard
     `toolkit-extraction-run-v1` manifest (`ghidra-native-static-decompiler`).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

csv.field_size_limit(100_000_000)

RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "ghidra-native-static-decompiler"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_output_item(args: tuple[Path, Path]) -> dict[str, Any]:
    fp, root = args
    return {
        "path": fp.resolve().relative_to(root).as_posix(),
        "size_bytes": fp.stat().st_size,
        "sha256": sha256_file(fp),
    }


def summarize_functions_tsv(tsv_path: Path) -> dict[str, Any]:
    status_counts: Counter[str] = Counter()
    managed_rows = 0
    bad_insn_rows = 0
    total = 0
    with tsv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        for row in reader:
            total += 1
            st = (row.get("decompile_status") or "unknown").strip()
            status_counts[st] += 1
            if (row.get("contains_managed_clr_marker") or "").strip().lower() == "true":
                managed_rows += 1
            if (row.get("contains_bad_instruction_marker") or "").strip().lower() == "true":
                bad_insn_rows += 1
    return {
        "total_functions": total,
        "decompile_status_counts": dict(status_counts),
        "managed_clr_marker_rows": managed_rows,
        "bad_instruction_marker_rows": bad_insn_rows,
        "marker_fields_missing_rows": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="Real PE/ELF/Mach-O large binary")
    parser.add_argument("--source-root", required=True, type=Path, help="Application source root")
    parser.add_argument("--output-root", required=True, type=Path, help="Output directory (supports crash-safe resume)")
    parser.add_argument("--project-dir", required=True, type=Path, help="Retained Ghidra project directory")
    parser.add_argument("--project-name", required=True, help="Ghidra project name")
    parser.add_argument("--manifest", required=True, type=Path, help="Output toolkit-extraction-run-v1 manifest")
    parser.add_argument(
        "--ghidra-install",
        type=Path,
        default=Path(os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME") or "ghidra"),
        help="Ghidra installation directory (or set GHIDRA_INSTALL_DIR / GHIDRA_HOME)",
    )
    parser.add_argument("--max-memory", default="14G", help="JVM max heap (default 14G)")
    parser.add_argument("--max-cpu", type=int, default=8, help="Max CPU cores for analysis")
    parser.add_argument("--threads", type=int, default=6, help="Parallel DecompInterface threads (default 6)")
    parser.add_argument("--decompile-timeout-seconds", type=int, default=20, help="Per-function decompile timeout (default 20)")
    parser.add_argument("--recycle-every", type=int, default=1500, help="Recycle DecompInterface every N functions")
    parser.add_argument("--resume-existing-project", action="store_true", help="Process already-imported/analyzed Ghidra project with -noanalysis")
    parser.add_argument("--hash-workers", type=int, default=12, help="Threads for final output SHA-256 verification")
    parser.add_argument("--run-id", default="native-large-binary-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    binary = args.binary.resolve(strict=True)
    source_root = args.source_root.resolve(strict=True)
    rel_source = binary.relative_to(source_root).as_posix()
    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    project_dir = args.project_dir.resolve()
    project_dir.mkdir(parents=True, exist_ok=True)

    ghidra = args.ghidra_install.resolve(strict=True)
    headless = ghidra / "support" / "analyzeHeadless.bat"
    script_dir = Path(__file__).resolve().parent / "ghidra"
    tune_script = script_dir / "TuneLargeBinaryAnalysis.java"
    export_script = script_dir / "ExportNativeAuditStreaming.java"
    for req in (headless, tune_script, export_script):
        if not req.is_file():
            parser.error(f"missing required Ghidra component: {req}")

    ghidra_log = output_root / f"{binary.stem}.ghidra.log"
    cmd = [
        str(headless),
        str(project_dir),
        args.project_name,
        "-log",
        str(ghidra_log),
        "-scriptPath",
        str(script_dir),
    ]
    if args.resume_existing_project:
        cmd.extend(["-process", binary.name, "-noanalysis"])
    else:
        cmd.extend(["-import", str(binary), "-preScript", tune_script.name])
    cmd.extend([
        "-postScript",
        export_script.name,
        str(output_root),
        str(args.decompile_timeout_seconds),
        str(args.threads),
        str(args.recycle_every),
        "-max-cpu",
        str(args.max_cpu),
    ])

    env = os.environ.copy()
    env["GHIDRA_HEADLESS_MAXMEM"] = args.max_memory
    print(f"Launching large-binary Ghidra streaming decompiler for {rel_source} (heap={args.max_memory}, threads={args.threads})...", flush=True)
    proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        print(f"Ghidra exited with code {proc.returncode}; see {ghidra_log}", file=sys.stderr)
        return proc.returncode

    tsv_path = output_root / "functions.tsv"
    str_path = output_root / "strings.tsv"
    if not tsv_path.is_file() or not str_path.is_file():
        print("Required functions.tsv or strings.tsv missing after Ghidra run", file=sys.stderr)
        return 3

    inv = summarize_functions_tsv(tsv_path)
    all_files = sorted(p for p in output_root.rglob("*") if p.is_file())
    print(f"Hashing {len(all_files)} output files with {args.hash_workers} threads...", flush=True)
    with ThreadPoolExecutor(max_workers=args.hash_workers) as ex:
        outputs = list(ex.map(hash_output_item, ((p, output_root) for p in all_files)))

    unavail = inv["decompile_status_counts"].get("unavailable", 0)
    comp = inv["decompile_status_counts"].get("complete", 0)
    status = "complete" if unavail == 0 and inv["bad_instruction_marker_rows"] == 0 else "partial"

    this_script = Path(__file__).resolve()
    manifest = {
        "schema": RUN_SCHEMA,
        "run_id": args.run_id,
        "route_id": ROUTE_ID,
        "source_root": str(source_root),
        "output_root": str(output_root),
        "generated_utc": now_utc(),
        "tools": [
            {"path": str(this_script), "sha256": sha256_file(this_script)},
            {"path": str(tune_script), "sha256": sha256_file(tune_script)},
            {"path": str(export_script), "sha256": sha256_file(export_script)},
        ],
        "records": [
            {
                "source_relative_path": rel_source,
                "source_size_bytes": binary.stat().st_size,
                "source_sha256": sha256_file(binary),
                "status": status,
                "scope": (
                    f"Large-binary streaming Ghidra decompilation ({args.threads} threads, tuned analyzers, "
                    f"inline fallback disassembly): {comp} complete, {unavail} fallback-asm, "
                    f"{inv['bad_instruction_marker_rows']} bad-instruction markers across {inv['total_functions']} functions."
                ),
                "function_inventory": inv,
                "outputs": outputs,
            }
        ],
    }
    out_m = args.manifest.resolve()
    out_m.parent.mkdir(parents=True, exist_ok=True)
    out_m.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "run_id": args.run_id,
        "binary": rel_source,
        "status": status,
        "function_inventory": inv,
        "hashed_outputs": len(outputs),
        "manifest": str(out_m),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
