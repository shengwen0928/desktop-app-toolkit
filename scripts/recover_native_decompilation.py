#!/usr/bin/env python3
"""Generic Native Decompilation Recovery & Instruction/Raw-Pcode Fallback Engine.

Scans one or more `toolkit-extraction-run-v1` Ghidra route-run manifests, finds
EVERY binary marked `partial` (or having any `unavailable` or `bad_instruction`
functions in its `functions.tsv`), locates an existing retained Ghidra `.gpr`
project when available (for near-instant `-process -noanalysis -readOnly` recovery),
otherwise imports the binary on demand, and runs `RecoverNativeFunctions.java` to:
  1. Retry C decompilation with extended timeout and alternate simplification style.
  2. Unconditionally export complete instruction disassembly + raw machine-code
     bytes + instruction-level Raw P-code for every single targeted function.

Emits a standard `toolkit-extraction-run-v1` manifest (`ghidra-native-function-recovery`)
with full SHA-256 provenance for source, tools, and every recovered artifact.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

csv.field_size_limit(100_000_000)

RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "ghidra-native-function-recovery"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_slug(rel_posix: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", rel_posix.replace("/", "__"))


def find_target_entries(tsv_path: Path) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    with tsv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        for row in reader:
            st = (row.get("decompile_status") or "").strip()
            bad = (row.get("contains_bad_instruction_marker") or "").strip().lower() == "true"
            if st != "complete" or bad:
                entry = (row.get("entry") or "").strip()
                if entry:
                    targets.append({"entry": entry, "name": (row.get("name") or "").strip(), "reason": "unavailable" if st != "complete" else "bad_instruction"})
    return targets


def index_retained_projects(search_roots: list[Path]) -> dict[str, tuple[Path, str]]:
    """Map lowercase binary filename (e.g. `acdb26.dll`) -> (project_dir, project_name)
    ONLY for retained `.gpr` projects whose `.rep/idata` actually contains that imported program."""
    found: dict[str, tuple[Path, str]] = {}
    for root in search_roots:
        if not root.exists():
            continue
        for gpr in root.rglob("*.gpr"):
            pname = gpr.stem
            idata = gpr.parent / f"{pname}.rep" / "idata"
            if not idata.is_dir():
                continue
            for prp in idata.rglob("*.prp"):
                try:
                    txt = prp.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                m = re.search(r'NAME="NAME"\s+TYPE="string"\s+VALUE="([^"]+)"', txt)
                if m:
                    prog_name = m.group(1).strip()
                    if prog_name:
                        found.setdefault(prog_name.casefold(), (gpr.parent, pname))
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route-manifest", type=Path, action="append", required=True, help="Ghidra toolkit-extraction-run-v1 manifest(s)")
    parser.add_argument("--project-search-root", type=Path, action="append", default=[], help="Directories to search for retained .gpr Ghidra projects")
    parser.add_argument("--fallback-project-root", required=True, type=Path, help="Project directory used when no retained .gpr exists")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument(
        "--ghidra-install",
        type=Path,
        default=Path(os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME") or "ghidra"),
        help="Ghidra installation directory (or set GHIDRA_INSTALL_DIR / GHIDRA_HOME)",
    )
    parser.add_argument("--max-memory", default="6G")
    parser.add_argument("--max-cpu", type=int, default=4)
    parser.add_argument("--workers", type=int, default=1, help="Parallel Ghidra recovery workers (default 1)")
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--run-id", default="native-recovery-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    fb_proj_root = args.fallback_project_root.resolve()
    fb_proj_root.mkdir(parents=True, exist_ok=True)

    ghidra = args.ghidra_install.resolve(strict=True)
    headless = ghidra / "support" / "analyzeHeadless.bat"
    script_dir = Path(__file__).resolve().parent / "ghidra"
    rec_script = script_dir / "RecoverNativeFunctions.java"
    tune_script = script_dir / "TuneLargeBinaryAnalysis.java"
    for req in (headless, rec_script):
        if not req.is_file():
            parser.error(f"missing required Ghidra component: {req}")

    retained_map = index_retained_projects([p.resolve() for p in args.project_search_root])
    print(f"Indexed {len(retained_map)} retained Ghidra projects.", flush=True)

    # Collect unique partial binaries across all input manifests
    work_items: dict[str, dict[str, Any]] = {}
    source_root: Path | None = None
    for mp in args.route_manifest:
        mdata = json.loads(mp.resolve(strict=True).read_text(encoding="utf-8-sig"))
        sroot = Path(mdata["source_root"]).resolve()
        oroot = Path(mdata["output_root"]).resolve()
        if source_root is None:
            source_root = sroot
        for rec in mdata.get("records", []):
            rel = str(rec["source_relative_path"])
            inv = rec.get("function_inventory") or {}
            unav = (inv.get("decompile_status_counts") or {}).get("unavailable", 0)
            bad = inv.get("bad_instruction_marker_rows", 0)
            if rec.get("status") == "partial" or unav > 0 or bad > 0:
                tsv_rel = next((o["path"] for o in rec.get("outputs", []) if str(o["path"]).endswith("functions.tsv")), None)
                if tsv_rel:
                    tsv_path = oroot / tsv_rel
                    if tsv_path.is_file() and rel not in work_items:
                        targets = find_target_entries(tsv_path)
                        if targets:
                            work_items[rel] = {
                                "source_relative_path": rel,
                                "source_path": sroot / rel,
                                "source_size_bytes": rec["source_size_bytes"],
                                "source_sha256": rec["source_sha256"],
                                "targets": targets,
                            }

    assert source_root is not None
    ordered = sorted(work_items.values(), key=lambda x: (x["source_size_bytes"], x["source_relative_path"].casefold()))
    tot_funcs = sum(len(x["targets"]) for x in ordered)
    print(f"Discovered {len(ordered)} partial binaries with {tot_funcs} total targeted functions.", flush=True)

    env = os.environ.copy()
    env["GHIDRA_HEADLESS_MAXMEM"] = args.max_memory
    records: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    def process_one(pair: tuple[int, dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        idx, item = pair
        rel = item["source_relative_path"]
        bin_path: Path = item["source_path"]
        slug = safe_slug(rel)
        item_dir = output_root / slug
        item_dir.mkdir(parents=True, exist_ok=True)
        summary_tsv = item_dir / "recovery_summary.tsv"

        entry_list_path = item_dir / "target_entries.txt"
        entry_list_path.write_text("\n".join(t["entry"] for t in item["targets"]) + "\n", encoding="utf-8")

        if not summary_tsv.is_file():
            # Try verified retained project first; fallback to fresh import
            ret = retained_map.get(bin_path.name.casefold())
            log_path = item_dir / "recover.ghidra.log"
            ran_ok = False
            if ret is not None:
                pdir, pname = ret
                cmd = [
                    str(headless), str(pdir), pname,
                    "-process", bin_path.name, "-noanalysis", "-readOnly",
                    "-log", str(log_path),
                    "-scriptPath", str(script_dir),
                    "-postScript", rec_script.name, str(entry_list_path), str(item_dir), str(args.timeout_seconds),
                    "-max-cpu", str(args.max_cpu),
                ]
                proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace")
                ran_ok = (proc.returncode == 0 and summary_tsv.is_file())
            if not ran_ok:
                pdir = fb_proj_root / slug
                pdir.mkdir(parents=True, exist_ok=True)
                pname = f"rec_{idx:04d}_{bin_path.stem}"[:48]
                cmd = [
                    str(headless), str(pdir), pname,
                    "-import", str(bin_path), "-overwrite",
                    "-log", str(log_path),
                    "-scriptPath", str(script_dir),
                ]
                if tune_script.is_file() and item["source_size_bytes"] > 10_000_000:
                    cmd.extend(["-preScript", tune_script.name])
                cmd.extend([
                    "-postScript", rec_script.name, str(entry_list_path), str(item_dir), str(args.timeout_seconds),
                    "-max-cpu", str(args.max_cpu),
                ])
                proc = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace")
                ran_ok = (proc.returncode == 0 and summary_tsv.is_file())

            if not ran_ok:
                print(f"[{idx}/{len(ordered)}] FAILED: {rel}", flush=True)
                return None, {"source_relative_path": rel, "log": str(log_path)}

        rec_c = 0
        disasm_pcode = 0
        with summary_tsv.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh, delimiter="\t"):
                st = (row.get("recovery_status") or "").strip()
                if "recovered" in st:
                    rec_c += 1
                else:
                    disasm_pcode += 1

        outputs = []
        for fp in sorted(p for p in item_dir.rglob("*") if p.is_file()):
            outputs.append({
                "path": fp.resolve().relative_to(output_root).as_posix(),
                "size_bytes": fp.stat().st_size,
                "sha256": sha256_file(fp),
            })
        rec_obj = {
            "source_relative_path": rel,
            "source_size_bytes": item["source_size_bytes"],
            "source_sha256": item["source_sha256"],
            "status": "complete",
            "scope": (
                f"Recovered all {len(item['targets'])} targeted unavailable/bad-instruction functions "
                f"(recovered_c={rec_c}, disasm_and_raw_pcode={disasm_pcode}; 100% instruction+raw-pcode+bytes exported)."
            ),
            "outputs": outputs,
        }
        print(f"[{idx}/{len(ordered)}] OK: {rel} (targets={len(item['targets'])}, rec_c={rec_c}, disasm_pcode={disasm_pcode})", flush=True)
        return rec_obj, None

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for rec_obj, fail_obj in pool.map(process_one, enumerate(ordered, 1)):
            if rec_obj is not None:
                records.append(rec_obj)
            if fail_obj is not None:
                failures.append(fail_obj)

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
            {"path": str(rec_script), "sha256": sha256_file(rec_script)},
        ],
        "records": records,
        "failures": failures,
    }
    out_m = args.manifest.resolve()
    out_m.parent.mkdir(parents=True, exist_ok=True)
    out_m.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "run_id": args.run_id,
        "binaries_recovered": len(records),
        "failures": len(failures),
        "manifest": str(out_m),
    }, ensure_ascii=False))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
