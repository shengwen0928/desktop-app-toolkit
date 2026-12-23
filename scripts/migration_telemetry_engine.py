"""Migration Telemetry, LTO Benchmark & A/B Differential Parity Engine.

Fuses Google `migrate-to-rust` telemetry/eval-flywheel methodology with
`desktop-app-toolkit` binary-to-Rust transpilation:
  1. Scans generated Rust workspaces (LOC, file count, unsafe blocks, doc ratio).
  2. Runs N-iteration A/B differential parity + wall-clock latency benchmarks
     comparing original native DLLs vs rebuilt Rust cdylibs.
  3. Emits structured JSON telemetry and an interactive HTML migration report.
"""

from __future__ import annotations

import argparse
import ctypes
import html
import json
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from x86_64_cfg_rust_lifter import transpile_pe_to_cdylib


BEAUTIFUL_RUST_LINTS_TOML = """# BeautifulRust + Google migrate-to-rust drop-in quality lints
[lints.rust]
unsafe_op_in_unsafe_fn = "warn"
missing_debug_implementations = "warn"
rust_2018_idioms = { level = "warn", priority = -1 }

[lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "warn"
undocumented_unsafe_blocks = "warn"
wildcard_imports = "warn"
dbg_macro = "warn"
todo = "warn"
""".strip()


def scan_rust_workspace(crate_dir: Path) -> dict:
    rs_files = sorted(crate_dir.rglob("*.rs"))
    total_loc = 0
    doc_lines = 0
    unsafe_blocks = 0
    undocumented_unsafe = 0
    unwrap_used = 0
    expect_used = 0
    wildcard_imports = 0
    static_muts = 0
    dbg_macros = 0
    todo_macros = 0
    max_file_loc = 0
    for f in rs_files:
        lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
        loc = len(lines)
        total_loc += loc
        max_file_loc = max(max_file_loc, loc)
        for idx, ln in enumerate(lines):
            s = ln.strip()
            if s.startswith("///") or s.startswith("//!"):
                doc_lines += 1
            if "unsafe " in s or s.startswith("unsafe{"):
                unsafe_blocks += 1
                prev = lines[idx - 1].strip() if idx > 0 else ""
                if "SAFETY:" not in s and "SAFETY:" not in prev:
                    undocumented_unsafe += 1
            if ".unwrap()" in s:
                unwrap_used += 1
            if ".expect(" in s:
                expect_used += 1
            if s.startswith("use ") and "::*;" in s:
                wildcard_imports += 1
            if "static mut " in s:
                static_muts += 1
            if "dbg!(" in s:
                dbg_macros += 1
            if "todo!(" in s:
                todo_macros += 1
    cargo_toml = crate_dir / "Cargo.toml"
    has_lints = cargo_toml.exists() and "[lints.clippy]" in cargo_toml.read_text(encoding="utf-8", errors="ignore")
    doc_ratio = round((doc_lines / max(1, total_loc)) * 100.0, 2)
    penalty = min(35, unsafe_blocks * 2) + min(20, unwrap_used * 3) + min(15, wildcard_imports * 3) + (15 if static_muts > 0 else 0) + min(10, (dbg_macros + todo_macros) * 5) + (10 if max_file_loc > 3000 else 0)
    score = max(0, min(100, 100 - penalty + (4 if has_lints and doc_ratio > 0 else 0)))
    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 75 else "C"))
    return {
        "rust_files": len(rs_files),
        "total_loc": total_loc,
        "max_file_loc": max_file_loc,
        "doc_lines": doc_lines,
        "doc_ratio_pct": doc_ratio,
        "unsafe_blocks": unsafe_blocks,
        "has_beautiful_lints_toml": has_lints,
        "beautiful_rust_lints": {
            "undocumented_unsafe_blocks": undocumented_unsafe,
            "unwrap_used": unwrap_used,
            "expect_used": expect_used,
            "wildcard_imports": wildcard_imports,
            "static_mut": static_muts,
            "dbg_macro": dbg_macros,
            "todo_macro": todo_macros,
        },
        "quality_score": score,
        "quality_grade": grade,
    }


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round(q * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def benchmark_ab_parity(
    orig_dll: Path,
    rebuilt_dll: Path,
    orig_fn: str,
    rebuilt_fn: str,
    iterations: int = 4000,
    rounds: int = 7,
) -> dict:
    """Interleaved A-B-A-B statistical benchmark + parity check (inspired by EL4CTEO/fast-anything)."""
    d_orig = ctypes.CDLL(str(orig_dll))
    d_reb = ctypes.CDLL(str(rebuilt_dll))
    f1 = getattr(d_orig, orig_fn)
    f2 = getattr(d_reb, rebuilt_fn)
    for f in (f1, f2):
        f.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        f.restype = ctypes.c_int64

    # Warmup
    for i in range(200):
        _ = f1(i, i + 1, 7, 1)
        _ = f2(i, i + 1, 7, 1)

    orig_samples: list[float] = []
    reb_samples: list[float] = []
    for r in range(rounds):
        order = (0, 1) if (r % 2 == 0) else (1, 0)
        for which in order:
            t_start = time.perf_counter()
            fn = f1 if which == 0 else f2
            for i in range(iterations):
                _ = fn(i, i + 3, 7, 1)
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            if which == 0:
                orig_samples.append(elapsed_ms)
            else:
                reb_samples.append(elapsed_ms)

    mismatches = 0
    for i in range(min(200, iterations)):
        if f1(i - 50, i * 3, 0x55, 9) != f2(i - 50, i * 3, 0x55, 9):
            mismatches += 1

    orig_s = sorted(orig_samples)
    reb_s = sorted(reb_samples)
    orig_p50 = statistics.median(orig_s)
    reb_p50 = statistics.median(reb_s)
    noise_band = max(0.05, 0.05 * orig_p50)
    if reb_p50 < orig_p50 - noise_band:
        verdict = "VERIFIED_WIN"
    elif reb_p50 > orig_p50 + noise_band:
        verdict = "REGRESSION"
    else:
        verdict = "PARITY_INCONCLUSIVE_NOISE_BAND"

    return {
        "iterations_per_round": iterations,
        "rounds": rounds,
        "parity_checked": min(200, iterations),
        "mismatches": mismatches,
        "parity_status": "MATCH" if mismatches == 0 else "MISMATCH",
        "orig_p50_ms": round(orig_p50, 3),
        "orig_p95_ms": round(_quantile(orig_s, 0.95), 3),
        "rebuilt_p50_ms": round(reb_p50, 3),
        "rebuilt_p95_ms": round(_quantile(reb_s, 0.95), 3),
        "speedup_ratio": round(orig_p50 / max(0.001, reb_p50), 3),
        "verdict": verdict,
    }


def render_html_report(telemetry: dict, out_html: Path) -> Path:
    scan = telemetry.get("workspace_scan", {})
    bench = telemetry.get("ab_benchmark", {})
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Rust Migration Telemetry</title>
<style>
body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }}
.card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 1rem; }}
.val {{ font-size: 1.8rem; font-weight: 700; color: #38bdf8; }}
</style></head><body>
<h1>Binary-to-Rust Migration Telemetry</h1>
<p>Target PE: <code>{html.escape(str(telemetry.get("pe", "")))}</code></p>
<div class="grid">
  <div class="card"><div>Quality Grade</div><div class="val">{html.escape(str(scan.get("quality_grade", "N/A")))} ({scan.get("quality_score", 0)})</div></div>
  <div class="card"><div>Total Rust LOC</div><div class="val">{scan.get("total_loc", 0)}</div></div>
  <div class="card"><div>A/B Parity</div><div class="val">{html.escape(str(bench.get("parity_status", "N/A")))} ({bench.get("mismatches", 0)} diff)</div></div>
  <div class="card"><div>Speedup vs Orig</div><div class="val">{bench.get("speedup_ratio", 0)}x</div></div>
</div>
<pre>{html.escape(json.dumps(telemetry, indent=2, ensure_ascii=False))}</pre>
</body></html>"""
    out_html.write_text(body, encoding="utf-8")
    return out_html


def run_self_test(work_dir: Path) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    orig_rs = work_dir / "bench_orig.rs"
    orig_dll = work_dir / "bench_orig.dll"
    orig_rs.write_text(
        """
#[no_mangle]
pub extern "C" fn fn_eval_kernel(a: i64, b: i64, c: i64, d: i64) -> i64 {
    let mut acc = a.wrapping_mul(3).wrapping_add(b);
    let mut i = 0;
    while i < 8 {
        acc = (acc ^ c).wrapping_add(d.wrapping_add(i));
        i += 1;
    }
    acc
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(orig_rs), "-o", str(orig_dll)], check=True)
    ws_dir = work_dir / "rebuilt_ws"
    t_res = transpile_pe_to_cdylib(orig_dll, ws_dir, max_exports=10)
    if not t_res["cdylib_compiled"]:
        raise AssertionError(f"Transpile failed: {t_res['rustc_stderr']}")

    scan = scan_rust_workspace(ws_dir)
    bench = benchmark_ab_parity(orig_dll, Path(t_res["rebuilt_dll"]), "fn_eval_kernel", "fn_eval_kernel_abi", iterations=2000)
    if bench["mismatches"] != 0:
        raise AssertionError(f"A/B parity mismatch: {bench}")

    telemetry = {
        "pe": str(orig_dll),
        "workspace_scan": scan,
        "ab_benchmark": bench,
    }
    html_path = render_html_report(telemetry, work_dir / "migration_infographic.html")
    return {"self_test": "PASSED", "html_report": str(html_path), **telemetry}


def main() -> None:
    p = argparse.ArgumentParser(description="Migration Telemetry & A/B Differential Parity Engine")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--orig-dll", type=Path)
    p.add_argument("--rebuilt-dll", type=Path)
    p.add_argument("--orig-fn")
    p.add_argument("--rebuilt-fn")
    p.add_argument("--crate-dir", type=Path)
    p.add_argument("--out-dir", type=Path, default=Path("./migrate_telemetry_out"))
    args = p.parse_args()

    if args.self_test:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return

    args.out_dir.mkdir(parents=True, exist_ok=True)
    telemetry = {}
    if args.crate_dir:
        telemetry["workspace_scan"] = scan_rust_workspace(args.crate_dir)
    if args.orig_dll and args.rebuilt_dll and args.orig_fn and args.rebuilt_fn:
        telemetry["ab_benchmark"] = benchmark_ab_parity(args.orig_dll, args.rebuilt_dll, args.orig_fn, args.rebuilt_fn)
    (args.out_dir / "migration_telemetry.json").write_text(json.dumps(telemetry, indent=2, ensure_ascii=False), encoding="utf-8")
    render_html_report(telemetry, args.out_dir / "migration_infographic.html")
    print(json.dumps(telemetry, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
