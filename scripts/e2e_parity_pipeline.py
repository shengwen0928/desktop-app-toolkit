"""End-to-End Parity Pipeline Orchestrator (`e2e_parity_pipeline.py`).
Chains all core desktop-app-toolkit engines on any target directory/PE:
  1. PE Full Asset Dumper (`pe-dump`)
  2. Batch x86-64 CFG Native Lifter (`batch-lift`) + `rustc` verification
  3. WPF MSBAML -> egui State Machine Generator (`baml-egui`) + `rustc` verification
Outputs a single consolidated `e2e_pipeline_report.json`.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from baml_to_egui_state import emit_rust_egui_module, extract_state_spec
from batch_rea_lifter import batch_lift_dir
from deep_baml_decompiler import extract_baml_streams_from_pe, parse_msbaml_records
from format_cipher_correlator import shannon_entropy
from pe_full_asset_dumper import dump_all_pe_assets
from pqc_crypto_auditor import audit_bytes
from rea_decompile_dispatcher import decompile_jobs
from security_crew_playbook import run_security_crew
from x86_64_cfg_rust_lifter import lift_pe_exports


def run_e2e_pipeline(target_dir: Path, out_dir: Path, max_files: int = 20) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    report: dict = {"target_dir": str(target_dir), "out_dir": str(out_dir)}

    # 1. Batch native CFG lifting + rustc compile
    lift_dir = out_dir / "native_lift"
    lift_res = batch_lift_dir(target_dir, lift_dir, max_files=max_files)
    native_rlib = lift_dir / "rust_native" / "native_crate.rlib"
    cp_native = subprocess.run(
        ["rustc", "--crate-type", "lib", str(lift_res["rust_crate_lib"]), "-o", str(native_rlib)],
        capture_output=True, text=True,
    )
    report["native_lift"] = {
        **lift_res,
        "rustc_compiled": cp_native.returncode == 0,
    }

    # 2. Scan for PE assets & .NET BAML state machines
    asset_dir = out_dir / "pe_assets"
    baml_dir = out_dir / "baml_egui"
    baml_dir.mkdir(parents=True, exist_ok=True)
    dumped_assets = 0
    baml_views = 0
    baml_mods = []

    bins = []
    for ext in ("*.dll", "*.exe"):
        bins.extend(sorted(target_dir.glob(ext)))
    for bf in bins[:max_files]:
        try:
            ares = dump_all_pe_assets(bf, asset_dir / bf.stem)
            dumped_assets += ares.get("exported_count", 0)
        except Exception:
            pass
        try:
            streams = extract_baml_streams_from_pe(bf)
            for st in streams:
                parsed = parse_msbaml_records(st["bytes"])
                if parsed.get("valid_msbaml"):
                    sp = extract_state_spec(parsed, st["name"])
                    code = emit_rust_egui_module(sp)
                    mod_name = f"baml_view_{baml_views}"
                    (baml_dir / f"{mod_name}.rs").write_text(code, encoding="utf-8")
                    baml_mods.append(mod_name)
                    baml_views += 1
        except Exception:
            pass

    baml_compiled = False
    if baml_mods:
        baml_lib = baml_dir / "lib.rs"
        baml_lib.write_text("\n".join(f"pub mod {m};" for m in baml_mods) + "\n", encoding="utf-8")
        cp_baml = subprocess.run(
            ["rustc", "--crate-type", "lib", str(baml_lib), "-o", str(baml_dir / "baml_egui.rlib")],
            capture_output=True, text=True,
        )
        baml_compiled = (cp_baml.returncode == 0)

    report["pe_assets"] = {"exported_count": dumped_assets, "out": str(asset_dir)}
    report["baml_egui"] = {"views_generated": baml_views, "rustc_compiled": baml_compiled, "out": str(baml_dir)}

    # 3. Collect queued_for_rea jobs & run IAT/CFG stub decompilation
    rea_jobs = []
    for bf in bins[:max_files]:
        try:
            lr = lift_pe_exports(bf, max_exports=40)
            for ex in lr.get("exports", []):
                if ex.get("status") == "needs_rea_decompile":
                    rea_jobs.append({
                        "pe": str(bf),
                        "export_name": ex["name"],
                        "rva": ex["rva"],
                        "reason": ex.get("reason"),
                        "rea_action": "analyze_function",
                    })
        except Exception:
            pass
    rea_jobs_path = out_dir / "rea_batch_jobs.json"
    rea_jobs_path.write_text(json.dumps(rea_jobs, indent=2, ensure_ascii=False), encoding="utf-8")
    rea_res = decompile_jobs(rea_jobs_path, out_dir / "rea_stubs", max_jobs=40)
    report["rea_dispatch"] = rea_res

    # 4. PQC Quantum Vulnerability & Entropy Scan
    pqc_findings = []
    entropies = []
    for bf in bins[:max_files]:
        try:
            raw_b = bf.read_bytes()
            entropies.append({"file": bf.name, "entropy": shannon_entropy(raw_b[:262144])})
            pa = audit_bytes(raw_b, bf.name)
            if pa["posture"] != "NO_EXPLICIT_CRYPTO_MARKERS":
                pqc_findings.append({"file": bf.name, "posture": pa["posture"], "shor": pa["shor_vulnerable_hits"], "grover": pa["grover_weakened_hits"]})
        except Exception:
            pass
    report["pqc_audit"] = {"files_with_crypto": len(pqc_findings), "findings": pqc_findings[:10]}
    report["format_entropy"] = {"files_sampled": len(entropies), "samples": entropies[:8]}

    # 5. Defensive Security Crew Playbook (ASLR/DEP/CFG + IAT + OCSF + Shadow Graph)
    sec_res = run_security_crew(target_dir, out_dir / "security_crew", max_files=min(max_files, 10))
    report["security_crew"] = sec_res

    (out_dir / "e2e_pipeline_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md = "\n".join([
        f"# E2E Parity Pipeline Report",
        f"- Target: `{target_dir}`",
        f"- Native Lift: `{lift_res['files_scanned']}` files, `{lift_res['total_exports']}` exports, `{lift_res['exact_x86_lifted']}` lifted, rustc=`{report['native_lift']['rustc_compiled']}`",
        f"- REA Dispatch: `{rea_res['jobs_processed']}` queued functions, `{rea_res.get('total_basic_blocks', 0)}` CFG blocks, `{rea_res['iat_calls_resolved']}` IAT calls, rustc=`{rea_res['rustc_compiled']}`",
        f"- PE Assets: `{dumped_assets}` media/manifest resources exported",
        f"- BAML egui: `{baml_views}` views generated, rustc=`{baml_compiled}`",
        f"- PQC Crypto Audit: `{len(pqc_findings)}` binaries with explicit crypto markers",
        f"- Security Crew Posture: `{sec_res['posture_score']}/100` (`{sec_res['findings_count']}` findings across `{sec_res['files_audited']}` binaries)",
    ]) + "\n"
    (out_dir / "e2e_summary.md").write_text(md, encoding="utf-8")
    return report


def main():
    p = argparse.ArgumentParser(description="End-to-End Parity Pipeline Orchestrator")
    p.add_argument("--dir", required=True, help="Target application directory")
    p.add_argument("--out", required=True, help="Output directory")
    p.add_argument("--max", type=int, default=15, help="Max binaries to inspect")
    args = p.parse_args()
    rep = run_e2e_pipeline(Path(args.dir), Path(args.out), max_files=args.max)
    print(json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
