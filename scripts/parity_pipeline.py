#!/usr/bin/env python3
"""Portable One-Shot Unpacked-to-Rust Parity Pipeline (`parity-pipeline`).

100% portable (zero hardcoded machine paths): resolves `toolkit.py` relative to
its own file location and runs the complete 6-engine parity pipeline against any
unpacked desktop application + target Rust workspace:
  1. `command-spec-extract`
  2. `ui-spec-to-egui`
  3. `asset-i18n-sync` (when `--target-tsv-dir` is provided)
  4. `format-codec-bridge`
  5. `algo-behavior-lifter` (when `--code-ir-src-dir` is provided)
  6. `rust-parity-injector --verify-clippy`
  7. `parity-oracle-verifier`
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def _run_step(toolkit_py: Path, subcmd: str, extra_args: list[str]) -> None:
    print(f"=== [parity-pipeline] {subcmd} ===", flush=True)
    proc = subprocess.run([sys.executable, str(toolkit_py), subcmd, *extra_args])
    if proc.returncode != 0:
        raise SystemExit(f"parity-pipeline step failed: {subcmd} (exit {proc.returncode})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unpacked-root", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--target-workspace", type=Path, required=True)
    parser.add_argument("--bridge-crate", type=Path, required=True)
    parser.add_argument("--reports-dir", type=Path, required=True)
    parser.add_argument("--target-tsv-dir", type=Path, default=None)
    parser.add_argument("--locale", default="zh_tw")
    parser.add_argument("--code-ir-src-dir", type=Path, default=None)
    parser.add_argument("--workspace-manifest", type=Path, default=None)
    args = parser.parse_args()

    toolkit_py = Path(__file__).resolve().parent / "toolkit.py"
    unpacked = args.unpacked_root.resolve(strict=True)
    source = args.source_root.resolve(strict=True)
    target_ws = args.target_workspace.resolve(strict=True)
    bridge = args.bridge_crate.resolve()
    rep = args.reports_dir.resolve()
    (bridge / "src").mkdir(parents=True, exist_ok=True)
    rep.mkdir(parents=True, exist_ok=True)

    _run_step(toolkit_py, "command-spec-extract", [
        "--unpacked-root", str(unpacked),
        "--source-root", str(source),
        "--target-rust-root", str(target_ws),
        "--output-report", str(rep / "command_spec_parity.json"),
        "--emit-rust", str(bridge / "src" / "command_parity.rs"),
    ])

    _run_step(toolkit_py, "command-codegen", [
        "--parity-json", str(rep / "command_spec_parity.json"),
        "--output-rs", str(bridge / "src" / "generated_commands.rs"),
    ])

    _run_step(toolkit_py, "ui-spec-to-egui", [
        "--unpacked-root", str(unpacked),
        "--source-root", str(source),
        "--output-ir", str(rep / "ui_spec_ir.json"),
        "--emit-egui-rs", str(bridge / "src" / "ui_specs.rs"),
    ])

    _run_step(toolkit_py, "egui-dialog-codegen", [
        "--ui-ir", str(rep / "ui_spec_ir.json"),
        "--output-rs", str(bridge / "src" / "generated_dialogs.rs"),
    ])

    if args.target_tsv_dir is not None:
        _run_step(toolkit_py, "asset-i18n-sync", [
            "--unpacked-root", str(unpacked),
            "--target-tsv-dir", str(args.target_tsv_dir.resolve(strict=True)),
            "--locale", args.locale,
            "--output-report", str(rep / f"i18n_{args.locale}_audit.json"),
            "--emit-rust", str(bridge / "src" / "i18n_glossary.rs"),
        ])

    _run_step(toolkit_py, "format-codec-bridge", [
        "--specimen-root", str(source),
        "--output-report", str(rep / "format_codec_audit.json"),
        "--emit-rust", str(bridge / "src" / "format_registry.rs"),
    ])

    if args.code_ir_src_dir is not None:
        _run_step(toolkit_py, "algo-behavior-lifter", [
            "--code-ir-src-dir", str(args.code_ir_src_dir.resolve(strict=True)),
            "--output-report", str(rep / "algo_behavior_specs.json"),
            "--emit-rust", str(bridge / "src" / "subsystem_specs.rs"),
        ])

    oracle_args = [
        "--reports-dir", str(rep),
        "--output-scorecard", str(rep / "parity_oracle_scorecard.json"),
        "--emit-rust", str(bridge / "src" / "parity_scorecard.rs"),
    ]
    if args.workspace_manifest is not None:
        oracle_args += ["--workspace-manifest", str(args.workspace_manifest.resolve())]
    _run_step(toolkit_py, "parity-oracle-verifier", oracle_args)

    _run_step(toolkit_py, "rust-parity-injector", [
        "--target-workspace", str(target_ws),
        "--bridge-crate", str(bridge),
        "--output-plan", str(rep / "rust_parity_injection_plan.json"),
        "--emit-runtime-store",
        "--verify-clippy",
    ])
    print("=== [parity-pipeline] COMPLETE ===", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
