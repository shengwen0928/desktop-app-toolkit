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

Optional 6-dimension stage (every flag optional; omitted flags skip that stage):
  8. `icon-parity-sync`      (`--icon-target-dir` + `--icon-unpacked-dir`)
  9. `alias-parity-auditor`  (`--alias-file` + `--commands-json`/`--cli-cmd`)
 10. `stub-closure-auditor`  (`--stub-source-dir`)
      7th dimension (UI localization): `asset-i18n-sync --audit-ui-dir`
                              (`--i18n-ui-dir` + `--i18n-tsv`, or pre-built `--i18n-report`)
 11. `parity-dashboard`      (aggregates the above plus any pre-built
                              `--sysvar-report/--dialog-report/--corpus-report`;
                              `--baseline-dashboard --fail-on-regression` is the gate)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def _run_step(toolkit_py: Path, subcmd: str, extra_args: list[str]) -> None:
    print(f"=== [parity-pipeline] {subcmd} ===", flush=True)
    proc = subprocess.run([sys.executable, str(toolkit_py), subcmd, *extra_args])
    if proc.returncode != 0:
        raise SystemExit(f"parity-pipeline step failed: {subcmd} (exit {proc.returncode})")


def _load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _print_capture_mismatches(manifest: Path) -> list:
    """Print live-capture `size_mismatches` (if any) from the manifest; return them."""
    mism = _load_json(manifest).get("size_mismatches") or []
    if mism:
        print(f"[parity-pipeline] capture_size_mismatches: {len(mism)}", flush=True)
        for m in mism:
            if isinstance(m, dict):
                print(f"  - {m.get('name')}: expected={m.get('expected_size')} "
                      f"delta={m.get('size_delta_px')}", flush=True)
    return mism


def _print_visual_summary(report: Path) -> None:
    """Print visual-parity `size_mismatched_screens` and `diff_gallery_md` (if present)."""
    data = _load_json(report)
    summ = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    mism = summ.get("size_mismatched_screens") or data.get("size_mismatched_screens") or []
    gallery = summ.get("diff_gallery_md") or data.get("diff_gallery_md")
    if mism:
        print(f"[parity-pipeline] visual size_mismatched_screens: {len(mism)}", flush=True)
    if gallery:
        print(f"[parity-pipeline] diff_gallery: {gallery}", flush=True)


def _print_dashboard_metrics(dash_path: Path) -> dict:
    """Print Wave 160-168 dashboard metrics when present; returns the printed metrics (may be empty)."""
    if not dash_path.is_file():
        return {}
    try:
        dash = _load_json(dash_path)
    except (OSError, ValueError):
        return {}
    if not isinstance(dash, dict):
        return {}
    ovs = dash.get("overall_summary") if isinstance(dash.get("overall_summary"), dict) else {}
    sec = dash.get("sections") if isinstance(dash.get("sections"), dict) else {}
    rp = sec.get("ribbon_parity") if isinstance(sec.get("ribbon_parity"), dict) else {}
    vp = sec.get("visual_parity") if isinstance(sec.get("visual_parity"), dict) else {}
    ip = sec.get("i18n_parity") if isinstance(sec.get("i18n_parity"), dict) else {}
    metrics: dict = {}
    if ip.get("hardcoded_ui_strings_count") is not None:
        metrics["hardcoded_ui_strings_count"] = ip["hardcoded_ui_strings_count"]
        print(f"[parity-pipeline] hardcoded_ui_strings: {metrics['hardcoded_ui_strings_count']}", flush=True)
    if ip.get("t_call_missing_keys_count") is not None:
        metrics["t_call_missing_keys_count"] = ip["t_call_missing_keys_count"]
        print(f"[parity-pipeline] t_call_missing_keys: {metrics['t_call_missing_keys_count']}", flush=True)
    for src, keys in ((ovs, ("perfect_dimensions_count", "total_dimensions_count")),
                      (rp, ("ribbon_noop_count", "ribbon_wired_pct", "ribbon_silent_noop_risk_count",
                            "ribbon_immediate_action_count")),
                      (vp, ("primary_buttons_aligned_count", "primary_buttons_total_count",
                            "layout_boxes_aligned_count", "layout_boxes_total_count"))):
        for k in keys:
            if src.get(k) is not None:
                metrics[k] = src[k]

    def pair(a: str, b: str, label: str) -> None:
        if a in metrics and b in metrics:
            print(f"[parity-pipeline] {label}: {metrics[a]}/{metrics[b]}", flush=True)

    gp, gt = dash.get("gate_pass_count"), dash.get("gate_total_count")
    if isinstance(gp, int) and isinstance(gt, int) and not isinstance(gp, bool) and not isinstance(gt, bool):
        metrics["gate_pass_count"], metrics["gate_total_count"] = gp, gt
        print(f"[parity-pipeline] zero_regression_gates: {gp}/{gt} PASS", flush=True)
    pair("perfect_dimensions_count", "total_dimensions_count", "perfect_dimensions")
    ribbon = [f"{k.replace('ribbon_', '')}={metrics[k]}" for k in
              ("ribbon_noop_count", "ribbon_wired_pct", "ribbon_silent_noop_risk_count",
               "ribbon_immediate_action_count") if k in metrics]
    if ribbon:
        print(f"[parity-pipeline] ribbon: {', '.join(ribbon)}", flush=True)
    pair("primary_buttons_aligned_count", "primary_buttons_total_count", "primary_buttons_aligned")
    pair("layout_boxes_aligned_count", "layout_boxes_total_count", "layout_boxes_aligned")
    return metrics


def _run_codegen_steps(toolkit_py: Path, args: argparse.Namespace, rep: Path) -> None:
    """Full (non-incremental) codegen + cargo-clippy steps; need all four roots."""
    unpacked = args.unpacked_root.resolve(strict=True)
    source = args.source_root.resolve(strict=True)
    target_ws = args.target_workspace.resolve(strict=True)
    bridge = args.bridge_crate.resolve()
    (bridge / "src").mkdir(parents=True, exist_ok=True)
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
        *([] if args.skip_clippy else ["--verify-clippy"]),
    ])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unpacked-root", type=Path, default=None)
    parser.add_argument("--source-root", type=Path, default=None)
    parser.add_argument("--target-workspace", type=Path, default=None)
    parser.add_argument("--bridge-crate", type=Path, default=None)
    parser.add_argument("--reports-dir", type=Path, required=True)
    parser.add_argument("--target-tsv-dir", type=Path, default=None)
    parser.add_argument("--locale", default="zh_tw")
    parser.add_argument("--code-ir-src-dir", type=Path, default=None)
    parser.add_argument("--workspace-manifest", type=Path, default=None)
    parser.add_argument("--skip-clippy", action="store_true",
                        help="Do not pass --verify-clippy to rust-parity-injector (bridge crate is not a workspace member).")
    six = parser.add_argument_group("6-dimension orchestration (all optional)")
    six.add_argument("--icon-target-dir", type=Path, default=None)
    six.add_argument("--icon-unpacked-dir", type=Path, default=None)
    six.add_argument("--icon-source-dir", type=Path, nargs="*", default=[])
    six.add_argument("--icon-workers", type=int, default=1)
    six.add_argument("--alias-file", type=Path, default=None)
    six.add_argument("--commands-json", type=Path, default=None)
    six.add_argument("--cli-cmd", default=None)
    six.add_argument("--ui-commands-src", type=Path, nargs="*", default=[])
    six.add_argument("--sysvars-src", type=Path, nargs="*", default=[])
    six.add_argument("--stub-source-dir", type=Path, default=None)
    six.add_argument("--stub-exclude-dirs", nargs="*", default=[])
    six.add_argument("--stub-baseline-report", type=Path, default=None,
                     help="Previous stub_closure JSON; with --stub-source-dir, forwards --baseline-report and writes <reports-dir>/<prefix>_stubs.md (Closure Delta vs Baseline).")
    six.add_argument("--sysvar-report", type=Path, default=None)
    six.add_argument("--dialog-report", type=Path, default=None)
    six.add_argument("--corpus-report", type=Path, default=None)
    six.add_argument("--i18n-ui-dir", type=Path, default=None,
                     help="7th dimension: UI source dir scanned by asset-i18n-sync --audit-ui-dir (needs --i18n-tsv).")
    six.add_argument("--i18n-tsv", type=Path, default=None,
                     help="7th dimension: target-locale TSV translation file (needs --i18n-ui-dir).")
    six.add_argument("--i18n-extra-tsv", type=Path, action="append", default=[],
                     help="Additional locale TSV to audit; repeatable.")
    six.add_argument("--i18n-extra-source-dirs", action="append", default=None,
                     help="Extra engine/command source dirs for i18n_parity_auditor; repeatable or comma-separated.")
    six.add_argument("--i18n-audit-cmd-labels-dir", type=Path, default=None,
                     help="Rust source directory scanned for CommandSpec labels and menu path translations.")
    six.add_argument("--i18n-fail-on-missing-cmd-labels", action="store_true",
                     help="Fail the i18n step when engine command/menu labels are missing from the TSV.")
    six.add_argument("--i18n-fail-on-duplicates", action="store_true",
                     help="Fail the i18n step when the TSV has duplicate (context, key) entries.")
    six.add_argument("--i18n-audit-hardcoded-ui-strings", action="store_true", default=False,
                     help="Forward --audit-hardcoded-ui-strings to i18n_parity_auditor (counts UI literals bypassing translation).")
    six.add_argument("--i18n-max-hardcoded-ui-strings", type=int, default=None,
                     help="Regression gate: with --i18n-audit-hardcoded-ui-strings, fail the i18n step (exit 2) when the hardcoded UI string count exceeds this.")
    six.add_argument("--i18n-audit-t-calls", action="store_true", default=False,
                     help="Forward --audit-t-calls to i18n_parity_auditor (reports t() call keys missing from the TSV).")
    six.add_argument("--i18n-fail-on-missing-t-keys", action="store_true", default=False,
                     help="With --i18n-audit-t-calls: fail the i18n step (exit 2) when any t() call key is missing from the TSV.")
    six.add_argument("--i18n-min-coverage-pct",type=float, default=None,
                     help="Regression gate: fail the i18n step (exit 2) when i18n coverage_pct is below this.")
    six.add_argument("--i18n-report", type=Path, default=None,
                     help="7th dimension: pre-built i18n JSON report; skips running asset-i18n-sync.")
    six.add_argument("--full-ui-dialog-dir", type=Path, default=None,
                     help="Whole-UI source dir scanned by dialog-binding-auditor --include-controls --include-egui; its report feeds the dashboard.")
    six.add_argument("--dialog-audit-control-style", action="store_true",
                     help="Pass --audit-control-style to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-only-styled-files", action="store_true",
                     help="With --dialog-audit-control-style, pass --only-styled-files.")
    six.add_argument("--dialog-styled-prefix", default=None,
                     help="With --dialog-audit-control-style, pass --styled-prefix <value>.")
    six.add_argument("--dialog-min-style-consistency-pct", type=float, default=None,
                     help="With --dialog-audit-control-style, pass --min-style-consistency-pct <value> (auditor exits 2 below threshold).")
    six.add_argument("--dialog-exclude-style-files", action="append", default=[],
                     help="With --dialog-audit-control-style, exclude a file from the control-style audit; repeatable.")
    six.add_argument("--ui-menus-rs", type=Path, default=None,
                     help="Menus source file forwarded to dialog-binding-auditor as --menus-rs (dialog dispatch cross-check).")
    six.add_argument("--dialog-fail-on-missing-dispatch", action="store_true",
                     help="With --ui-menus-rs, pass --fail-on-missing-dialog-dispatch (auditor exits 2 on missing dispatch arms).")
    six.add_argument("--dialog-audit-visual-coverage", action="store_true",
                     help="Pass --audit-dialog-visual-coverage to the full-UI dialog-binding-auditor step; the pipeline's visual report (--visual-report, else an existing <prefix>visual_*.json) is passed as --visual-report.")
    six.add_argument("--dialog-emit-missing-capture-plan", type=Path, default=None,
                     help="With --dialog-audit-visual-coverage, pass --emit-missing-capture-plan PATH (live_ui_capture plan for dialogs lacking a visual audit).")
    six.add_argument("--dialog-dialogs-rs", type=Path, default=None,
                     help="Dialog dispatch source forwarded to dialog-binding-auditor as --dialogs-rs (default: dialogs.rs under the scanned dir).")
    six.add_argument("--dialog-audit-placeholders", action="store_true",
                     help="Pass --audit-placeholders to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-placeholders", action="store_true",
                     help="Pass --fail-on-placeholders to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unwired-status-notes", action="store_true",
                     help="Pass --audit-unwired-status-notes to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-max-unwired-status-notes", type=int, default=None,
                     help="Pass --max-unwired-status-notes to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unwired-status-notes", action="store_true",
                     help="Pass --fail-on-unwired-status-notes to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-scroll-shrink", action="store_true",
                     help="Pass --audit-scroll-shrink to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-scroll-shrink", action="store_true",
                     help="Pass --fail-on-scroll-shrink to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-deprecated-egui", action="store_true",
                     help="Pass --audit-deprecated-egui to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-deprecated-egui", action="store_true",
                     help="Pass --fail-on-deprecated-egui to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-panic-safety", action="store_true",
                     help="Pass --audit-panic-safety to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-panic-safety", action="store_true",
                     help="Pass --fail-on-panic-safety to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unsafe-code", action="store_true",
                     help="Pass --audit-unsafe-code to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unsafe-code", action="store_true",
                     help="Pass --fail-on-unsafe-code to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unlabeled-inputs", action="store_true", default=False,
                     help="Pass --audit-unlabeled-inputs to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unlabeled-inputs", action="store_true", default=False,
                     help="Pass --fail-on-unlabeled-inputs to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unlabeled-combos", action="store_true", default=False,
                     help="Pass --audit-unlabeled-combos to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unlabeled-combos", action="store_true", default=False,
                     help="Pass --fail-on-unlabeled-combos to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unlabeled-drag-values", action="store_true", default=False,
                     help="Pass --audit-unlabeled-drag-values to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unlabeled-drag-values", action="store_true", default=False,
                     help="Pass --fail-on-unlabeled-drag-values to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unlabeled-sliders", action="store_true", default=False,
                     help="Pass --audit-unlabeled-sliders to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unlabeled-sliders", action="store_true", default=False,
                     help="Pass --fail-on-unlabeled-sliders to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unlabeled-checkboxes", action="store_true", default=False,
                     help="Pass --audit-unlabeled-checkboxes to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unlabeled-checkboxes", action="store_true", default=False,
                     help="Pass --fail-on-unlabeled-checkboxes to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-unlabeled-radios", action="store_true", default=False,
                     help="Pass --audit-unlabeled-radios to the full-UI dialog-binding-auditor step.")
    six.add_argument("--dialog-fail-on-unlabeled-radios", action="store_true", default=False,
                     help="Pass --fail-on-unlabeled-radios to the full-UI dialog-binding-auditor step (also enables the audit).")
    six.add_argument("--dialog-audit-all-static-a11y", action="store_true",
                     help="Pass --audit-all-static-a11y to audit all six static accessibility control types.")
    six.add_argument("--dialog-fail-on-all-static-a11y", action="store_true",
                     help="Pass --fail-on-all-static-a11y to audit all six static accessibility control types and fail when any are unlabeled.")
    six.add_argument("--dialog-audit-all-rust-safety", action="store_true",
                     help="Pass --audit-all-rust-safety to run all four Rust static code-quality/safety audits.")
    six.add_argument("--dialog-fail-on-all-rust-safety", action="store_true",
                     help="Pass --fail-on-all-rust-safety to run all four Rust static code-quality/safety audits and fail on any violations.")
    six.add_argument("--full-ui-dialog-report", type=Path, default=None,
                     help="Pre-built whole-UI dialog-binding-auditor JSON report (used when --full-ui-dialog-dir is not given).")
    six.add_argument("--layout-source-dir", type=Path, default=None,
                     help="UI source dir scanned by ui-layout-parity-auditor; its report feeds the dashboard (9th dimension).")
    six.add_argument("--layout-report", type=Path, default=None,
                     help="Pre-built ui-layout-parity-auditor JSON report (used when --layout-source-dir is not given).")
    six.add_argument("--layout-reference-spec", type=Path, default=None,
                     help="Optional reference spec JSON forwarded to ui-layout-parity-auditor --reference-spec.")
    six.add_argument("--theme-source-file", type=Path, default=None,
                     help="Rust theme source file scanned by theme-parity-auditor; its report feeds the dashboard (10th dimension).")
    six.add_argument("--theme-report", type=Path, default=None,
                     help="Pre-built theme-parity-auditor JSON report (used when --theme-source-file is not given).")
    six.add_argument("--ribbon-rs", type=Path, default=None,
                     help="Rust ribbon source file scanned by ribbon-parity-auditor; its report feeds the dashboard (11th dimension).")
    six.add_argument("--ribbon-dispatch-rs", type=Path, default=None,
                     help="Optional file whose `fn known` lists extra dispatch literals (ribbon-parity-auditor).")
    six.add_argument("--cuix-ribbon-xml", type=Path, nargs="+", default=None,
                     help="Optional CUIX ribbon XML forwarded to ribbon-parity-auditor.")
    six.add_argument("--ribbon-engine-cmd-dir", type=Path, default=None,
                     help="Optional engine command dir forwarded to ribbon-parity-auditor --engine-cmd-dir.")
    six.add_argument("--ribbon-ui-src-dir", type=Path, default=None,
                     help="UI source tree scanned for command handlers (ribbon-parity-auditor --ui-src-dir); with "
                          "--ribbon-engine-cmd-dir enables silent-noop risk detection. Defaults to the parent "
                          "directory of --ribbon-rs when --ribbon-engine-cmd-dir is given.")
    six.add_argument("--ribbon-max-silent-noop-risks", type=int, default=None,
                     help="Optional regression gate forwarded to ribbon-parity-auditor "
                          "--max-silent-noop-risks (fails when silent-noop ribbon risks exceed it).")
    six.add_argument("--ribbon-max-noop-commands", type=int, default=None,
                     help="Optional regression gate forwarded to ribbon-parity-auditor "
                          "--max-noop-commands (fails when ui.noop placeholder bindings exceed it).")
    six.add_argument("--ribbon-fail-on-unresolved", action="store_true", default=False,
                     help="Forward --fail-on-unresolved to ribbon-parity-auditor (fails when any ribbon "
                          "command is unresolved).")
    six.add_argument("--ribbon-report", type=Path, default=None,
                     help="Pre-built ribbon-parity-auditor JSON report (used when --ribbon-rs is not given).")
    six.add_argument("--menu-files", type=Path, nargs="+", default=None,
                     help="Rust menu / context-menu / shortcut-menu files scanned by menu-shortcut-parity-auditor (12th dimension).")
    six.add_argument("--menu-engine-cmd-dir", type=Path, default=None,
                     help="Engine command dir for menu-shortcut-parity-auditor (defaults to --ribbon-engine-cmd-dir).")
    six.add_argument("--accelerator-xml", type=Path, default=None,
                     help="Optional reference AcceleratorRoot.cui XML forwarded to menu-shortcut-parity-auditor.")
    six.add_argument("--menu-audit-unbound-shortcuts", action="store_true", default=False,
                     help="Forward --audit-unbound-shortcuts to menu-shortcut-parity-auditor.")
    six.add_argument("--menu-fail-on-unbound-shortcuts", action="store_true", default=False,
                     help="Forward --fail-on-unbound-shortcuts to menu-shortcut-parity-auditor.")
    six.add_argument("--menu-exclude-unbound-shortcut", action="append", default=[], metavar="KEY:ID",
                     help="Exclude an externally handled shown shortcut; may be repeated.")
    six.add_argument("--menu-shortcut-report", type=Path, default=None,
                     help="Pre-built menu-shortcut-parity-auditor JSON report (used when --menu-files is not given).")
    six.add_argument("--visual-ref-png", type=Path, default=None,
                     help="Reference (target app) screenshot PNG for visual-parity-auditor (13th dimension; needs --visual-cand-png).")
    six.add_argument("--visual-cand-png", type=Path, default=None,
                     help="Candidate (our app) screenshot PNG for visual-parity-auditor.")
    six.add_argument("--visual-zones-json", type=Path, default=None,
                     help="Optional zones JSON forwarded to visual-parity-auditor --zones-json.")
    six.add_argument("--visual-pairs-json", type=Path, default=None,
                     help="Batch pairs JSON ([{name, reference, candidate, zones}]) forwarded to visual-parity-auditor --pairs-json (multi-screen 13th dimension).")
    six.add_argument("--visual-batch-manifest", type=Path, default=None,
                     help="Multi-screen manifest ([{screen_id, reference, candidate, zones?}]) forwarded to visual-parity-auditor --batch-manifest; writes <prefix>visual_batch_parity.json/.md and feeds the dashboard --visual-report.")
    six.add_argument("--visual-capture-manifest", type=Path, default=None,
                     help="live_ui_capture manifest forwarded to visual-parity-auditor --capture-manifest (needs --visual-reference-map); writes <prefix>visual_capture_parity.json/.md and feeds the dashboard --visual-report.")
    six.add_argument("--visual-reference-map", type=Path, default=None,
                     help="Reference map JSON (screen_name -> reference PNG) forwarded to visual-parity-auditor --reference-map (needs --visual-capture-manifest).")
    six.add_argument("--visual-emit-diff-dir", type=Path, default=None,
                     help="Directory forwarded to visual-parity-auditor --emit-diff-dir; writes per-screen <screen>_diff.png heatmaps (batch modes only: --visual-batch-manifest or --visual-capture-manifest + --visual-reference-map).")
    six.add_argument("--visual-align-max-shift", type=int, default=None,
                     help="Positive int forwarded as --align-max-shift to every visual-parity-auditor run (capture-manifest, batch-manifest, pairs-json, single PNG pair); widens the 2D alignment search when shifts saturate.")
    six.add_argument("--visual-detect-global-shift", action="store_true", default=False,
                     help="Forward --detect-global-shift to every visual-parity-auditor run.")
    six.add_argument("--visual-probe-accent-rect", action="store_true", default=False,
                     help="Forward --probe-accent-rect to every visual-parity-auditor run (capture-manifest, batch-manifest, pairs-json, single PNG pair); adds primary_button_probe (accent-colour button rect delta_xywh).")
    six.add_argument("--visual-probe-layout-boxes", action="store_true", default=False,
                     help="Forward --probe-layout-boxes to every visual-parity-auditor run (capture-manifest, batch-manifest, pairs-json, single PNG pair); adds layout_box_probes.")
    six.add_argument("--visual-fail-on-resolution-mismatch", action="store_true", default=False,
                     help="Forward --fail-on-resolution-mismatch to visual-parity-auditor.")
    six.add_argument("--visual-inner-inset-px", type=int, default=0,
                     help="When > 0, forward --inner-inset-px N to visual-parity-auditor (capture-manifest / batch-manifest modes): adds interior-inset parity beside full-frame.")
    six.add_argument("--visual-baseline-report", type=Path, default=None,
                     help="Previous visual-parity JSON forwarded as --baseline-report to visual-parity-auditor (capture-manifest / batch-manifest modes); adds baseline delta.")
    six.add_argument("--visual-report", type=Path, default=None,
                     help="Pre-built visual-parity-auditor JSON report (used when --visual-ref-png/--visual-cand-png are not given).")
    six.add_argument("--a11y-input-json", type=Path, default=None,
                     help="Accessibility tree / ui.elements JSON audited by a11y-tree-auditor; its report feeds the dashboard (14th dimension).")
    six.add_argument("--a11y-viewport", default=None,
                     help="WxH viewport forwarded to a11y-tree-auditor --viewport for out-of-bounds checks.")
    six.add_argument("--typography-source-dir", type=Path, default=None,
                     help="UI source dir scanned by typography-icon-parity-auditor; its report feeds the dashboard (zero-regression gate #21).")
    six.add_argument("--typography-fail-on-outliers", action="store_true", default=False,
                     help="Forward --fail-on-outliers to typography-icon-parity-auditor (needs --typography-source-dir).")
    six.add_argument("--interactive-click-report", type=Path, default=None,
                     help="Pre-built interactive-click-parity-auditor JSON forwarded to the dashboard (zero-regression gate #20).")
    six.add_argument("--layout-canvas-width", type=float, default=700.0)
    six.add_argument("--layout-canvas-height", type=float, default=560.0)
    six.add_argument("--report-prefix", default="",
                     help="Optional filename prefix for the i18n report and dashboard outputs.")
    six.add_argument("--app-name", default="Target App")
    six.add_argument("--baseline-dashboard", type=Path, default=None)
    six.add_argument("--fail-on-regression", action="store_true")
    six.add_argument("--fail-on-gate-gap", action="store_true", default=False,
                     help="Forward --fail-on-gate-gap to parity-dashboard: exit 2 after writing outputs if any gate is not PASS.")
    six.add_argument("--inherit-from-baseline", action="store_true",
                     help="Forward --inherit-from-baseline to parity-dashboard (needs --baseline-dashboard): dimensions not refreshed this run inherit the baseline's report paths.")
    six.add_argument("--live-capture-plan", type=Path, default=None,
                     help="live-ui-capture plan JSON; run FIRST (before visual/a11y auditors), writing <reports-dir>/<prefix>_live_capture_manifest.json.")
    six.add_argument("--a11y-from-live-capture", action="store_true", default=False,
                     help="Run a11y-tree-auditor on the live capture manifest immediately after capture (needs --live-capture-plan).")
    six.add_argument("--capture-fail-on-size-mismatch", action="store_true",
                     help="Forward --fail-on-size-mismatch to live-ui-capture (needs --live-capture-plan): the capture step exits 2 when any step has size_match false; mismatches are still printed.")
    six.add_argument("--live-fail-on-overflow", action="store_true",
                     help="Forward --fail-on-overflow to live-ui-capture (needs --live-capture-plan): the capture step exits 2 when any step overflows.")
    args = parser.parse_args()
    if args.capture_fail_on_size_mismatch and args.live_capture_plan is None:
        parser.error("--capture-fail-on-size-mismatch requires --live-capture-plan")
    if args.live_fail_on_overflow and args.live_capture_plan is None:
        parser.error("--live-fail-on-overflow requires --live-capture-plan")
    if args.a11y_from_live_capture and args.live_capture_plan is None:
        parser.error("--a11y-from-live-capture requires --live-capture-plan")
    if args.fail_on_regression and args.baseline_dashboard is None:
        parser.error("--fail-on-regression requires --baseline-dashboard")
    if args.inherit_from_baseline and args.baseline_dashboard is None:
        parser.error("--inherit-from-baseline requires --baseline-dashboard")
    if args.i18n_report is None and (args.i18n_ui_dir is None) != (args.i18n_tsv is None):
        parser.error("--i18n-ui-dir and --i18n-tsv must be given together")

    toolkit_py = Path(__file__).resolve().parent / "toolkit.py"
    codegen_roots = (args.unpacked_root, args.source_root, args.target_workspace, args.bridge_crate)
    run_codegen = all(r is not None for r in codegen_roots)
    if not run_codegen:
        if not args.inherit_from_baseline:
            parser.error("--unpacked-root, --source-root, --target-workspace and --bridge-crate "
                         "are required unless --inherit-from-baseline is given")
        if any(r is not None for r in codegen_roots):
            parser.error("--unpacked-root, --source-root, --target-workspace and --bridge-crate "
                         "must be given together")
    rep = args.reports_dir.resolve()
    rep.mkdir(parents=True, exist_ok=True)
    pre = f"{args.report_prefix}_" if args.report_prefix else ""

    capture_mismatches: list = []
    if args.live_capture_plan is not None:
        capture_manifest = rep / f"{pre}live_capture_manifest.json"
        capture_summary_md = rep / f"{pre}live_capture_summary.md"
        capture_args = [
            "--plan-json", str(args.live_capture_plan.resolve(strict=True)),
            "--out-json", str(capture_manifest),
            "--summary-md", str(capture_summary_md),
        ]
        if args.capture_fail_on_size_mismatch:
            capture_args.append("--fail-on-size-mismatch")
        if args.live_fail_on_overflow:
            capture_args.append("--fail-on-overflow")
        try:
            _run_step(toolkit_py, "live-ui-capture", capture_args)
        finally:
            capture_mismatches = _print_capture_mismatches(capture_manifest)
        if args.a11y_from_live_capture:
            a11y_batch_json = rep / f"{pre}a11y_batch.json"
            _run_step(toolkit_py, "a11y-tree-auditor", [
                "--capture-manifest", str(capture_manifest),
                "--out-json", str(a11y_batch_json),
                "--out-md", str(rep / f"{pre}a11y_batch.md"),
            ])

    if run_codegen:
        _run_codegen_steps(toolkit_py, args, rep)

    dash_args: list[str] = ["--app-name", args.app_name]
    if args.a11y_from_live_capture and args.a11y_input_json is None:
        dash_args += ["--a11y-report", str(a11y_batch_json)]
    if args.icon_target_dir is not None and args.icon_unpacked_dir is not None:
        icon_report = rep / "icon_parity_audit.json"
        icon_args = [
            "--target-icons-dir", str(args.icon_target_dir.resolve(strict=True)),
            "--unpacked-icons-dir", str(args.icon_unpacked_dir.resolve(strict=True)),
            "--workers", str(max(1, args.icon_workers)),
            "--report", str(icon_report),
        ]
        if args.icon_source_dir:
            icon_args += ["--source-dirs", *[str(d.resolve(strict=True)) for d in args.icon_source_dir]]
        _run_step(toolkit_py, "icon-parity-sync", icon_args)
        dash_args += ["--icon-report", str(icon_report)]

    if args.alias_file is not None and (args.commands_json is not None or args.cli_cmd):
        alias_report = rep / "alias_parity.json"
        alias_args = ["--alias-file", str(args.alias_file.resolve(strict=True))]
        if args.commands_json is not None:
            alias_args += ["--commands-json", str(args.commands_json.resolve(strict=True))]
        else:
            alias_args += ["--cli-cmd", args.cli_cmd]
        if args.ui_commands_src:
            alias_args += ["--ui-commands-src", *[str(d.resolve(strict=True)) for d in args.ui_commands_src]]
        if args.sysvars_src:
            alias_args += ["--sysvars-src", *[str(d.resolve(strict=True)) for d in args.sysvars_src]]
        alias_args += ["--output-report", str(alias_report)]
        _run_step(toolkit_py, "alias-parity-auditor", alias_args)
        dash_args += ["--alias-report", str(alias_report)]

    if args.stub_source_dir is not None:
        stub_report = rep / "stub_closure.json"
        stub_args = ["--source-dir", str(args.stub_source_dir.resolve(strict=True))]
        if args.stub_exclude_dirs:
            stub_args += ["--exclude-dirs", *args.stub_exclude_dirs]
        stub_args += ["--output-report", str(stub_report)]
        if args.stub_baseline_report is not None:
            stub_args += ["--baseline-report", str(args.stub_baseline_report.resolve(strict=True)),
                          "--out-md", str(rep / f"{pre}stubs.md")]
        _run_step(toolkit_py, "stub-closure-auditor", stub_args)
        dash_args += ["--stub-report", str(stub_report)]

    for flag, val in (("--sysvar-report", args.sysvar_report),
                      ("--dialog-report", args.dialog_report),
                      ("--corpus-report", args.corpus_report)):
        if val is not None:
            dash_args += [flag, str(val.resolve(strict=True))]

    if args.i18n_report is not None:
        dash_args += ["--i18n-report", str(args.i18n_report.resolve(strict=True))]
    elif args.i18n_ui_dir is not None and args.i18n_tsv is not None:
        i18n_report = rep / f"{pre}i18n.json"
        extra_dirs = [d.strip() for raw in (args.i18n_extra_source_dirs or [])
                      for d in raw.split(",") if d.strip()]
        if extra_dirs or args.i18n_extra_tsv or args.i18n_fail_on_duplicates or args.i18n_audit_hardcoded_ui_strings \
                or args.i18n_min_coverage_pct is not None or args.i18n_audit_t_calls \
                or args.i18n_audit_cmd_labels_dir is not None or args.i18n_fail_on_missing_cmd_labels:
            # Wave 120: backend command labels + duplicate-key check via i18n_parity_auditor.
            auditor = Path(__file__).resolve().parent / "rust_generators" / "i18n_parity_auditor.py"
            cmd = [sys.executable, str(auditor),
                   "--audit-ui-dir", str(args.i18n_ui_dir.resolve(strict=True)),
                   "--tsv", str(args.i18n_tsv.resolve(strict=True)),
                   "--output-report", str(i18n_report),
                   "--markdown", str(rep / f"{pre}i18n_parity.md")]
            for d in extra_dirs:
                cmd += ["--extra-source-dirs", str(Path(d).resolve(strict=True))]
            for tsv in args.i18n_extra_tsv:
                cmd += ["--extra-tsv", str(tsv.resolve(strict=True))]
            if args.i18n_audit_cmd_labels_dir is not None:
                cmd += ["--audit-cmd-labels-dir", str(args.i18n_audit_cmd_labels_dir.resolve(strict=True))]
            if args.i18n_fail_on_missing_cmd_labels:
                cmd.append("--fail-on-missing-cmd-labels")
            if args.i18n_fail_on_duplicates:
                cmd.append("--fail-on-duplicates")
            if args.i18n_min_coverage_pct is not None:
                cmd += ["--min-coverage-pct", str(args.i18n_min_coverage_pct)]
            if args.i18n_audit_hardcoded_ui_strings:
                cmd.append("--audit-hardcoded-ui-strings")
                if args.i18n_max_hardcoded_ui_strings is not None:
                    cmd += ["--max-hardcoded-ui-strings", str(args.i18n_max_hardcoded_ui_strings)]
            if args.i18n_audit_t_calls:
                cmd.append("--audit-t-calls")
                if args.i18n_fail_on_missing_t_keys:
                    cmd.append("--fail-on-missing-t-keys")
            print("=== [parity-pipeline] i18n-parity-auditor ===", flush=True)
            proc = subprocess.run(cmd)
            if proc.returncode != 0:
                raise SystemExit(f"parity-pipeline step failed: i18n-parity-auditor (exit {proc.returncode})")
        else:
            _run_step(toolkit_py, "asset-i18n-sync", [
                "--audit-ui-dir", str(args.i18n_ui_dir.resolve(strict=True)),
                "--tsv", str(args.i18n_tsv.resolve(strict=True)),
                "--locale", args.locale,
                "--output-report", str(i18n_report),
            ])
        dash_args += ["--i18n-report", str(i18n_report)]

    if (args.visual_capture_manifest is None) != (args.visual_reference_map is None):
        parser.error("--visual-capture-manifest and --visual-reference-map must be given together")
    if args.visual_capture_manifest is not None and (
            args.visual_batch_manifest is not None or args.visual_pairs_json is not None
            or args.visual_ref_png is not None or args.visual_cand_png is not None):
        parser.error("--visual-capture-manifest is mutually exclusive with "
                     "--visual-batch-manifest/--visual-pairs-json/--visual-ref-png/--visual-cand-png")

    if args.visual_emit_diff_dir is not None and (
            args.visual_batch_manifest is None and args.visual_capture_manifest is None):
        parser.error("--visual-emit-diff-dir requires --visual-batch-manifest "
                     "or --visual-capture-manifest + --visual-reference-map")
    diff_dir_args = (["--emit-diff-dir", str(args.visual_emit_diff_dir.resolve())]
                     if args.visual_emit_diff_dir is not None else [])
    if args.visual_align_max_shift is not None and args.visual_align_max_shift <= 0:
        parser.error("--visual-align-max-shift must be a positive integer")
    align_args = (["--align-max-shift", str(args.visual_align_max_shift)]
                  if args.visual_align_max_shift is not None else [])
    if args.visual_detect_global_shift:
        align_args = align_args + ["--detect-global-shift"]
    if args.visual_probe_accent_rect:
        align_args = align_args + ["--probe-accent-rect"]
    if args.visual_probe_layout_boxes:
        align_args = align_args + ["--probe-layout-boxes"]
    if args.visual_fail_on_resolution_mismatch:
        align_args = align_args + ["--fail-on-resolution-mismatch"]

    if args.visual_inner_inset_px < 0:
        parser.error("--visual-inner-inset-px must be >= 0")
    batch_extra_args = []
    if args.visual_inner_inset_px > 0:
        batch_extra_args += ["--inner-inset-px", str(args.visual_inner_inset_px)]
    if args.visual_baseline_report is not None:
        batch_extra_args += ["--baseline-report",
                             str(args.visual_baseline_report.resolve(strict=True))]
    diff_dir_args = diff_dir_args + batch_extra_args
    generated_visual_report: Optional[Path] = None

    if args.visual_capture_manifest is not None and args.visual_report is None:
        visual_report = rep / f"{pre}visual_capture_parity.json"
        _run_step(toolkit_py, "visual-parity-auditor", [
            "--capture-manifest", str(args.visual_capture_manifest.resolve(strict=True)),
            "--reference-map", str(args.visual_reference_map.resolve(strict=True)),
            "--output-json", str(visual_report),
            "--output-md", str(rep / f"{pre}visual_capture_parity.md"),
        ] + diff_dir_args + align_args)
        dash_args += ["--visual-report", str(visual_report)]
        generated_visual_report = visual_report
    elif args.visual_batch_manifest is not None and args.visual_report is None:
        if (args.visual_pairs_json is not None or args.visual_ref_png is not None
                or args.visual_cand_png is not None):
            parser.error("--visual-batch-manifest is mutually exclusive with "
                         "--visual-pairs-json/--visual-ref-png/--visual-cand-png")
        visual_report = rep / f"{pre}visual_batch_parity.json"
        _run_step(toolkit_py, "visual-parity-auditor", [
            "--batch-manifest", str(args.visual_batch_manifest.resolve(strict=True)),
            "--output-json", str(visual_report),
            "--output-md", str(rep / f"{pre}visual_batch_parity.md"),
        ] + diff_dir_args + align_args)
        dash_args += ["--visual-report", str(visual_report)]
        generated_visual_report = visual_report
    elif args.visual_pairs_json is not None and args.visual_report is None:
        if args.visual_ref_png is not None or args.visual_cand_png is not None:
            parser.error("--visual-pairs-json is mutually exclusive with --visual-ref-png/--visual-cand-png")
        visual_report = rep / f"{pre}visual_parity_batch.json"
        _run_step(toolkit_py, "visual-parity-auditor", [
            "--pairs-json", str(args.visual_pairs_json.resolve(strict=True)),
            "--output-json", str(visual_report),
        ] + align_args)
        dash_args += ["--visual-report", str(visual_report)]
        generated_visual_report = visual_report
    elif args.visual_ref_png is not None and args.visual_cand_png is not None and args.visual_report is None:
        visual_report = rep / f"{pre}visual_parity.json"
        visual_args = [
            "--reference-png", str(args.visual_ref_png.resolve(strict=True)),
            "--candidate-png", str(args.visual_cand_png.resolve(strict=True)),
            "--output-json", str(visual_report),
        ]
        if args.visual_zones_json is not None:
            visual_args += ["--zones-json", str(args.visual_zones_json.resolve(strict=True))]
        _run_step(toolkit_py, "visual-parity-auditor", visual_args + align_args)
        dash_args += ["--visual-report", str(visual_report)]
        generated_visual_report = visual_report
    elif args.visual_report is not None:
        dash_args += ["--visual-report", str(args.visual_report.resolve(strict=True))]
    elif (args.visual_ref_png is None) != (args.visual_cand_png is None):
        parser.error("--visual-ref-png and --visual-cand-png must be given together")

    if args.full_ui_dialog_dir is not None:
        full_ui_report = rep / f"{pre}full_ui_dialog.json"
        dialog_args = [
            "--source-dir", str(args.full_ui_dialog_dir.resolve(strict=True)),
            "--include-controls", "--include-egui",
            "--output-report", str(full_ui_report),
            "--markdown", str(rep / f"{pre}dialog_bindings.md"),
        ]
        if args.dialog_audit_placeholders:
            dialog_args.append("--audit-placeholders")
        if args.dialog_fail_on_placeholders:
            dialog_args.append("--fail-on-placeholders")
        if args.dialog_audit_unwired_status_notes:
            dialog_args.append("--audit-unwired-status-notes")
        if args.dialog_max_unwired_status_notes is not None:
            dialog_args += ["--max-unwired-status-notes", str(args.dialog_max_unwired_status_notes)]
        if args.dialog_fail_on_unwired_status_notes:
            dialog_args.append("--fail-on-unwired-status-notes")
        if args.dialog_audit_scroll_shrink or args.dialog_fail_on_scroll_shrink:
            dialog_args.append("--audit-scroll-shrink")
        if args.dialog_fail_on_scroll_shrink:
            dialog_args.append("--fail-on-scroll-shrink")
        if args.dialog_audit_deprecated_egui or args.dialog_fail_on_deprecated_egui:
            dialog_args.append("--audit-deprecated-egui")
        if args.dialog_fail_on_deprecated_egui:
            dialog_args.append("--fail-on-deprecated-egui")
        if args.dialog_audit_panic_safety or args.dialog_fail_on_panic_safety:
            dialog_args.append("--audit-panic-safety")
        if args.dialog_fail_on_panic_safety:
            dialog_args.append("--fail-on-panic-safety")
        if args.dialog_audit_unsafe_code or args.dialog_fail_on_unsafe_code:
            dialog_args.append("--audit-unsafe-code")
        if args.dialog_fail_on_unsafe_code:
            dialog_args.append("--fail-on-unsafe-code")
        if args.dialog_audit_unlabeled_inputs or args.dialog_fail_on_unlabeled_inputs:
            dialog_args.append("--audit-unlabeled-inputs")
        if args.dialog_fail_on_unlabeled_inputs:
            dialog_args.append("--fail-on-unlabeled-inputs")
        if args.dialog_audit_unlabeled_combos or args.dialog_fail_on_unlabeled_combos:
            dialog_args.append("--audit-unlabeled-combos")
        if args.dialog_fail_on_unlabeled_combos:
            dialog_args.append("--fail-on-unlabeled-combos")
        if args.dialog_audit_unlabeled_drag_values or args.dialog_fail_on_unlabeled_drag_values:
            dialog_args.append("--audit-unlabeled-drag-values")
        if args.dialog_fail_on_unlabeled_drag_values:
            dialog_args.append("--fail-on-unlabeled-drag-values")
        if args.dialog_audit_unlabeled_sliders or args.dialog_fail_on_unlabeled_sliders:
            dialog_args.append("--audit-unlabeled-sliders")
        if args.dialog_fail_on_unlabeled_sliders:
            dialog_args.append("--fail-on-unlabeled-sliders")
        if args.dialog_audit_unlabeled_checkboxes or args.dialog_fail_on_unlabeled_checkboxes:
            dialog_args.append("--audit-unlabeled-checkboxes")
        if args.dialog_fail_on_unlabeled_checkboxes:
            dialog_args.append("--fail-on-unlabeled-checkboxes")
        if args.dialog_audit_unlabeled_radios or args.dialog_fail_on_unlabeled_radios:
            dialog_args.append("--audit-unlabeled-radios")
        if args.dialog_fail_on_unlabeled_radios:
            dialog_args.append("--fail-on-unlabeled-radios")
        if args.dialog_audit_all_static_a11y:
            dialog_args.append("--audit-all-static-a11y")
        if args.dialog_fail_on_all_static_a11y:
            dialog_args.append("--fail-on-all-static-a11y")
        if args.dialog_audit_all_rust_safety:
            dialog_args.append("--audit-all-rust-safety")
        if args.dialog_fail_on_all_rust_safety:
            dialog_args.append("--fail-on-all-rust-safety")
        if args.dialog_audit_control_style:
            dialog_args.append("--audit-control-style")
            if args.dialog_only_styled_files:
                dialog_args.append("--only-styled-files")
            if args.dialog_styled_prefix:
                dialog_args += ["--styled-prefix", args.dialog_styled_prefix]
            if args.dialog_min_style_consistency_pct is not None:
                dialog_args += ["--min-style-consistency-pct", str(args.dialog_min_style_consistency_pct)]
            for entry in args.dialog_exclude_style_files:
                dialog_args += ["--exclude-style-files", entry]
        if args.dialog_dialogs_rs is not None:
            dialog_args += ["--dialogs-rs", str(args.dialog_dialogs_rs.resolve(strict=True))]
        if args.dialog_audit_visual_coverage or args.dialog_emit_missing_capture_plan is not None:
            vis_cov = args.visual_report or generated_visual_report
            if vis_cov is None:
                vis_cov = next((rep / f"{pre}{n}.json" for n in ("visual_capture_parity", "visual_batch_parity", "visual_parity_batch")
                                if (rep / f"{pre}{n}.json").is_file()), None)
            if vis_cov is None:
                raise SystemExit("error: --dialog-audit-visual-coverage needs --visual-report or an existing <prefix>visual_*.json batch report")
            dialog_args += ["--audit-dialog-visual-coverage", "--visual-report", str(vis_cov.resolve(strict=True))]
            if args.dialog_emit_missing_capture_plan is not None:
                dialog_args += ["--emit-missing-capture-plan", str(args.dialog_emit_missing_capture_plan)]
        if args.ui_menus_rs is not None:
            dialog_args += ["--menus-rs", str(args.ui_menus_rs.resolve(strict=True))]
            if args.dialog_fail_on_missing_dispatch:
                dialog_args.append("--fail-on-missing-dialog-dispatch")
        _run_step(toolkit_py, "dialog-binding-auditor", dialog_args)
        dash_args += ["--full-ui-dialog-report", str(full_ui_report)]
    elif args.full_ui_dialog_report is not None:
        dash_args += ["--full-ui-dialog-report", str(args.full_ui_dialog_report.resolve(strict=True))]

    if args.layout_source_dir is not None:
        layout_report = rep / f"{pre}ui_layout.json"
        layout_args = [
            "--source-dir", str(args.layout_source_dir.resolve(strict=True)),
            "--canvas-width", str(args.layout_canvas_width),
            "--canvas-height", str(args.layout_canvas_height),
            "--output-report", str(layout_report),
        ]
        if args.layout_reference_spec is not None:
            layout_args += ["--reference-spec", str(args.layout_reference_spec.resolve(strict=True))]
        _run_step(toolkit_py, "ui-layout-parity-auditor", layout_args)
        dash_args += ["--layout-report", str(layout_report)]
    elif args.layout_report is not None:
        dash_args += ["--layout-report", str(args.layout_report.resolve(strict=True))]

    if args.theme_source_file is not None:
        theme_report = rep / f"{pre}theme_parity.json"
        _run_step(toolkit_py, "theme-parity-auditor", [
            "--source-file", str(args.theme_source_file.resolve(strict=True)),
            "--output-report", str(theme_report),
        ])
        dash_args += ["--theme-report", str(theme_report)]
    elif args.theme_report is not None:
        dash_args += ["--theme-report", str(args.theme_report.resolve(strict=True))]

    if args.ribbon_rs is not None and args.ribbon_report is None:
        ribbon_report = rep / f"{pre}ribbon_parity.json"
        ribbon_args = [
            "--ribbon-rs", str(args.ribbon_rs.resolve(strict=True)),
            "--output-json", str(ribbon_report),
            "--output-md", str(rep / f"{pre}ribbon_parity.md"),
        ]
        if args.ribbon_dispatch_rs is not None:
            ribbon_args += ["--ribbon-dispatch-rs", str(args.ribbon_dispatch_rs.resolve(strict=True))]
        if args.cuix_ribbon_xml is not None:
            ribbon_args += ["--cuix-ribbon-xml"] + [str(x.resolve(strict=True)) for x in args.cuix_ribbon_xml]
        if args.ribbon_engine_cmd_dir is not None:
            ribbon_args += ["--engine-cmd-dir", str(args.ribbon_engine_cmd_dir.resolve(strict=True))]
        if args.ribbon_engine_cmd_dir is not None:
            ui_src = args.ribbon_ui_src_dir or args.ribbon_rs.resolve(strict=True).parent
            if ui_src.is_dir():
                ribbon_args += ["--ui-src-dir", str(ui_src.resolve(strict=True))]
        if args.ribbon_max_silent_noop_risks is not None:
            ribbon_args += ["--max-silent-noop-risks", str(args.ribbon_max_silent_noop_risks)]
        if args.ribbon_max_noop_commands is not None:
            ribbon_args += ["--max-noop-commands", str(args.ribbon_max_noop_commands)]
        if args.ribbon_fail_on_unresolved:
            ribbon_args += ["--fail-on-unresolved"]
        _run_step(toolkit_py, "ribbon-parity-auditor", ribbon_args)
        dash_args += ["--ribbon-report", str(ribbon_report)]
    elif args.ribbon_report is not None:
        dash_args += ["--ribbon-report", str(args.ribbon_report.resolve(strict=True))]

    if args.menu_files is not None and args.menu_shortcut_report is None:
        engine_dir = args.menu_engine_cmd_dir or args.ribbon_engine_cmd_dir
        if engine_dir is None:
            parser.error("--menu-files requires --menu-engine-cmd-dir (or --ribbon-engine-cmd-dir)")
        menu_report = rep / f"{pre}menu_shortcut_parity.json"
        menu_args = (
            ["--menu-files"] + [str(x.resolve(strict=True)) for x in args.menu_files]
            + ["--engine-cmd-dir", str(engine_dir.resolve(strict=True)),
               "--output-json", str(menu_report),
               "--markdown", str(rep / f"{pre}menu_parity.md")]
        )
        if args.accelerator_xml is not None:
            menu_args += ["--accelerator-xml", str(args.accelerator_xml.resolve(strict=True))]
        if args.menu_audit_unbound_shortcuts:
            menu_args.append("--audit-unbound-shortcuts")
        if args.menu_fail_on_unbound_shortcuts:
            menu_args.append("--fail-on-unbound-shortcuts")
        for exclusion in args.menu_exclude_unbound_shortcut:
            menu_args += ["--exclude-unbound-shortcut", exclusion]
        _run_step(toolkit_py, "menu-shortcut-parity-auditor", menu_args)
        dash_args += ["--menu-shortcut-report", str(menu_report)]
    elif args.menu_shortcut_report is not None:
        dash_args += ["--menu-shortcut-report", str(args.menu_shortcut_report.resolve(strict=True))]

    if args.a11y_viewport is not None and args.a11y_input_json is None:
        parser.error("--a11y-viewport requires --a11y-input-json")
    if args.a11y_input_json is not None:
        a11y_report = rep / f"{pre}a11y_tree.json"
        a11y_args = [
            "--input-json", str(args.a11y_input_json.resolve(strict=True)),
            "--out-json", str(a11y_report),
        ]
        if args.a11y_viewport is not None:
            a11y_args += ["--viewport", args.a11y_viewport]
        _run_step(toolkit_py, "a11y-tree-auditor", a11y_args)
        dash_args += ["--a11y-report", str(a11y_report)]

    if args.typography_fail_on_outliers and args.typography_source_dir is None:
        parser.error("--typography-fail-on-outliers requires --typography-source-dir")
    if args.typography_source_dir is not None:
        typo_report = rep / f"{pre}typography_icon_parity.json"
        typo_args = [
            "--source-dir", str(args.typography_source_dir.resolve(strict=True)),
            "--output-json", str(typo_report),
            "--output-md", str(rep / f"{pre}typography_icon_parity.md"),
        ]
        if args.typography_fail_on_outliers:
            typo_args.append("--fail-on-outliers")
        _run_step(toolkit_py, "typography-icon-parity-auditor", typo_args)
        dash_args += ["--typography-icon-report", str(typo_report)]
    if args.interactive_click_report is not None:
        dash_args += ["--interactive-click-report", str(args.interactive_click_report.resolve(strict=True))]

    if len(dash_args) > 2 or args.baseline_dashboard is not None:
        dash_args += ["--output-json", str(rep / f"{pre}parity_dashboard.json"),
                      "--output-md", str(rep / f"{pre}parity_dashboard.md")]
        if args.baseline_dashboard is not None:
            dash_args += ["--baseline-dashboard", str(args.baseline_dashboard.resolve(strict=True))]
        if args.inherit_from_baseline:
            dash_args.append("--inherit-from-baseline")
        if args.fail_on_regression:
            dash_args.append("--fail-on-regression")
        if args.fail_on_gate_gap:
            dash_args.append("--fail-on-gate-gap")
        _run_step(toolkit_py, "parity-dashboard", dash_args)
    print("=== [parity-pipeline] SUMMARY ===", flush=True)
    if args.dialog_audit_placeholders or args.dialog_fail_on_placeholders:
        mode = "fail-on-placeholders" if args.dialog_fail_on_placeholders else "audit-placeholders"
        print(f"[parity-pipeline] dialog_placeholder_audit: active ({mode})", flush=True)
    if args.dialog_audit_unwired_status_notes or args.dialog_max_unwired_status_notes is not None or args.dialog_fail_on_unwired_status_notes:
        print("[parity-pipeline] dialog_unwired_status_notes_audit: active", flush=True)
    if args.visual_inner_inset_px > 0:
        print(f"[parity-pipeline] visual_inner_inset_px: {args.visual_inner_inset_px}", flush=True)
    if args.visual_baseline_report is not None:
        print(f"[parity-pipeline] visual_baseline_report: {args.visual_baseline_report}", flush=True)
    if args.live_capture_plan is not None:
        print(f"[parity-pipeline] live_capture_summary_md: {capture_summary_md}", flush=True)
        print(f"[parity-pipeline] capture_size_mismatches: {len(capture_mismatches)}", flush=True)
    for name in ("visual_capture_parity", "visual_batch_parity"):
        report_path = rep / f"{pre}{name}.json"
        if report_path.is_file():
            _print_visual_summary(report_path)
    full_ui_path = rep / f"{pre}full_ui_dialog.json"
    if args.full_ui_dialog_dir is not None and full_ui_path.is_file():
        full_ui_data = _load_json(full_ui_path)
        csc = full_ui_data.get("control_style_consistency")
        if isinstance(csc, dict):
            print(f"[parity-pipeline] control_style_consistency: {csc.get('consistency_pct', 0):.2f}% "
                  f"(styled={csc.get('styled_count', 0)}, legacy={csc.get('legacy_count', 0)})", flush=True)
        if "missing_dialog_dispatches_count" in full_ui_data:
            print(f"[parity-pipeline] missing_dialog_dispatches_count: {full_ui_data['missing_dialog_dispatches_count']}", flush=True)
    i18n_summary_path = args.i18n_report or rep / f"{pre}i18n.json"
    if i18n_summary_path.is_file():
        try:
            by_file = _load_json(i18n_summary_path).get("hardcoded_ui_strings_by_file")
        except (OSError, ValueError, AttributeError):
            by_file = None
        if isinstance(by_file, list) and by_file:
            top = ", ".join(f"{e.get('file')}({e.get('count')})" for e in by_file[:3] if isinstance(e, dict))
            print(f"[parity-pipeline] top_hardcoded_files: {top}", flush=True)
    dash_metrics = _print_dashboard_metrics(rep / f"{pre}parity_dashboard.json")
    if dash_metrics:
        print("[parity-pipeline] dashboard_metrics_json: "
              + json.dumps(dash_metrics, sort_keys=True), flush=True)
    print("=== [parity-pipeline] COMPLETE ===", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
