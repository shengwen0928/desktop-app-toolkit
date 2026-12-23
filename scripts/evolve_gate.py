"""Evolve Gate: Unified Pre-Release Quality, Architecture, Security & Parity Orchestrator.
Fuses:
  1. craft-anything Zero-Skeleton & Unsafe Gate (audit_rust_architecture)
  2. RedTeam Defensive Secret Audit (audit_repo_secrets)
  3. 100x Must-Not-Break 1px pixel + structural UIA mutation self-test (parity_gate)
  4. Optional strict denominator-locked parity audit (strict_parity_audit)
     with an optional manifest contradiction audit.
Structural gates alone NEVER certify UI or behavioral parity. Without a
certified checklist the status is TECHNICAL_GATES_ONLY_PARITY_NOT_CERTIFIED.
"""
import argparse
import contextlib
import io
import json
import sys
from pathlib import Path

from audit_repo_secrets import scan_directory
from audit_rust_architecture import audit_rust_tree
from parity_gate import cmd_mutate_test
from strict_parity_audit import audit_checklist, sha256_file


def run_all_gates(root: Path, allow_readonly_pat: bool = False, strict_secrets: bool = True,
                  checklist: Path | None = None, manifest: Path | None = None):
    gates = {}
    overall_ok = True

    # Gate 1: Rust Zero-Skeleton & Unsafe Comment Check
    rust_res = audit_rust_tree(root)
    gates["rust_architecture"] = {
        "status": rust_res["status"],
        "files_checked": rust_res["files_checked"],
        "violations": rust_res["violations_count"],
        "advisories": rust_res["advisories_count"],
    }
    if rust_res["status"] != "PASS":
        overall_ok = False

    # Gate 2: Defensive Secret Scan
    sec_res = scan_directory(root, allow_read_pat=allow_readonly_pat)
    gates["secret_audit"] = {
        "status": sec_res["status"],
        "files_scanned": sec_res["files_scanned"],
        "findings": sec_res["findings_count"],
        "details": sec_res["findings"][:5],
    }
    if strict_secrets and sec_res["status"] != "PASS":
        overall_ok = False

    # Gate 3: 100x Must-Not-Break 1px pixel + structural UIA mutation self-test
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_mutate_test(None)
        result_line = {}
        for line in reversed(buf.getvalue().splitlines()):
            try:
                result_line = json.loads(line)
                break
            except Exception:
                continue
        gates["parity_mutation_self_test"] = {
            "status": "PASS",
            "caught_1px_defect": result_line.get("caught_changed_pixels") == 1,
            "caught_uia_mutations": result_line.get("caught_uia_mutations", {}),
            "scope_note": "Self-test of the gate itself; does not verify the target app's UI or behavior",
        }
        if not gates["parity_mutation_self_test"]["caught_1px_defect"]:
            gates["parity_mutation_self_test"]["status"] = "FAIL"
            overall_ok = False
    except SystemExit as e:
        gates["parity_mutation_self_test"] = {"status": "FAIL", "error": str(e)}
        overall_ok = False

    # Gate 4: Strict parity audit (independent denominator, evidence-verified)
    parity_certified = False
    if checklist is not None:
        try:
            data = json.loads(Path(checklist).read_text(encoding="utf-8"))
        except Exception as e:
            gates["strict_parity_audit"] = {"status": "FAIL", "error": f"checklist unreadable: {e}"}
            overall_ok = False
        else:
            report = audit_checklist(data, Path(manifest) if manifest else None)
            parity_certified = report["strict_certified"]
            gates["strict_parity_audit"] = {
                "status": "PASS" if parity_certified else "FAIL",
                "strict_certified": parity_certified,
                "checklist_sha256": sha256_file(Path(checklist)),
                "summary": report["summary"],
                "failed_gates": [k for k, v in report["gates"].items() if not v],
                "manifest_audit": report.get("manifest_audit"),
                "high_severity_issue_count": report.get("high_severity_issue_count"),
            }
            if manifest is not None and not Path(manifest).is_file():
                gates["strict_parity_audit"]["status"] = "FAIL"
                gates["strict_parity_audit"]["error"] = f"manifest not found: {manifest}"
                parity_certified = False
            if not parity_certified:
                overall_ok = False
    else:
        gates["strict_parity_audit"] = {
            "status": "SKIPPED",
            "strict_certified": False,
            "scope_note": "No --checklist supplied; structural gates cannot prove UI/behavioral parity",
        }

    if not overall_ok:
        overall_status = "BLOCKED"
    elif parity_certified:
        overall_status = "READY_TO_SHIP_PARITY_CERTIFIED"
    else:
        overall_status = "TECHNICAL_GATES_ONLY_PARITY_NOT_CERTIFIED"

    scorecard = {
        "workspace": str(root.resolve()),
        "overall_status": overall_status,
        "parity_certified": parity_certified,
        "scope_note": (
            "READY_TO_SHIP_PARITY_CERTIFIED requires a passing strict_parity_audit checklist. "
            "Compilation, command execution and 1px mutation self-tests are not UI/behavioral parity."
        ),
        "gates": gates,
    }
    print(json.dumps(scorecard, indent=2, ensure_ascii=False))
    if not overall_ok:
        sys.exit(1)


def main():
    p = argparse.ArgumentParser(description="Evolve Gate: Unified Quality, Security & Parity Scorecard")
    p.add_argument("--root", required=True, help="Target workspace root")
    p.add_argument("--allow-readonly-pat", action="store_true", help="Allow readonly update PATs annotated readonly")
    p.add_argument("--advisory-secrets", action="store_true", help="Report secret findings without failing overall gate")
    p.add_argument("--checklist", default=None, help="Completed strict-parity-checklist JSON for real parity certification")
    p.add_argument("--manifest", default=None, help="Optional scorecard manifest to audit for contradictions")
    args = p.parse_args()
    run_all_gates(Path(args.root), allow_readonly_pat=args.allow_readonly_pat,
                  strict_secrets=not args.advisory_secrets,
                  checklist=Path(args.checklist) if args.checklist else None,
                  manifest=Path(args.manifest) if args.manifest else None)


if __name__ == "__main__":
    main()
