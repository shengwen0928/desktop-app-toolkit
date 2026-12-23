"""Headless Regression Runner (`headless_regression_runner.py`).
Runs unified CI/pre-ship checks across any Rust desktop workspace:
  - Architecture & Zero-Skeleton Gate (`audit_rust_architecture`)
  - Defensive Secret Scan (`audit_repo_secrets`)
  - 1px pixel + structural UIA mutation self-test (`parity_gate mutate-test`)
  - Optional `cargo test --offline --lib` execution
  - Optional strict parity checklist + manifest contradiction audit
A passing structural run is reported as TECHNICAL_GATES_PASSED_PARITY_NOT_CERTIFIED
unless a full strict parity checklist is supplied and certified.
"""
import argparse
import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

from audit_repo_secrets import scan_directory
from audit_rust_architecture import audit_rust_tree
from parity_gate import cmd_mutate_test
from strict_parity_audit import audit_checklist, sha256_file


def run_regression(root: Path, run_cargo_test: bool = False, allow_readonly_pat: bool = False,
                   checklist: Path | None = None, manifest: Path | None = None):
    rust_res = audit_rust_tree(root)
    sec_res = scan_directory(root, allow_read_pat=allow_readonly_pat)
    mutation_ok = True
    mutation_detail = {}
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_mutate_test(None)
        for line in reversed(buf.getvalue().splitlines()):
            try:
                mutation_detail = json.loads(line)
                break
            except Exception:
                continue
    except SystemExit as e:
        mutation_ok = False
        mutation_detail = {"error": str(e)}

    cargo_status = "SKIPPED"
    if run_cargo_test and (root / "Cargo.toml").is_file():
        proc = subprocess.run(["cargo", "test", "--offline", "--lib"], cwd=str(root), capture_output=True, text=True)
        cargo_status = "PASS" if proc.returncode == 0 else "FAIL"

    parity_certified = False
    strict_audit = {"status": "SKIPPED", "strict_certified": False,
                    "scope_note": "No --checklist supplied; parity is NOT certified"}
    ok = (rust_res["status"] == "PASS") and (cargo_status in ("SKIPPED", "PASS")) and mutation_ok
    if checklist is not None:
        try:
            data = json.loads(Path(checklist).read_text(encoding="utf-8"))
            rep = audit_checklist(data, Path(manifest) if manifest else None)
            parity_certified = rep["strict_certified"]
            strict_audit = {
                "status": "PASS" if parity_certified else "FAIL",
                "strict_certified": parity_certified,
                "checklist_sha256": sha256_file(Path(checklist)),
                "summary": rep["summary"],
                "failed_gates": [k for k, v in rep["gates"].items() if not v],
                "manifest_audit": rep.get("manifest_audit"),
            }
            if not parity_certified:
                ok = False
        except Exception as e:
            strict_audit = {"status": "FAIL", "strict_certified": False, "error": str(e)}
            ok = False

    if not ok:
        overall_status = "FAIL"
    elif parity_certified:
        overall_status = "PASS_PARITY_CERTIFIED"
    else:
        overall_status = "TECHNICAL_GATES_PASSED_PARITY_NOT_CERTIFIED"

    report = {
        "workspace": str(root.resolve()),
        "overall_status": overall_status,
        "parity_certified": parity_certified,
        "scope_note": (
            "Structural checks, cargo test and 1px/UIA mutation self-tests do not prove "
            "UI or behavioral parity. Supply --checklist (+ optional --manifest) for certification."
        ),
        "rust_architecture": {"status": rust_res["status"], "files": rust_res["files_checked"], "violations": rust_res["violations_count"]},
        "secret_audit": {"status": sec_res["status"], "files": sec_res["files_scanned"], "findings": sec_res["findings_count"]},
        "parity_mutation_self_test": {
            "status": "PASS" if mutation_ok else "FAIL",
            "caught_1px": mutation_detail.get("caught_changed_pixels") == 1,
            "caught_uia_mutations": mutation_detail.get("caught_uia_mutations", {}),
        },
        "strict_parity_audit": strict_audit,
        "cargo_test_lib": cargo_status,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if not ok:
        sys.exit(1)


def main():
    p = argparse.ArgumentParser(description="Headless Regression Runner for Rust Desktop Workspaces")
    p.add_argument("--root", required=True)
    p.add_argument("--cargo-test", action="store_true")
    p.add_argument("--allow-readonly-pat", action="store_true")
    p.add_argument("--checklist", default=None)
    p.add_argument("--manifest", default=None)
    args = p.parse_args()
    run_regression(Path(args.root), args.cargo_test, args.allow_readonly_pat,
                   Path(args.checklist) if args.checklist else None,
                   Path(args.manifest) if args.manifest else None)


if __name__ == "__main__":
    main()
