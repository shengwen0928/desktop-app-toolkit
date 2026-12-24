#!/usr/bin/env python3
"""Unified Self-Test, Syntax & Portability Gate for desktop-app-toolkit.

100% portable (zero hardcoded paths). Discovers its own toolkit root relative
to ``__file__`` (or ``--toolkit-root``), then verifies:
  1. ``py_compile`` on every ``.py`` file under ``scripts/`` (zero syntax errors),
  2. ``portability-audit --scripts-only --fail-on-hardcoded`` (zero hardcoded paths),
  3. Built-in ``--self-test`` suites (e.g. ``dialog_binding_auditor.py --self-test``).

Returns exit code 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import json
import py_compile
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List


def run_all(toolkit_root: Path) -> tuple[int, Dict[str, Any]]:
    scripts_dir = toolkit_root / "scripts"
    py_files = sorted(scripts_dir.rglob("*.py")) if scripts_dir.is_dir() else []

    syntax_errors: List[Dict[str, str]] = []
    for f in py_files:
        try:
            py_compile.compile(str(f), doraise=True)
        except py_compile.PyCompileError as exc:
            syntax_errors.append({"file": f.relative_to(toolkit_root).as_posix(), "error": str(exc)})

    toolkit_py = scripts_dir / "toolkit.py"
    sub_checks: List[Dict[str, Any]] = []
    commands = [
        ("portability_audit", [sys.executable, str(toolkit_py), "portability-audit", "--root", str(toolkit_root), "--scripts-only", "--fail-on-hardcoded"]),
        ("portability_audit_selftest", [sys.executable, str(toolkit_py), "portability-audit", "--self-test"]),
        ("dialog_binding_auditor_selftest", [sys.executable, str(toolkit_py), "dialog-binding-auditor", "--self-test"]),
        ("stub_closure_auditor_selftest", [sys.executable, str(toolkit_py), "stub-closure-auditor", "--self-test"]),
        ("icon_parity_sync_selftest", [sys.executable, str(toolkit_py), "icon-parity-sync", "--self-test"]),
    ]

    all_ok = len(syntax_errors) == 0 and len(py_files) > 0
    for name, cmd in commands:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        ok = proc.returncode == 0
        if not ok:
            all_ok = False
        sub_checks.append(
            {
                "name": name,
                "returncode": proc.returncode,
                "ok": ok,
                "stdout_tail": proc.stdout.strip()[-400:],
                "stderr_tail": proc.stderr.strip()[-400:],
            }
        )

    report = {
        "toolkit_root": str(toolkit_root),
        "py_files_compiled": len(py_files),
        "syntax_error_count": len(syntax_errors),
        "syntax_errors": syntax_errors,
        "sub_checks": sub_checks,
        "all_passed": all_ok,
    }
    return (0 if all_ok else 1), report


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run unified syntax, portability, and self-test gate for desktop-app-toolkit.")
    parser.add_argument("--toolkit-root", default="", help="Optional toolkit root directory (defaults to parent of scripts/).")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    args = parser.parse_args(argv)

    root = Path(args.toolkit_root).resolve() if args.toolkit_root else Path(__file__).resolve().parents[2]
    rc, report = run_all(root)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
