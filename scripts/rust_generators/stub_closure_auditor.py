#!/usr/bin/env python3
"""Generic Unimplemented-Stub & Placeholder Closure Auditor.

100% portable (zero hardcoded paths). Scans a target codebase for explicit
stub/placeholder markers (``not available yet``, ``not yet implemented``,
``not supported yet``, ``todo!(``, ``unimplemented!(``, etc.), groups findings
by file and surrounding function/command, and optionally computes a closure
delta against a baseline JSON report.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_PATTERNS = [
    ("not_available_yet", re.compile(r"not\s+available\s+yet", re.IGNORECASE)),
    ("not_yet_implemented", re.compile(r"not\s+yet\s+implemented|not\s+implemented\s+yet", re.IGNORECASE)),
    ("not_supported_yet", re.compile(r"not\s+supported\s+yet", re.IGNORECASE)),
    ("rust_todo_macro", re.compile(r"\btodo!\s*\(")),
    ("rust_unimplemented_macro", re.compile(r"\bunimplemented!\s*\(")),
]

FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
CODE_EXTS = {".rs", ".py", ".ts", ".tsx", ".js", ".cpp", ".cc", ".c", ".h", ".hpp", ".cs"}


def strip_comments(line: str, ext: str, in_block_comment: bool) -> tuple[str, bool]:
    """Strip comments while preserving string literals; returns (code_only, in_block_comment)."""
    is_python = ext == ".py"
    allow_single_quote_str = ext in {".py", ".js", ".ts", ".tsx"}
    out: List[str] = []
    i = 0
    n = len(line)
    in_str: str | None = None
    while i < n:
        ch = line[i]
        if in_block_comment:
            if ch == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == '"' or (allow_single_quote_str and ch == "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if is_python and ch == "#":
            break
        if not is_python and ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                break
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


def scan_directory(source_dir: Path, include_tests: bool, exclude_dirs: List[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return findings
    exclude_set = {d.strip().strip("/\\").lower() for d in exclude_dirs if d.strip()}
    files = [source_dir] if source_dir.is_file() else sorted(source_dir.rglob("*"))
    for f in files:
        if not f.is_file() or f.suffix.lower() not in CODE_EXTS:
            continue
        rel = f.relative_to(source_dir).as_posix() if source_dir.is_dir() else f.name
        rel_parts = {p.lower() for p in Path(rel).parts[:-1]}
        if exclude_set and (rel_parts & exclude_set):
            continue
        if not include_tests and ("tests" in rel_parts or f.name == "tests.rs" or f.name.endswith("_test.rs")):
            continue
        try:
            lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        ext = f.suffix.lower()
        is_python = ext == ".py"
        current_fn = "<module>"
        in_block_comment = False
        cfg_test_pending = False
        cfg_test_depth = 0
        for idx, line in enumerate(lines, start=1):
            code, in_block_comment = strip_comments(line, ext, in_block_comment)
            stripped = code.strip()
            if not include_tests and not is_python:
                if cfg_test_depth > 0:
                    cfg_test_depth += code.count("{") - code.count("}")
                    if cfg_test_depth < 0:
                        cfg_test_depth = 0
                    continue
                if cfg_test_pending:
                    if not stripped or stripped.startswith("#["):
                        continue
                    opens = code.count("{")
                    closes = code.count("}")
                    if opens > 0:
                        cfg_test_depth = max(0, opens - closes)
                        cfg_test_pending = False
                    elif ";" in code:
                        cfg_test_pending = False
                    continue
                if stripped.startswith("#[cfg(test)]"):
                    rest = stripped[len("#[cfg(test)]"):].strip()
                    if rest:
                        opens = rest.count("{")
                        closes = rest.count("}")
                        if opens > 0:
                            cfg_test_depth = max(0, opens - closes)
                        elif ";" not in rest:
                            cfg_test_pending = True
                    else:
                        cfg_test_pending = True
                    continue
            if not stripped:
                continue
            m_fn = FN_RE.match(code)
            if m_fn:
                current_fn = m_fn.group(1)
            for kind, pat in DEFAULT_PATTERNS:
                if pat.search(code):
                    findings.append(
                        {
                            "file": rel,
                            "line": idx,
                            "function": current_fn,
                            "kind": kind,
                            "snippet": stripped[:180],
                        }
                    )
                    break
    return findings


def run_self_test() -> int:
    import tempfile

    rs_fixture = """
fn lifetime_ok<'a>(s: &'a str) -> &'a str { s } // todo!() in trailing comment on same line as lifetime must be stripped
/* multi-line block comment:
   not available yet
   unimplemented!()
*/
#[cfg(test)]
mod unit_tests {
    fn helper() {
        todo!("inside cfg(test) must be excluded");
    }
}
#[cfg(test)] fn inline_test() { todo!("single-line cfg(test) excluded"); }

fn real_cmd() -> &'static str {
    "feature is not available yet"
}
"""
    py_fixture = """
# not available yet in python comment must be stripped
def real_py():
    return "not yet implemented"
"""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "real.rs").write_text(rs_fixture, encoding="utf-8")
        (root / "real.py").write_text(py_fixture, encoding="utf-8")
        (root / "excluded").mkdir()
        (root / "excluded" / "gen.rs").write_text('fn g() { todo!(); }\n', encoding="utf-8")
        findings = scan_directory(root, include_tests=False, exclude_dirs=["excluded"])

    got = [(f["file"], f["function"], f["kind"]) for f in findings]
    expected = [
        ("real.py", "<module>", "not_yet_implemented"),
        ("real.rs", "real_cmd", "not_available_yet"),
    ]
    if got != expected:
        print(json.dumps({"self_test": "FAIL", "got": got, "expected": expected}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps({"self_test": "PASS", "cases": 6}, indent=2))
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit unimplemented stubs and placeholders across a codebase."
    )
    parser.add_argument("--source-dir", default="", help="Root directory or file to scan.")
    parser.add_argument("--include-tests", action="store_true", help="Include test modules/files in scan.")
    parser.add_argument("--exclude-dirs", nargs="*", default=[], help="Directory names to skip (e.g. parity_generated vendor).")
    parser.add_argument("--baseline", default="", help="Optional previous JSON report to compute closure delta.")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in regression test and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.source_dir:
        print("error: --source-dir is required unless --self-test is passed", file=sys.stderr)
        return 2

    source_dir = Path(args.source_dir)
    findings = scan_directory(source_dir, include_tests=args.include_tests, exclude_dirs=args.exclude_dirs)
    by_kind = Counter(item["kind"] for item in findings)
    by_file = Counter(item["file"] for item in findings)

    report: Dict[str, Any] = {
        "total_stubs": len(findings),
        "by_kind": dict(sorted(by_kind.items())),
        "top_files": [{"file": k, "count": v} for k, v in by_file.most_common(30)],
        "findings": findings,
    }

    if args.baseline:
        base_path = Path(args.baseline)
        if not base_path.is_file():
            print(f"error: baseline file not found: {base_path}", file=sys.stderr)
            return 2
        try:
            base_data = json.loads(base_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: invalid baseline JSON ({base_path}): {exc}", file=sys.stderr)
            return 2
        total_val = base_data.get("total_stubs") if isinstance(base_data, dict) else None
        if not isinstance(total_val, int) or isinstance(total_val, bool):
            print(f"error: baseline JSON must be an object with integer 'total_stubs': {base_path}", file=sys.stderr)
            return 2
        base_total = int(total_val)
        report["baseline_total_stubs"] = base_total
        report["closed_since_baseline"] = base_total - len(findings)

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
