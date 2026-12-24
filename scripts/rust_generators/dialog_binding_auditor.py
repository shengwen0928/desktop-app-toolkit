#!/usr/bin/env python3
"""Generic Unwired UI Control & Dead-Button Auditor.

100% portable (zero hardcoded paths). Scans UI source files for painted
interactive button calls (e.g. ``cx.button("id", ...)``) whose boolean click
result is discarded as a bare statement rather than checked by an ``if`` /
``let`` / ``match`` / assignment expression.

Outputs a JSON audit report listing every unwired button with exact file,
line number, control key, and label, plus optional closure delta against a
``--baseline`` JSON report.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

CALL_START_RE = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*\.)?(button)\(\s*"([^"]+)"')
ALL_CTRL_START_RE = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*\.)?(button|checkbox|slider|edit_h|radio)\(\s*"([^"]+)"')
LABEL_RE = re.compile(r'tr\(\s*"([^"]+)"\s*\)|,\s*"([^"]+)"\s*,')


def _strip_rust_comments(text: str) -> str:
    """Replace // and /* */ comments with spaces while preserving line count and string literals."""
    out: List[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_block = False
    while i < n:
        ch = text[i]
        if in_block:
            if ch == "*" and i + 1 < n and text[i + 1] == "/":
                out.append("  ")
                in_block = False
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            in_block = True
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    in_str = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def scan_ui_dir(source_dir: Path, include_controls: bool = False) -> Dict[str, Any]:
    unwired: List[Dict[str, Any]] = []
    handled: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return {"unwired": unwired, "handled": handled}
    pat = ALL_CTRL_START_RE if include_controls else CALL_START_RE
    files = [source_dir] if source_dir.is_file() else sorted(source_dir.rglob("*.rs"))
    for f in files:
        if not f.is_file():
            continue
        rel = f.relative_to(source_dir).as_posix() if source_dir.is_dir() else f.name
        try:
            raw = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        cleaned = _strip_rust_comments(raw)
        for m in pat.finditer(cleaned):
            kind = m.group(1)
            key = m.group(2)
            paren_open = cleaned.find("(", m.start())
            if paren_open == -1:
                continue
            paren_close = _find_matching_paren(cleaned, paren_open)
            if paren_close == -1:
                continue
            line_no = cleaned.count("\n", 0, m.start()) + 1
            line_start = cleaned.rfind("\n", 0, m.start()) + 1
            prefix = cleaned[line_start:m.start()].strip()
            call_body = cleaned[paren_open:paren_close + 1]
            tail = cleaned[paren_close + 1:].lstrip()

            m_lbl = LABEL_RE.search(call_body)
            label = (m_lbl.group(1) or m_lbl.group(2)) if m_lbl else ""
            snippet = " ".join(cleaned[line_start:paren_close + 2].split())[:180]

            # Empty `if ... button(...) {}` handler is still an unwired dead control!
            if prefix == "if" or prefix.startswith("if ") or prefix.endswith("else if"):
                if tail.startswith("{"):
                    after_brace = tail[1:].lstrip()
                    if after_brace.startswith("}"):
                        unwired.append({"file": rel, "line": line_no, "kind": kind, "key": key, "label": label, "reason": "empty_handler", "snippet": snippet})
                        continue
                handled.append({"file": rel, "line": line_no, "kind": kind, "key": key})
                continue

            if re.search(r'\b(?:if|let|match|return)\b', prefix) or prefix.endswith(("=", "||", "&&")):
                handled.append({"file": rel, "line": line_no, "kind": kind, "key": key})
                continue

            if tail.startswith(";"):
                unwired.append({"file": rel, "line": line_no, "kind": kind, "key": key, "label": label, "reason": "discarded_result", "snippet": snippet})
            else:
                handled.append({"file": rel, "line": line_no, "kind": kind, "key": key})
    return {"unwired": unwired, "handled": handled}


def run_self_test() -> int:
    import tempfile

    fixture = """
fn sample(cx: &mut CX) {
    if cx.button("empty_direct", 0.0, 0.0, 10.0, 10.0, "A", Btn::Normal) {}
    if cx.button("empty_comment", 0.0, 0.0, 10.0, 10.0, "B", Btn::Normal) { /* todo */ }
    cx.button(
        "multiline_bare",
        0.0, 0.0, 10.0, 10.0,
        "C",
        Btn::Normal,
    );
    if cx.button(
        "multiline_handled",
        0.0, 0.0, 10.0, 10.0,
        "D",
        Btn::Normal,
    ) {
        go();
    }
    // cx.button("commented_out", 0.0, 0.0, 10.0, 10.0, "E", Btn::Normal);
    let _ok = cx.button("let_handled", 0.0, 0.0, 10.0, 10.0, "F", Btn::Normal);
    cx.checkbox("chk_bare", 0.0, 0.0, "G", true);
    if cx.checkbox("chk_empty", 0.0, 0.0, "H", true) {}
    if cx.checkbox("chk_handled", 0.0, 0.0, "I", true) { go(); }
    cx.slider("sld_bare", 0.0, 10.0, 5.0, 0.0, 10.0, 5.0, true);
    if cx.slider("sld_handled", 0.0, 10.0, 5.0, 0.0, 10.0, 5.0, true) { go(); }
    cx.edit_h("ed_bare", 0.0, 0.0, 40.0, 20.0, "1", true);
    if cx.edit_h("ed_handled", 0.0, 0.0, 40.0, 20.0, "1", true) { go(); }
    cx.radio("rad_bare", 0, 0.0, 0.0, "R", 0);
}
"""
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "fixture.rs"
        p.write_text(fixture, encoding="utf-8")
        res_btn = scan_ui_dir(p, include_controls=False)
        res_all = scan_ui_dir(p, include_controls=True)

    # 1. Default button-only mode must exclude checkbox/slider (backward compatibility).
    btn_unwired = {(i["kind"], i["key"]): i["reason"] for i in res_btn["unwired"]}
    btn_handled = {(i["kind"], i["key"]) for i in res_btn["handled"]}
    exp_btn_unwired = {
        ("button", "empty_direct"): "empty_handler",
        ("button", "empty_comment"): "empty_handler",
        ("button", "multiline_bare"): "discarded_result",
    }
    exp_btn_handled = {("button", "multiline_handled"), ("button", "let_handled")}

    # 2. --include-controls mode must include button, checkbox, and slider with accurate kind + reason.
    all_unwired = {(i["kind"], i["key"]): i["reason"] for i in res_all["unwired"]}
    all_handled = {(i["kind"], i["key"]) for i in res_all["handled"]}
    exp_all_unwired = {
        **exp_btn_unwired,
        ("checkbox", "chk_bare"): "discarded_result",
        ("checkbox", "chk_empty"): "empty_handler",
        ("slider", "sld_bare"): "discarded_result",
        ("edit_h", "ed_bare"): "discarded_result",
        ("radio", "rad_bare"): "discarded_result",
    }
    exp_all_handled = {
        *exp_btn_handled,
        ("checkbox", "chk_handled"),
        ("slider", "sld_handled"),
        ("edit_h", "ed_handled"),
    }

    if (
        btn_unwired != exp_btn_unwired
        or btn_handled != exp_btn_handled
        or all_unwired != exp_all_unwired
        or all_handled != exp_all_handled
    ):
        print(
            json.dumps(
                {
                    "self_test": "FAIL",
                    "btn_unwired_ok": btn_unwired == exp_btn_unwired,
                    "btn_handled_ok": btn_handled == exp_btn_handled,
                    "all_unwired_ok": all_unwired == exp_all_unwired,
                    "all_handled_ok": all_handled == exp_all_handled,
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1
    total_cases = len(exp_all_unwired) + len(exp_all_handled) + 1  # +1 commented_out
    print(json.dumps({"self_test": "PASS", "modes": ["button_only", "include_controls"], "cases": total_cases}, indent=2))
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit unwired/dead UI button calls in Rust UI code.")
    parser.add_argument("--source-dir", default="", help="UI source directory or file to scan.")
    parser.add_argument("--include-controls", action="store_true", help="Also audit checkbox(), slider(), edit_h(), and radio() bindings in addition to button().")
    parser.add_argument("--baseline", default="", help="Optional previous JSON report to compute closure delta.")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in dual-mode regression test and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()
    if not args.source_dir:
        print("error: --source-dir is required unless --self-test is passed", file=sys.stderr)
        return 2

    res = scan_ui_dir(Path(args.source_dir), include_controls=args.include_controls)
    unwired = res["unwired"]
    handled = res["handled"]
    by_file = Counter(item["file"] for item in unwired)

    report: Dict[str, Any] = {
        "total_unwired_controls": len(unwired),
        "total_handled_controls": len(handled),
        "total_unwired_buttons": sum(1 for item in unwired if item.get("kind") == "button"),
        "total_handled_buttons": sum(1 for item in handled if item.get("kind") == "button"),
        "by_file": dict(sorted(by_file.items())),
        "unwired_buttons": unwired,
    }

    if args.baseline:
        bp = Path(args.baseline)
        if not bp.is_file():
            print(f"error: baseline file not found: {bp}", file=sys.stderr)
            return 2
        try:
            bdata = json.loads(bp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: invalid baseline JSON ({bp}): {exc}", file=sys.stderr)
            return 2
        bval = bdata.get("total_unwired_buttons") if isinstance(bdata, dict) else None
        if not isinstance(bval, int) or isinstance(bval, bool):
            print(f"error: baseline JSON must have integer 'total_unwired_buttons': {bp}", file=sys.stderr)
            return 2
        report["baseline_unwired_buttons"] = bval
        report["closed_since_baseline"] = bval - len(unwired)

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
