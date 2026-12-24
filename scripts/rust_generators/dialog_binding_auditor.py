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


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit unwired/dead UI button calls in Rust UI code.")
    parser.add_argument("--source-dir", required=True, help="UI source directory or file to scan.")
    parser.add_argument("--include-controls", action="store_true", help="Also audit checkbox(), slider(), edit_h(), and radio() bindings in addition to button().")
    parser.add_argument("--baseline", default="", help="Optional previous JSON report to compute closure delta.")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    args = parser.parse_args(argv)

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
