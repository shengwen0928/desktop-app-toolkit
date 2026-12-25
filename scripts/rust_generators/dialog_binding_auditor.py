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
ALL_CTRL_START_RE = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*\.)?(button|checkbox|slider|edit_h|edit|radio)\(\s*"([^"]+)"')
COMBO_START_RE = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*\.)?(combo|combo_h)\(\s*"([^"]+)"')
COMBO_READ_RE = re.compile(r'\.combos\.get\(\s*"([^"]+)"\s*\)')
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


CFG_TEST_RE = re.compile(r'#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]')
DEFAULT_EXCLUDE_DIRS = ["tests"]
UNWIRED_ITEMS_LIMIT = 50


def _blank_preserving_newlines(text: str) -> str:
    return "".join("\n" if c == "\n" else " " for c in text)


def _strip_cfg_test_blocks(text: str) -> str:
    """Blank out items annotated with ``#[cfg(test)]`` (keeps line numbers stable)."""
    out = text
    pos = 0
    while True:
        m = CFG_TEST_RE.search(out, pos)
        if not m:
            break
        i = m.end()
        n = len(out)
        end = -1
        in_str = False
        depth = 0
        while i < n:
            ch = out[i]
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "'" and i + 2 < n and out[i + 2] == "'" and out[i + 1] != "\\":
                i += 3
                continue
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
            elif ch == ";" and depth == 0:
                end = i + 1
                break
            i += 1
        if end == -1:
            end = n
        out = out[:m.start()] + _blank_preserving_newlines(out[m.start():end]) + out[end:]
        pos = end
    return out


def _is_test_file(path: Path) -> bool:
    return path.name == "tests.rs" or path.name.endswith("_tests.rs")


def iter_rust_files(source_dir: Path, exclude_dirs: List[str] | None = None) -> List[Path]:
    """List ``*.rs`` files under ``source_dir`` skipping excluded dirs and test files."""
    if source_dir.is_file():
        return [source_dir]
    excl = {d.strip().lower() for d in (DEFAULT_EXCLUDE_DIRS if exclude_dirs is None else exclude_dirs) if d.strip()}
    result: List[Path] = []
    for f in sorted(source_dir.rglob("*.rs")):
        if not f.is_file() or _is_test_file(f):
            continue
        parts = f.relative_to(source_dir).parts[:-1]
        if any(p.lower() in excl for p in parts):
            continue
        result.append(f)
    return result


def _clean_source(raw: str) -> str:
    return _strip_cfg_test_blocks(_strip_rust_comments(raw))


def scan_ui_dir(source_dir: Path, include_controls: bool = False, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    unwired: List[Dict[str, Any]] = []
    handled: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return {"unwired": unwired, "handled": handled}
    pat = ALL_CTRL_START_RE if include_controls else CALL_START_RE
    files = iter_rust_files(source_dir, exclude_dirs)
    for f in files:
        if not f.is_file():
            continue
        rel = f.relative_to(source_dir).as_posix() if source_dir.is_dir() else f.name
        try:
            raw = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        cleaned = _clean_source(raw)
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
            # Skip explicitly disabled edit fields (e.g. `cx.edit("...", ..., false)`).
            if kind in ("edit", "edit_h") and re.search(r',\s*false\s*\)$', call_body):
                continue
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


def _group_key(control_key: str) -> str:
    """Group a control key by its leading prefix before '_' (e.g. 'sel_gripblock' -> 'sel')."""
    if "_" in control_key:
        head = control_key.split("_", 1)[0].strip().lower()
        if head:
            return head
    return "other"


def build_action_plan(unwired: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group unwired controls/buttons by prefix group for targeted wiring work."""
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for item in unwired:
        grp = _group_key(str(item.get("key", "")))
        buckets.setdefault(grp, []).append(item)
    plan: Dict[str, Any] = {}
    for grp in sorted(buckets, key=lambda k: (-len(buckets[k]), k)):
        items = buckets[grp]
        keys = sorted({str(it.get("key", "")) for it in items if it.get("key")})
        btn_cnt = sum(1 for it in items if it.get("kind") == "button")
        plan[grp] = {
            "control_count": len(items),
            "button_count": btn_cnt,
            "interactive_control_count": len(items) - btn_cnt,
            "keys": keys,
        }
    return plan


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit unwired/dead UI button calls in Rust UI code.")
    parser.add_argument("--source-dir", required=True, help="UI source directory or file to scan.")
    parser.add_argument("--include-controls", action="store_true", help="Also audit checkbox(), slider(), edit_h(), and radio() bindings in addition to button().")
    parser.add_argument("--baseline", default="", help="Optional previous JSON report to compute closure delta.")
    parser.add_argument("--emit-action-plan", action="store_true", help="Include prefix-grouped unwired control action plan in the JSON report.")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if unwired button or control counts increase vs --baseline.")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    parser.add_argument("--exclude-dirs", nargs="*", default=list(DEFAULT_EXCLUDE_DIRS), help="Directory names to skip while scanning (default: tests). Test files (tests.rs, *_tests.rs) and #[cfg(test)] blocks are always skipped.")
    args = parser.parse_args(argv)

    if args.fail_on_regression and not args.baseline:
        print("error: --fail-on-regression requires --baseline", file=sys.stderr)
        return 2

    res = scan_ui_dir(Path(args.source_dir), include_controls=args.include_controls, exclude_dirs=args.exclude_dirs)
    unwired = res["unwired"]
    handled = res["handled"]
    by_file = Counter(item["file"] for item in unwired)
    unwired_buttons_count = sum(1 for item in unwired if item.get("kind") == "button")
    handled_buttons_count = sum(1 for item in handled if item.get("kind") == "button")

    # Also cross-check combo() / combo_h() keys against .combos.get("key") consumers in source_dir.
    src_root = Path(args.source_dir)
    rs_files = iter_rust_files(src_root, args.exclude_dirs) if src_root.exists() else []
    combo_declared: Dict[str, str] = {}
    combo_consumed: set[str] = set()
    for rf in rs_files:
        txt = _clean_source(rf.read_text(encoding="utf-8", errors="ignore"))
        rel = rf.name if src_root.is_file() else str(rf.relative_to(src_root)).replace("\\", "/")
        for m in COMBO_START_RE.finditer(txt):
            combo_declared.setdefault(m.group(2), rel)
        for m in COMBO_READ_RE.finditer(txt):
            combo_consumed.add(m.group(1))
    handled_combos = sorted(k for k in combo_declared if k in combo_consumed)
    unwired_combos = sorted(k for k in combo_declared if k not in combo_consumed)

    report: Dict[str, Any] = {
        "total_unwired_controls": len(unwired),
        "total_handled_controls": len(handled),
        "total_unwired_buttons": unwired_buttons_count,
        "total_handled_buttons": handled_buttons_count,
        "total_unwired_interactive_controls": len(unwired) - unwired_buttons_count,
        "total_handled_interactive_controls": len(handled) - handled_buttons_count,
        "total_handled_combos": len(handled_combos),
        "total_unwired_combos": len(unwired_combos),
        "unwired_combos": unwired_combos,
        "by_file": dict(sorted(by_file.items())),
        "unwired_buttons": unwired,
    }
    def _item_rows(want_button: bool) -> List[Dict[str, Any]]:
        rows = [
            {
                "file": it["file"],
                "line": it["line"],
                "group": _group_key(str(it.get("key", ""))),
                "id": it.get("key", ""),
                "kind": it.get("kind", ""),
                "label": it.get("label", "") or "",
            }
            for it in unwired
            if (it.get("kind") == "button") == want_button
        ]
        rows.sort(key=lambda r: (r["group"], r["file"], r["line"]))
        return rows[:UNWIRED_ITEMS_LIMIT]

    report["unwired_interactive_items"] = _item_rows(False)
    report["unwired_button_items"] = _item_rows(True)
    if len(rs_files) > 1:
        top: Dict[str, Dict[str, int]] = {}
        for item in unwired:
            rec = top.setdefault(item["file"], {"unwired_controls": 0, "unwired_interactive": 0, "unwired_buttons": 0})
            rec["unwired_controls"] += 1
            if item.get("kind") == "button":
                rec["unwired_buttons"] += 1
            else:
                rec["unwired_interactive"] += 1
        report["top_files"] = [
            {"file": fname, **rec}
            for fname, rec in sorted(top.items(), key=lambda kv: (-kv[1]["unwired_controls"], kv[0]))
        ]
    if args.emit_action_plan:
        plan = build_action_plan(unwired)
        report["unwired_by_group"] = plan
        interactive_groups = {
            grp: info
            for grp, info in sorted(
                plan.items(),
                key=lambda kv: (-kv[1].get("interactive_control_count", 0), kv[0]),
            )
            if info.get("interactive_control_count", 0) > 0
        }
        report["unwired_interactive_by_group"] = interactive_groups

    regressions: List[str] = []
    if args.baseline:
        bp = Path(args.baseline)
        if not bp.is_file():
            print(f"error: baseline file not found: {bp}", file=sys.stderr)
            return 2
        try:
            bdata = json.loads(bp.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: invalid baseline JSON ({bp}): {exc}", file=sys.stderr)
            return 2
        if not isinstance(bdata, dict):
            print(f"error: baseline JSON must be an object: {bp}", file=sys.stderr)
            return 2
        b_btn = bdata.get("total_unwired_buttons")
        if not isinstance(b_btn, int) or isinstance(b_btn, bool) or b_btn < 0:
            print(f"error: baseline JSON must have non-negative integer 'total_unwired_buttons': {bp}", file=sys.stderr)
            return 2
        report["baseline_unwired_buttons"] = b_btn
        report["closed_buttons_since_baseline"] = b_btn - unwired_buttons_count
        if unwired_buttons_count > b_btn:
            regressions.append(f"total_unwired_buttons increased from {b_btn} to {unwired_buttons_count}")

        b_ctrl = bdata.get("total_unwired_controls")
        if b_ctrl is not None:
            if not isinstance(b_ctrl, int) or isinstance(b_ctrl, bool) or b_ctrl < 0:
                print(f"error: baseline 'total_unwired_controls' must be a non-negative integer: {bp}", file=sys.stderr)
                return 2
            report["baseline_unwired_controls"] = b_ctrl
            report["closed_controls_since_baseline"] = b_ctrl - len(unwired)
            if args.include_controls and len(unwired) > b_ctrl:
                regressions.append(f"total_unwired_controls increased from {b_ctrl} to {len(unwired)}")
        elif args.include_controls:
            print(f"error: baseline JSON missing 'total_unwired_controls' required with --include-controls: {bp}", file=sys.stderr)
            return 2

        b_combo = bdata.get("total_unwired_combos")
        if b_combo is not None:
            if not isinstance(b_combo, int) or isinstance(b_combo, bool) or b_combo < 0:
                print(f"error: baseline 'total_unwired_combos' must be a non-negative integer: {bp}", file=sys.stderr)
                return 2
            report["baseline_unwired_combos"] = b_combo
            report["closed_combos_since_baseline"] = b_combo - len(unwired_combos)
            if len(unwired_combos) > b_combo:
                regressions.append(f"total_unwired_combos increased from {b_combo} to {len(unwired_combos)}")

        if regressions:
            report["regressions"] = regressions

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if args.fail_on_regression and regressions:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
