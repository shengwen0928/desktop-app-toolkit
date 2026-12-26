#!/usr/bin/env python3
"""Generic Theme Colour & Accessibility-Contrast Auditor (dashboard dimension 10).

100% portable (zero hardcoded paths). Scans a Rust/egui theme source file and:

- extracts per-theme colour tokens from ``Color32::from_rgb(r,g,b)``,
  ``from_rgba_unmultiplied[_const]``, ``from_rgba_premultiplied[_const]`` and
  ``Color32::WHITE/BLACK/TRANSPARENT`` inside blocks (const/static/fn) whose name
  contains ``dark`` or ``light``; a ``..Type::DARK`` struct-update base is resolved;
- computes WCAG 2.1 relative luminance and ``contrast_ratio(fg, bg)`` (translucent
  colours are composited over the background first);
- checks key foreground/background pairs (text 4.5:1, controls 3.0:1 by default).
  Roles are matched by flexible field-name aliases; a pair is skipped when either
  side is not defined in a theme;
- checks that the dark and light token sets are symmetric.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

RGBA = Tuple[int, int, int, int]

_NAMED = {"WHITE": (255, 255, 255, 255), "BLACK": (0, 0, 0, 255), "TRANSPARENT": (0, 0, 0, 0)}
_NUM = r"(0[xX][0-9a-fA-F_]+|\d+)"
_ARGS3 = rf"\(\s*{_NUM}\s*,\s*{_NUM}\s*,\s*{_NUM}\s*\)"
_ARGS4 = rf"\(\s*{_NUM}\s*,\s*{_NUM}\s*,\s*{_NUM}\s*,\s*{_NUM}\s*\)"
_RGB_RE = re.compile(rf"Color32::from_rgb(?:_const)?\s*{_ARGS3}")
_RGBA_RE = re.compile(rf"Color32::from_rgba_(unmultiplied|premultiplied)(?:_const)?\s*{_ARGS4}")
_NAMED_RE = re.compile(r"Color32::(WHITE|BLACK|TRANSPARENT)\b")
_FIELD_RE = re.compile(r"(?m)^\s*(?:pub\s+)?([a-z_][a-z0-9_]*)\s*:\s*((?:[^,\n(]|\([^)]*\))+),")
_BLOCK_HEAD_RE = re.compile(
    r"\b(?:const|static|fn|let)\s+(\w*(?:dark|light)\w*)\b", re.IGNORECASE)
_BASE_RE = re.compile(r"\.\.\s*(?:\w+::)*(\w+)\s*(?:\(\s*\))?\s*(?:,|\}|$)")

# role -> candidate token names (first present wins)
ROLES: Dict[str, List[str]] = {
    "text": ["text", "text_primary", "fg", "foreground", "primary_text"],
    "text_dim": ["text_dim", "text_secondary", "secondary_text", "text_muted"],
    "text_faint": ["text_faint", "text_disabled", "text_tertiary"],
    "panel": ["panel", "panel_bg", "panel_fill", "surface", "background", "bg"],
    "chrome": ["chrome", "chrome_bg", "window_bg", "window_fill"],
    "field": ["field", "input_bg", "text_edit_bg", "edit_bg"],
    "control": ["control", "button", "button_bg", "widget_bg", "control_bg"],
    "accent": ["accent", "primary", "accent_color"],
    "toggle_on": ["toggle_on", "switch_on", "checked"],
    "icon": ["icon", "icon_color"],
    "icon_accent": ["icon_accent", "icon_highlight"],
    "select_bg": ["select_bg", "selection_bg", "selected_bg"],
    "list_bg": ["list_bg", "list_background"],
    "list_row": ["list_row", "row_bg", "list_row_bg"],
    "cmd_bg": ["cmd_bg", "command_bg", "console_bg"],
    "cmd_keyword": ["cmd_keyword", "keyword", "link"],
    "warn": ["warn", "warning"],
    "canvas": ["canvas", "viewport_bg", "canvas_bg"],
    "snap": ["snap", "snap_marker"],
    "grip": ["grip"],
}

# (fg role, bg role, kind, label)
PAIRS: List[Tuple[str, str, str, str]] = [
    ("text", "panel", "text", "primary text on panel"),
    ("text_dim", "panel", "text", "secondary text on panel"),
    ("text_faint", "panel", "text", "faint text on panel"),
    ("text", "chrome", "text", "primary text on chrome"),
    ("text_dim", "chrome", "text", "secondary text on chrome"),
    ("text", "field", "text", "text in input field"),
    ("text", "control", "text", "button text on control"),
    ("text", "list_bg", "text", "text on list"),
    ("text", "list_row", "text", "text on list row"),
    ("text", "select_bg", "text", "text on selection"),
    ("text", "cmd_bg", "text", "text on command line"),
    ("cmd_keyword", "cmd_bg", "text", "command keyword on command line"),
    ("warn", "panel", "text", "warning text on panel"),
    ("accent", "panel", "control", "accent vs panel"),
    ("toggle_on", "panel", "control", "toggle-on vs panel"),
    ("icon", "panel", "control", "icon vs panel"),
    ("icon_accent", "panel", "control", "accent icon vs panel"),
    ("control", "panel", "control", "control fill vs panel"),
    ("snap", "canvas", "control", "snap marker vs canvas"),
    ("grip", "canvas", "control", "grip vs canvas"),
]


def _num(s: str) -> int:
    return int(s.replace("_", ""), 0)


def _strip_comments(src: str) -> str:
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), src)


def parse_color(expr: str) -> Optional[RGBA]:
    m = _RGB_RE.search(expr)
    if m:
        r, g, b = (_num(x) for x in m.groups())
        return (r, g, b, 255)
    m = _RGBA_RE.search(expr)
    if m:
        kind = m.group(1)
        r, g, b, a = (_num(x) for x in m.groups()[1:])
        if kind == "premultiplied" and a < 255:
            # keep as straight alpha for compositing: un-premultiply
            if a > 0:
                r, g, b = (min(255, round(c * 255 / a)) for c in (r, g, b))
        return (r, g, b, a)
    m = _NAMED_RE.search(expr)
    if m:
        return _NAMED[m.group(1)]
    return None


def _match_brace(src: str, start: int) -> int:
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def find_theme_blocks(src: str) -> Dict[str, Dict[str, Any]]:
    """Return {theme: {name, fields{token: RGBA}, base}} for dark/light blocks."""
    themes: Dict[str, Dict[str, Any]] = {}
    for m in _BLOCK_HEAD_RE.finditer(src):
        name = m.group(1)
        low = name.lower()
        theme = "dark" if "dark" in low else "light" if "light" in low else None
        if theme is None or theme in themes:
            continue
        # struct-literal value: first "= Type {" for const/static/let, else fn body
        tail = src[m.end():]
        eq = re.match(r"[^=;{]*=\s*[\w:<>]+\s*\{", tail)
        if eq:
            open_idx = m.end() + eq.end() - 1
        else:
            fn = re.match(r"[^{;]*\{", tail)
            if not fn:
                continue
            open_idx = m.end() + fn.end() - 1
        close = _match_brace(src, open_idx)
        if close < 0:
            continue
        body = src[open_idx + 1:close]
        fields: Dict[str, RGBA] = {}
        for fm in _FIELD_RE.finditer(body):
            col = parse_color(fm.group(2))
            if col is not None:
                fields[fm.group(1)] = col
        if not fields:
            continue
        bm = _BASE_RE.search(body)
        themes[theme] = {"name": name, "fields": fields, "base": bm.group(1).lower() if bm else None}
    return themes


def resolve_effective(themes: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, RGBA]]:
    eff: Dict[str, Dict[str, RGBA]] = {}
    for t, info in themes.items():
        cols = dict(info["fields"])
        base = info.get("base")
        if base in themes and base != t:
            for k, v in themes[base]["fields"].items():
                cols.setdefault(k, v)
        eff[t] = cols
    return eff


def _lin(c: int) -> float:
    s = c / 255.0
    return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4


def relative_luminance(c: RGBA) -> float:
    return 0.2126 * _lin(c[0]) + 0.7152 * _lin(c[1]) + 0.0722 * _lin(c[2])


def composite(fg: RGBA, bg: RGBA) -> RGBA:
    a = fg[3] / 255.0
    return tuple(round(fg[i] * a + bg[i] * (1 - a)) for i in range(3)) + (255,)  # type: ignore[return-value]


def contrast_ratio(fg: RGBA, bg: RGBA) -> float:
    bg = composite(bg, (0, 0, 0, 255)) if bg[3] < 255 else bg
    fg = composite(fg, bg) if fg[3] < 255 else fg
    l1, l2 = relative_luminance(fg), relative_luminance(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def suggest_min_shift(fg: RGBA, bg: RGBA, min_ratio: float, margin: float = 0.1) -> Tuple[str, float]:
    """Minimal-shift opaque fg that reaches ``min_ratio + margin`` against ``bg``.

    Binary-searches a linear blend of ``fg`` toward white (bg luminance < 0.5) or black
    (otherwise), evaluating the 8-bit rounded colour so the reported ratio is exact.
    If even the pure target colour falls short, that extreme is returned.
    """
    bg_o = composite(bg, (0, 0, 0, 255)) if bg[3] < 255 else bg
    fg_o = composite(fg, bg_o) if fg[3] < 255 else fg
    target = 255 if relative_luminance(bg_o) < 0.5 else 0
    goal = min_ratio + margin

    def at(t: float) -> RGBA:
        return tuple(round(fg_o[i] + (target - fg_o[i]) * t) for i in range(3)) + (255,)  # type: ignore[return-value]

    if contrast_ratio(at(1.0), bg_o) < goal:
        best = at(1.0)
    else:
        lo, hi = 0.0, 1.0
        for _ in range(40):
            mid = (lo + hi) / 2
            if contrast_ratio(at(mid), bg_o) >= goal:
                hi = mid
            else:
                lo = mid
        best = at(hi)
    return _hex(best), round(contrast_ratio(best, bg_o), 2)


def _pick(cols: Dict[str, RGBA], role: str) -> Optional[Tuple[str, RGBA]]:
    for cand in ROLES.get(role, [role]):
        if cand in cols:
            return cand, cols[cand]
    return None


def _hex(c: RGBA) -> str:
    return "#%02x%02x%02x" % c[:3] + ("" if c[3] == 255 else "%02x" % c[3])


def audit(src_text: str, min_text: float, min_ctrl: float) -> Dict[str, Any]:
    src = _strip_comments(src_text)
    themes = find_theme_blocks(src)
    eff = resolve_effective(themes)

    checks: List[Dict[str, Any]] = []
    for t, cols in sorted(eff.items()):
        for fg_role, bg_role, kind, label in PAIRS:
            fg, bg = _pick(cols, fg_role), _pick(cols, bg_role)
            if fg is None or bg is None:
                continue
            ratio = contrast_ratio(fg[1], bg[1])
            need = min_text if kind == "text" else min_ctrl
            entry = {
                "theme": t, "pair": label, "kind": kind,
                "fg_token": fg[0], "bg_token": bg[0],
                "fg": _hex(fg[1]), "bg": _hex(bg[1]),
                "ratio": round(ratio, 2), "required": need, "pass": ratio + 1e-9 >= need,
            }
            if not entry["pass"]:
                entry["suggested_fg_hex"], entry["suggested_ratio"] = suggest_min_shift(fg[1], bg[1], need)
            checks.append(entry)

    asym: List[Dict[str, Any]] = []
    sym_pct = 100.0
    if "dark" in eff and "light" in eff:
        d, l = set(eff["dark"]), set(eff["light"])
        union = d | l
        for tok in sorted(union - (d & l)):
            asym.append({"token": tok, "missing_in": "light" if tok in d else "dark"})
        sym_pct = round(100.0 * len(d & l) / len(union), 2) if union else 100.0
    elif themes:
        sym_pct = 0.0
        for t in themes:
            for tok in sorted(eff[t]):
                asym.append({"token": tok, "missing_in": "light" if t == "dark" else "dark"})

    explicit = {t: sorted(i["fields"]) for t, i in themes.items()}
    inherited = {t: sorted(set(eff[t]) - set(i["fields"])) for t, i in themes.items() if i.get("base")}
    failing = [c for c in checks if not c["pass"]]
    passed = len(checks) - len(failing)
    all_tokens = set()
    for cols in eff.values():
        all_tokens |= set(cols)

    return {
        "summary": {
            "themes_detected": sorted(themes),
            "total_color_tokens": len(all_tokens),
            "dark_tokens": len(eff.get("dark", {})),
            "light_tokens": len(eff.get("light", {})),
            "theme_symmetry_pct": sym_pct,
            "contrast_pairs_checked": len(checks),
            "contrast_pairs_passed": passed,
            "contrast_pass_pct": round(100.0 * passed / len(checks), 2) if checks else 100.0,
            "failing_pairs_count": len(failing),
            "min_text_contrast": min_text,
            "min_control_contrast": min_ctrl,
        },
        "theme_blocks": {t: {"name": i["name"], "base": i["base"],
                             "explicit_tokens": len(explicit[t])} for t, i in themes.items()},
        "inherited_tokens": inherited,
        "asymmetric_tokens": asym,
        "contrast_checks": checks,
        "failing_pairs": failing,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    sm = report["summary"]
    lines = ["# Theme Parity & WCAG Contrast Report", "",
             f"- Themes: {', '.join(sm['themes_detected'])}",
             f"- Symmetry: {sm['theme_symmetry_pct']}%",
             f"- Contrast: {sm['contrast_pairs_passed']}/{sm['contrast_pairs_checked']} passed "
             f"({sm['contrast_pass_pct']}%), {sm['failing_pairs_count']} failing", ""]
    lines += ["## Suggested Minimal Fixes", ""]
    fails = report["failing_pairs"]
    if not fails:
        lines.append("None - all checked pairs pass.")
    else:
        lines += ["| Theme | Pair | fg token | bg | Current | Ratio | Need | Suggested fg | New ratio |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for c in fails:
            lines.append(f"| {c['theme']} | {c['pair']} | {c['fg_token']} | {c['bg']} | {c['fg']} | "
                         f"{c['ratio']} | {c['required']} | {c['suggested_fg_hex']} | {c['suggested_ratio']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic Theme Colour & Accessibility-Contrast Auditor.")
    p.add_argument("--source-file", required=True, help="Rust theme source file to audit.")
    p.add_argument("--min-text-contrast", type=float, default=4.5, help="Minimum text contrast ratio (default 4.5).")
    p.add_argument("--min-control-contrast", type=float, default=3.0, help="Minimum control contrast ratio (default 3.0).")
    p.add_argument("--output-report", required=True, help="Path of the JSON report to write.")
    p.add_argument("--output-md", help="Optional path of a Markdown report with the Suggested Minimal Fixes table.")
    args = p.parse_args(argv)

    src = Path(args.source_file)
    if not src.is_file():
        print(f"error: --source-file is not a file: {src}", file=sys.stderr)
        return 2
    try:
        text = src.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        print(f"error: cannot read --source-file: {e}", file=sys.stderr)
        return 2
    report = audit(text, args.min_text_contrast, args.min_control_contrast)
    out = Path(args.output_report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.output_md:
        md = Path(args.output_md)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
