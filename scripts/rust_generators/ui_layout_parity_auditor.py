#!/usr/bin/env python3
"""Generic UI Layout Geometry Parity Auditor (dashboard dimension 9).

100% portable (zero hardcoded paths). Scans Rust UI source files that place
controls at pixel coordinates (Win32-dialog style) and validates geometry:

- every control's bounding box lies inside ``[0, canvas_w] x [0, canvas_h]``;
- non-group controls inside the same function (tab) do not overlap with an
  intersection area ``>= --min-overlap-area``.

Recognised calls (receiver ``cx.`` / ``self.`` optional; a leading ``cx``
argument of free helper functions such as ``combo(cx, ...)`` is dropped):
``button(id,x,y,w,h)``, ``edit(id,x,y,w)``, ``edit_h(id,x,y,w,h)``,
``combo(id,x,y,w)``, ``combo_h(id,x,y,w,h)``, ``checkbox(id,x,y)``,
``radio(group,val,x,y)``, ``group(x0,x1,y0,y1)``.
Calls whose coordinates are not constant numeric expressions are counted as
``unresolved_calls`` and never guessed.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Default sizes of controls whose call does not carry an explicit size.
DEFAULT_EDIT_H = 18.0
DEFAULT_COMBO_H = 20.0
DEFAULT_TOGGLE = 13.0

_CALL_RE = re.compile(r"(?<![\w])(?:(?:cx|self|ctx)\s*\.\s*)?(button|edit_h|edit|combo_h|combo|checkbox|radio|group)\s*\(")
_FN_RE = re.compile(r"\bfn\s+(\w+)\s*[<(]")


def _strip_comments(src: str) -> str:
    """Blank out ``//`` line comments (keeps offsets and line numbers stable)."""
    out: List[str] = []
    i, n = 0, len(src)
    in_str = False
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "/" and src.startswith("//", i):
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _split_args(src: str, open_idx: int) -> Optional[List[str]]:
    """Return top-level comma-separated args of the call whose ``(`` is at open_idx."""
    depth = 0
    args: List[str] = []
    cur: List[str] = []
    i, n = open_idx, len(src)
    in_str = False
    while i < n:
        c = src[i]
        if in_str:
            cur.append(c)
            if c == "\\" and i + 1 < n:
                cur.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            cur.append(c)
        elif c in "([{":
            depth += 1
            if depth > 1:
                cur.append(c)
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                tail = "".join(cur).strip()
                if tail or args:
                    args.append(tail)
                return args
            cur.append(c)
        elif c == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    return None


_ALLOWED = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Add, ast.Sub, ast.Mult, ast.Div, ast.USub, ast.UAdd)


def _num(expr: str) -> Optional[float]:
    """Evaluate a constant numeric Rust expression (literals with + - * /), else None."""
    e = re.sub(r"(?<=[\d.])_?(?:f32|f64|i32|u32|usize)\b", "", expr.strip())
    e = re.sub(r"\(\s*([^()]*?)\s+as\s+\w+\s*\)", r"(\1)", e)
    if not e or not re.fullmatch(r"[\d\s.+\-*/()]+", e):
        return None
    try:
        tree = ast.parse(e, mode="eval")
        if not all(isinstance(nd, _ALLOWED) for nd in ast.walk(tree)):
            return None
        return float(eval(compile(tree, "<expr>", "eval"), {"__builtins__": {}}, {}))  # noqa: S307 - AST whitelisted to arithmetic
    except Exception:
        return None


def _first_id(arg: str) -> str:
    m = re.match(r'"((?:[^"\\]|\\.)*)"', arg.strip())
    return m.group(1) if m else arg.strip()[:40]


# kind -> (index of x, index of y, index of w or None, index of h or None, default w, default h) after dropping `cx`.
def _rect(kind: str, a: List[str]) -> Optional[Tuple[float, float, float, float]]:
    def vals(idx: List[int]) -> Optional[List[float]]:
        if max(idx) >= len(a):
            return None
        out = [_num(a[i]) for i in idx]
        return None if any(v is None for v in out) else out  # type: ignore[return-value]

    if kind == "button":
        v = vals([1, 2, 3, 4])
        return (v[0], v[1], v[2], v[3]) if v else None
    if kind == "edit":
        v = vals([1, 2, 3])
        return (v[0], v[1], v[2], DEFAULT_EDIT_H) if v else None
    if kind == "edit_h":
        v = vals([1, 2, 3, 4])
        return (v[0], v[1], v[2], v[3]) if v else None
    if kind == "combo":
        v = vals([1, 2, 3])
        return (v[0], v[1], v[2], DEFAULT_COMBO_H) if v else None
    if kind == "combo_h":
        v = vals([1, 2, 3, 4])
        return (v[0], v[1], v[2], v[3]) if v else None
    if kind == "checkbox":
        v = vals([1, 2])
        return (v[0], v[1], DEFAULT_TOGGLE, DEFAULT_TOGGLE) if v else None
    if kind == "radio":
        v = vals([2, 3])
        return (v[0], v[1], DEFAULT_TOGGLE, DEFAULT_TOGGLE) if v else None
    if kind == "group":
        v = vals([0, 1, 2, 3])
        return (v[0], v[2], v[1] - v[0] + 1.0, v[3] - v[2] + 1.0) if v else None
    return None


def _overlap_area(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    w = min(a["x"] + a["w"], b["x"] + b["w"]) - max(a["x"], b["x"])
    h = min(a["y"] + a["h"], b["y"] + b["h"]) - max(a["y"], b["y"])
    return w * h if w > 0 and h > 0 else 0.0


_FOR_RE = re.compile(r"\bfor\s*\(([^()]*)\)\s*in\s+&?\s*(\w+)\s*(?:\.\s*iter\s*\(\s*\)\s*)?\{")
_MAX_EXPANSION = 512


def _match_brace(src: str, open_idx: int) -> int:
    """Index of the ``}`` closing the ``{`` at open_idx (string-aware), or -1."""
    depth, i, n, in_str = 0, open_idx, len(src), False
    while i < n:
        c = src[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _const_array(src: str, name: str, before: int) -> Optional[List[List[str]]]:
    """Rows of the nearest preceding ``let/const/static <name> ... = [ (..), (..) ];`` tuple array."""
    found = None
    for m in re.finditer(r"\b(?:let(?:\s+mut)?|const|static)\s+" + re.escape(name) + r"\b[^=;]*=\s*(?:&\s*)?\[", src[:before]):
        found = m
    if found is None:
        return None
    elems = _split_args(src, found.end() - 1)
    rows: List[List[str]] = []
    for el in elems or []:
        el = el.strip()
        if not el:
            continue
        if not el.startswith("("):
            return None
        row = _split_args(el, 0)
        if row is None:
            return None
        rows.append([v.strip() for v in row if v.strip() != ""])
    return rows or None


def _loop_bindings(src: str, pos: int) -> List[List[Dict[str, str]]]:
    """For each enclosing resolvable tuple-array ``for`` loop of ``pos``: list of {var: value-text} per row."""
    out: List[List[Dict[str, str]]] = []
    for m in _FOR_RE.finditer(src, 0, pos):
        end = _match_brace(src, m.end() - 1)
        if end < pos:
            continue
        names = [v.strip() for v in m.group(1).split(",") if v.strip()]
        rows = _const_array(src, m.group(2), m.start())
        if not rows or not names or any(len(r) != len(names) for r in rows):
            out.append([])  # enclosing loop present but not statically known
            continue
        out.append([{n: v for n, v in zip(names, r) if n != "_"} for r in rows])
    return out


def _subst(arg: str, env: Dict[str, str]) -> str:
    if arg.strip().startswith('"'):
        return arg
    if arg.strip() in env and env[arg.strip()].startswith('"'):
        return env[arg.strip()]
    return re.sub(r"(?<![\w.])(\w+)\b(?!\s*[(:])", lambda mm: "(" + env[mm.group(1)] + ")" if mm.group(1) in env else mm.group(0), arg)


def _expand(src: str, pos: int, kind: str, args: List[str]) -> Optional[List[Tuple[List[str], Tuple[float, float, float, float]]]]:
    """Resolve a call inside tuple-array loops into one (args, rect) per iteration, else None."""
    loops = _loop_bindings(src, pos)
    if not loops or any(not rows for rows in loops):
        return None
    envs: List[Dict[str, str]] = [{}]
    for rows in loops:
        envs = [{**e, **r} for e in envs for r in rows]
        if len(envs) > _MAX_EXPANSION:
            return None
    res = []
    for env in envs:
        a = [_subst(x, env) for x in args]
        r = _rect(kind, a)
        if r is None:
            return None
        res.append((a, r))
    return res


def scan_source(path: Path, text: str) -> Dict[str, Any]:
    """Parse one file into ``{tab: [control, ...]}`` plus unresolved-call count."""
    src = _strip_comments(text)
    fns = [(m.start(), m.group(1)) for m in _FN_RE.finditer(src)]
    tabs: Dict[str, List[Dict[str, Any]]] = {}
    unresolved = 0
    for m in _CALL_RE.finditer(src):
        before = src[max(0, m.start() - 4):m.start()]
        if re.search(r"\bfn\s*$", src[max(0, m.start() - 12):m.start()]) or before.endswith("fn "):
            continue
        if m.group(0).lstrip().startswith(("fn", "pub")):
            continue
        # Skip definitions: ``fn name(`` where name starts at the match.
        if re.search(r"\bfn\s+$", src[max(0, m.start() - 12):m.start()]):
            continue
        args = _split_args(src, m.end() - 1)
        if args is None:
            continue
        kind = m.group(1)
        if args and re.fullmatch(r"(?:&mut\s+)?cx", args[0].strip()):
            args = args[1:]
        rect = _rect(kind, args)
        line = src.count("\n", 0, m.start()) + 1
        tab = "<module>"
        for pos, name in fns:
            if pos <= m.start():
                tab = name
            else:
                break
        variants = [(args, rect)] if rect is not None else _expand(src, m.start(), kind, args)
        if not variants:
            unresolved += 1
            continue
        for a, (x, y, w, h) in variants:
            tabs.setdefault(tab, []).append({
                "kind": kind, "id": _first_id(a[0]) if a and kind != "group" else (_first_id(a[-1]) if a else ""),
                "file": path.name, "line": line, "x": x, "y": y, "w": w, "h": h,
            })
    return {"tabs": tabs, "unresolved": unresolved}


def audit(source_dir: Path, canvas_w: float, canvas_h: float, min_overlap: float) -> Dict[str, Any]:
    files = sorted(source_dir.rglob("*.rs"))
    by_tab: Dict[str, Dict[str, Any]] = {}
    oob: List[Dict[str, Any]] = []
    overlaps: List[Dict[str, Any]] = []
    unresolved = 0
    total_controls = total_groups = 0
    bad_ids = set()

    for f in files:
        try:
            parsed = scan_source(f, f.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        unresolved += parsed["unresolved"]
        for tab, items in parsed["tabs"].items():
            key = f"{f.name}::{tab}"
            ctrls = [c for c in items if c["kind"] != "group"]
            groups = [c for c in items if c["kind"] == "group"]
            total_controls += len(ctrls)
            total_groups += len(groups)
            tab_oob = tab_ov = 0
            for c in items:
                if c["x"] < 0 or c["y"] < 0 or c["x"] + c["w"] > canvas_w or c["y"] + c["h"] > canvas_h:
                    tab_oob += 1
                    oob.append({"tab": key, **c})
                    bad_ids.add((key, id(c)))
                    c["_bad"] = True
            for i in range(len(ctrls)):
                for j in range(i + 1, len(ctrls)):
                    area = _overlap_area(ctrls[i], ctrls[j])
                    if area >= min_overlap:
                        tab_ov += 1
                        ctrls[i]["_bad"] = ctrls[j]["_bad"] = True
                        brief = lambda c: {k: c[k] for k in ("kind", "id", "line", "x", "y", "w", "h")}
                        overlaps.append({"tab": key, "overlap_area": round(area, 2), "a": brief(ctrls[i]), "b": brief(ctrls[j])})
            clean = sum(1 for c in ctrls if not c.get("_bad"))
            by_tab[key] = {
                "controls": len(ctrls), "groups": len(groups),
                "out_of_bounds": tab_oob, "overlaps": tab_ov,
                "clean_controls": clean,
            }
    for o in oob:
        o.pop("_bad", None)
    # Unique controls not flagged by any out-of-bounds or overlap finding.
    clean_total = sum(t["clean_controls"] for t in by_tab.values())
    pct = round(100.0 * clean_total / total_controls, 2) if total_controls else 100.0
    return {
        "summary": {
            "files_scanned": len(files),
            "tabs_scanned": len(by_tab),
            "total_positioned_controls": total_controls,
            "clean_controls_count": clean_total,
            "total_groups": total_groups,
            "out_of_bounds_count": len(oob),
            "overlap_count": len(overlaps),
            "unresolved_calls": unresolved,
            "layout_clean_pct": pct,
            "canvas": {"width": canvas_w, "height": canvas_h},
            "min_overlap_area": min_overlap,
        },
        "out_of_bounds_items": oob,
        "overlap_pairs": overlaps,
        "by_tab": by_tab,
    }


def _norm_tab(name: str) -> str:
    """Normalize a tab id so ``modeling_3d`` and ``modeling3d`` compare equal."""
    return re.sub(r"[^a-z0-9]", "", name.split("::")[-1].lower())


def compare_reference_spec(report: Dict[str, Any], spec: Dict[str, Any]) -> None:
    """Add reference-spec tab coverage fields to ``report['summary']`` in place."""
    expected = [str(t) for t in spec.get("expected_tabs", []) or []]
    min_ctrls = int(spec.get("min_controls_per_tab", 0) or 0)
    counts: Dict[str, int] = {}
    for key, info in report["by_tab"].items():
        n = _norm_tab(key)
        counts[n] = counts.get(n, 0) + info["controls"]
    missing = [t for t in expected if _norm_tab(t) not in counts]
    under = [t for t in expected if _norm_tab(t) in counts and counts[_norm_tab(t)] < min_ctrls]
    matched = len(expected) - len(missing)
    s = report["summary"]
    s["reference_spec_matched"] = bool(expected) and not missing and not under
    s["expected_tabs_count"] = len(expected)
    s["matched_tabs_count"] = matched
    s["missing_tabs"] = missing
    s["underpopulated_tabs"] = under
    s["min_controls_per_tab"] = min_ctrls
    s["tab_coverage_pct"] = round(100.0 * matched / len(expected), 2) if expected else 100.0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic UI Layout Geometry Parity Auditor.")
    p.add_argument("--source-dir", required=True, help="Directory of UI dialog sources to scan (recursive *.rs).")
    p.add_argument("--canvas-width", type=float, default=None, help="Canvas width (default 700, or reference spec canvas).")
    p.add_argument("--canvas-height", type=float, default=None, help="Canvas height (default 540, or reference spec canvas).")
    p.add_argument("--reference-spec", default=None,
                   help="Optional JSON spec: canvas, expected_tabs, min_controls_per_tab.")
    p.add_argument("--min-overlap-area", type=float, default=16.0, help="Ignore overlaps smaller than this area (px^2).")
    p.add_argument("--output-report", required=True, help="Path of the JSON report to write.")
    args = p.parse_args(argv)

    src = Path(args.source_dir)
    if not src.is_dir():
        print(f"error: --source-dir is not a directory: {src}", file=sys.stderr)
        return 2
    spec: Optional[Dict[str, Any]] = None
    if args.reference_spec:
        try:
            spec = json.loads(Path(args.reference_spec).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as e:
            print(f"error: cannot read --reference-spec: {e}", file=sys.stderr)
            return 2
        if not isinstance(spec, dict):
            print("error: --reference-spec must be a JSON object", file=sys.stderr)
            return 2
    canvas = (spec or {}).get("canvas") or {}
    cw = args.canvas_width if args.canvas_width is not None else float(canvas.get("width", 700.0))
    ch = args.canvas_height if args.canvas_height is not None else float(canvas.get("height", 540.0))
    report = audit(src, cw, ch, args.min_overlap_area)
    if spec is not None:
        compare_reference_spec(report, spec)
    out = Path(args.output_report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
