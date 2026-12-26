#!/usr/bin/env python3
"""Generic Accessibility Tree Parity Auditor (Wave 69).

Audits a desktop app's runtime accessibility tree JSON (for example the
``ui.elements`` output saved by ``live-ui-capture``). Accepts a JSON array of
elements, or an object holding them under ``elements`` (searched recursively
through ``result`` / ``data`` / ``ui.elements`` style wrappers).

Element fields (aliases tolerated): id, label|name|text|title, role|type,
rect|bounds (``{x,y,w,h}``, ``{left,top,right,bottom}``, ``{x,y,width,height}``
or ``[x,y,w,h]``), enabled, visible, clickable, focused.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

UNKNOWN_ROLES = {"", "unknown", "none", "generic", "undefined", "null"}
INTERACTIVE_ROLES = {
    "button", "checkbox", "radio", "radiobutton", "combobox", "textbox", "textfield",
    "edit", "slider", "spinbutton", "menuitem", "tab", "tabitem", "link", "listitem",
    "treeitem", "toggle", "switch", "dropdown", "input", "togglebutton", "splitbutton",
}


def find_elements(data: Any, depth: int = 0) -> List[Dict[str, Any]]:
    if depth > 6:
        return []
    if isinstance(data, list):
        if all(isinstance(x, dict) for x in data):
            return list(data)
        return []
    if isinstance(data, dict):
        if isinstance(data.get("elements"), list):
            return [e for e in data["elements"] if isinstance(e, dict)]
        for v in data.values():
            if isinstance(v, (dict, list)):
                found = find_elements(v, depth + 1)
                if found:
                    return found
    return []


def first(el: Dict[str, Any], keys: Tuple[str, ...], default: Any = None) -> Any:
    for k in keys:
        if k in el and el[k] is not None:
            return el[k]
    return default


def num(v: Any) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def parse_rect(r: Any) -> Optional[Tuple[float, float, float, float]]:
    """Return (x, y, w, h) or None when absent/unparseable."""
    if isinstance(r, (list, tuple)) and len(r) == 4:
        v = [num(x) for x in r]
        if None not in v:
            return v[0], v[1], v[2], v[3]
    if isinstance(r, dict):
        if all(k in r for k in ("left", "top", "right", "bottom")):
            l, t, rr, b = (num(r[k]) for k in ("left", "top", "right", "bottom"))
            if None not in (l, t, rr, b):
                return l, t, rr - l, b - t
        x = num(first(r, ("x", "left")))
        y = num(first(r, ("y", "top")))
        w = num(first(r, ("w", "width")))
        h = num(first(r, ("h", "height")))
        if None not in (x, y, w, h):
            return x, y, w, h
    return None


def as_bool(v: Any, default: bool) -> bool:
    if v is None:
        return default
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "y")
    return bool(v)


def parse_viewport(s: str) -> Tuple[float, float]:
    try:
        w, h = s.lower().split("x")
        return float(w), float(h)
    except ValueError:
        raise argparse.ArgumentTypeError("viewport must look like 1920x1032")


def audit(elements: List[Dict[str, Any]], viewport: Optional[Tuple[float, float]]) -> Dict[str, Any]:
    roles: Counter = Counter()
    unlabeled: List[Dict[str, Any]] = []
    missing_role: List[Dict[str, Any]] = []
    degenerate: List[Dict[str, Any]] = []
    out_of_vp: List[Dict[str, Any]] = []
    focused: List[Dict[str, Any]] = []
    id_counts: Counter = Counter()
    visible_count = interactive_total = visible_interactive = missing_role_interactive = 0

    for idx, el in enumerate(elements):
        eid = first(el, ("id", "element_id", "automation_id"))
        label = first(el, ("label", "name", "text", "title"), "")
        role = str(first(el, ("role", "type", "control_type"), "") or "").strip()
        rect = parse_rect(first(el, ("rect", "bounds")))
        visible = as_bool(el.get("visible"), True)
        enabled = as_bool(el.get("enabled"), True)
        role_l = role.lower()
        clickable = as_bool(el.get("clickable"), role_l in INTERACTIVE_ROLES)
        interactive = clickable or role_l in INTERACTIVE_ROLES
        ref = {"index": idx, "id": eid, "label": label, "role": role}

        roles[role or "<missing>"] += 1
        if interactive:
            interactive_total += 1
        if as_bool(el.get("focused"), False):
            focused.append({**ref, "enabled": enabled, "visible": visible})
        if not visible:
            continue
        visible_count += 1
        if eid is not None and str(eid) != "":
            id_counts[str(eid)] += 1
        if rect is not None:
            x, y, w, h = rect
            if w <= 0 or h <= 0:
                degenerate.append({**ref, "rect": [x, y, w, h]})
            elif viewport and interactive and (
                x < 0 or y < 0 or x + w > viewport[0] or y + h > viewport[1]
            ):
                out_of_vp.append({**ref, "rect": [x, y, w, h]})
        if interactive:
            visible_interactive += 1
            if not str(label or "").strip():
                unlabeled.append(ref)
            if role_l in UNKNOWN_ROLES:
                missing_role_interactive += 1
        if role_l in UNKNOWN_ROLES:
            missing_role.append(ref)

    duplicate_ids = [{"id": k, "count": c} for k, c in sorted(id_counts.items()) if c > 1]
    if visible_interactive:
        health = (visible_interactive - len(unlabeled) - missing_role_interactive) / visible_interactive * 100.0
        health = max(0.0, health)
    else:
        health = 100.0
    critical = len(unlabeled) + missing_role_interactive + len(duplicate_ids) + len(degenerate) + len(out_of_vp)
    return {
        "summary": {
            "total_elements": len(elements),
            "visible_count": visible_count,
            "interactive_count": interactive_total,
            "visible_interactive_count": visible_interactive,
            "unlabeled_interactive": len(unlabeled),
            "missing_role": len(missing_role),
            "missing_role_interactive": missing_role_interactive,
            "degenerate_rects": len(degenerate),
            "duplicate_ids": len(duplicate_ids),
            "out_of_viewport": len(out_of_vp),
            "focused_count": len(focused),
            "critical_defects": critical,
            "a11y_health_pct": round(health, 2),
        },
        "role_distribution": dict(roles.most_common()),
        "unlabeled_interactive": unlabeled,
        "missing_role": missing_role,
        "degenerate_rects": degenerate,
        "duplicate_ids": duplicate_ids,
        "out_of_viewport": out_of_vp,
        "focused_elements": focused,
    }


def to_markdown(rep: Dict[str, Any], limit: int = 25) -> str:
    s = rep["summary"]
    lines = ["# Accessibility Tree Audit", "", "| Metric | Value |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in s.items()]
    lines += ["", "## Role distribution", "", "| Role | Count |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in rep["role_distribution"].items()]
    for key in ("unlabeled_interactive", "missing_role", "degenerate_rects",
                "duplicate_ids", "out_of_viewport", "focused_elements"):
        items = rep[key]
        lines += ["", f"## {key} ({len(items)})", ""]
        for it in items[:limit]:
            lines.append(f"- `{json.dumps(it, ensure_ascii=False)}`")
        if len(items) > limit:
            lines.append(f"- ... {len(items) - limit} more")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic accessibility tree parity auditor.")
    p.add_argument("--input-json", required=True, help="Accessibility tree / ui.elements JSON")
    p.add_argument("--viewport", type=parse_viewport, default=None, help="WxH for out-of-bounds checks")
    p.add_argument("--out-json", default=None)
    p.add_argument("--out-md", default=None)
    p.add_argument("--fail-on-issues", action="store_true", help="Exit 1 if critical a11y defects > 0")
    a = p.parse_args(argv)

    src = Path(a.input_json)
    if not src.is_file():
        print(f"error: input not found: {src}", file=sys.stderr)
        return 2
    try:
        data = json.loads(src.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON: {e}", file=sys.stderr)
        return 2
    elements = find_elements(data)
    rep = audit(elements, a.viewport)
    rep["input"] = src.name
    if a.out_json:
        o = Path(a.out_json)
        o.parent.mkdir(parents=True, exist_ok=True)
        o.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if a.out_md:
        o = Path(a.out_md)
        o.parent.mkdir(parents=True, exist_ok=True)
        o.write_text(to_markdown(rep), encoding="utf-8")
    print(json.dumps(rep["summary"], indent=2, ensure_ascii=False))
    if a.fail_on_issues and rep["summary"]["critical_defects"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
