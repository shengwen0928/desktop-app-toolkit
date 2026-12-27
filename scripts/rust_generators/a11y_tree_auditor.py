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


def load_screens(path: Path) -> List[Dict[str, Any]]:
    """Load a batch manifest: a list of screens or ``{"screens": [...]}``.

    Relative ``input_json`` paths resolve against the manifest's directory.
    """
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        data = data.get("screens")
    if not isinstance(data, list) or not data:
        raise ValueError("inputs-json must be a non-empty list of screens or {\"screens\": [...]}")
    screens = []
    for i, s in enumerate(data):
        if not isinstance(s, dict) or not s.get("input_json"):
            raise ValueError(f"screen #{i} needs an 'input_json' field")
        screens.append(s)
    return screens


def audit_batch(screens: List[Dict[str, Any]], base: Path) -> Dict[str, Any]:
    per_screen: List[Dict[str, Any]] = []
    for i, s in enumerate(screens):
        src = Path(s["input_json"])
        if not src.is_absolute():
            src = base / src
        if not src.is_file():
            raise FileNotFoundError(f"screen input not found: {src}")
        vp = parse_viewport(s["viewport"]) if s.get("viewport") else None
        rep = audit(find_elements(json.loads(src.read_text(encoding="utf-8-sig"))), vp)
        rep["name"] = str(s.get("name") or f"screen{i + 1}")
        rep["input"] = src.name
        rep["viewport"] = s.get("viewport")
        per_screen.append(rep)
    sums = [r["summary"] for r in per_screen]
    total_vi = sum(x["visible_interactive_count"] for x in sums)
    good = sum(x["visible_interactive_count"] - x["unlabeled_interactive"] - x["missing_role_interactive"] for x in sums)
    pooled = max(0.0, good / total_vi * 100.0) if total_vi else 100.0
    healths = [x["a11y_health_pct"] for x in sums]
    worst = min(per_screen, key=lambda r: (r["summary"]["a11y_health_pct"], -r["summary"]["critical_defects"]))
    summary = {
        "screen_count": len(per_screen),
        "total_elements": sum(x["total_elements"] for x in sums),
        "visible_interactive_count": total_vi,
        "unlabeled_interactive": sum(x["unlabeled_interactive"] for x in sums),
        "missing_role_interactive": sum(x["missing_role_interactive"] for x in sums),
        "degenerate_rects": sum(x["degenerate_rects"] for x in sums),
        "duplicate_ids": sum(x["duplicate_ids"] for x in sums),
        "out_of_viewport": sum(x["out_of_viewport"] for x in sums),
        "critical_defects": sum(x["critical_defects"] for x in sums),
        "min_a11y_health_pct": round(min(healths), 2),
        "mean_a11y_health_pct": round(sum(healths) / len(healths), 2),
        "worst_screen": worst["name"],
        "a11y_health_pct": round(pooled, 2),
    }
    return {"summary": summary, "screens": per_screen}


def batch_markdown(rep: Dict[str, Any]) -> str:
    lines = ["# Accessibility Tree Batch Audit", "", "| Metric | Value |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in rep["summary"].items()]
    lines += ["", "## Per-screen", "",
              "| Screen | Elements | Visible interactive | Critical defects | Health % |",
              "|---|---|---|---|---|"]
    for r in rep["screens"]:
        s = r["summary"]
        lines.append(f"| {r['name']} | {s['total_elements']} | {s['visible_interactive_count']} "
                     f"| {s['critical_defects']} | {s['a11y_health_pct']} |")
    return "\n".join(lines) + "\n"


def load_capture_screens(path: Path, seen_paths: Optional[set] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Collect existing accessibility captures from a live UI capture manifest."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    steps = data.get("steps") if isinstance(data, dict) else None
    if not isinstance(steps, list):
        raise ValueError("capture manifest needs a 'steps' list")
    screens = []
    missing = []
    seen_paths = seen_paths if seen_paths is not None else set()
    for step in steps:
        if not isinstance(step, dict) or not step.get("out_a11y_json"):
            continue
        src = Path(step["out_a11y_json"])
        if not src.is_absolute():
            manifest_relative = path.parent / src
            src = manifest_relative if manifest_relative.exists() or not src.exists() else src
        src = src.resolve()
        if src in seen_paths:
            continue
        seen_paths.add(src)
        if not src.is_file():
            name = str(step.get("name") or f"screen{len(screens) + len(missing) + 1}")
            missing.append(f"{name}: accessibility capture file not found: {src}")
            continue
        screens.append({"name": str(step.get("name") or f"screen{len(screens) + 1}"),
                        "input": src.name, "path": src})
    return screens, missing


def audit_capture_manifest(screens: List[Dict[str, Any]], missing: Optional[List[str]] = None) -> Dict[str, Any]:
    per_screen = []
    for screen in screens:
        elements = find_elements(json.loads(screen["path"].read_text(encoding="utf-8-sig")))
        rep = audit(elements, None)
        rep["name"] = screen["name"]
        rep["input"] = screen["input"]
        per_screen.append(rep)
    report = {
        "mode": "capture_manifest",
        "screens_audited": len(per_screen),
        "total_elements": sum(r["summary"]["total_elements"] for r in per_screen),
        "total_issues": sum(r["summary"]["unlabeled_interactive"] for r in per_screen),
        "screens": per_screen,
    }
    if missing:
        report["missing_a11y_files"] = missing
    return report


def capture_manifest_markdown(rep: Dict[str, Any]) -> str:
    lines = ["# Accessibility Capture Manifest Audit", "",
             "| Screens audited | Total elements | Unnamed interactive controls |",
             "|---:|---:|---:|",
             f"| {rep['screens_audited']} | {rep['total_elements']} | {rep['total_issues']} |",
             "", "## Per-screen", "",
             "| Screen | Elements | Unnamed interactive controls |",
             "|---|---:|---:|"]
    for screen in rep["screens"]:
        summary = screen["summary"]
        lines.append(f"| {screen['name']} | {summary['total_elements']} | {summary['unlabeled_interactive']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic accessibility tree parity auditor.")
    grp = p.add_mutually_exclusive_group(required=True)
    grp.add_argument("--input-json", help="Accessibility tree / ui.elements JSON")
    grp.add_argument("--inputs-json", help="Batch manifest: [{name,input_json,viewport}] or {screens:[...]}")
    grp.add_argument("--capture-manifest", action="append", help="live_ui_capture.py manifest JSON (repeatable)")
    p.add_argument("--viewport", type=parse_viewport, default=None, help="WxH for out-of-bounds checks")
    p.add_argument("--out-json", default=None)
    p.add_argument("--out-md", default=None)
    p.add_argument("--fail-on-issues", action="store_true", help="Exit 1 if critical a11y defects > 0")
    p.add_argument("--fail-on-missing-a11y-files", action="store_true",
                   help="Exit 2 if capture manifest references missing accessibility files")
    a = p.parse_args(argv)

    if a.capture_manifest:
        manifests = [Path(value) for value in a.capture_manifest]
        for man in manifests:
            if not man.is_file():
                print(f"error: capture manifest not found: {man}", file=sys.stderr)
                return 2
        try:
            screens = []
            missing = []
            seen_paths = set()
            for man in manifests:
                loaded, absent = load_capture_screens(man, seen_paths)
                screens.extend(loaded)
                missing.extend(absent)
            rep = audit_capture_manifest(screens, missing)
        except (json.JSONDecodeError, ValueError, OSError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        rep["input"] = manifests[0].name if len(manifests) == 1 else [man.name for man in manifests]
        if a.out_json:
            o = Path(a.out_json)
            o.parent.mkdir(parents=True, exist_ok=True)
            o.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if a.out_md:
            o = Path(a.out_md)
            o.parent.mkdir(parents=True, exist_ok=True)
            o.write_text(capture_manifest_markdown(rep), encoding="utf-8")
        print(json.dumps({k: v for k, v in rep.items() if k != "screens"}, indent=2, ensure_ascii=False))
        if a.fail_on_missing_a11y_files and rep.get("missing_a11y_files"):
            print(f"error: {len(rep['missing_a11y_files'])} accessibility capture file(s) missing", file=sys.stderr)
            return 2
        return 1 if a.fail_on_issues and rep["total_issues"] > 0 else 0

    if a.inputs_json:
        man = Path(a.inputs_json)
        if not man.is_file():
            print(f"error: inputs manifest not found: {man}", file=sys.stderr)
            return 2
        try:
            rep = audit_batch(load_screens(man), man.resolve().parent)
        except (json.JSONDecodeError, ValueError, FileNotFoundError, argparse.ArgumentTypeError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        rep["input"] = man.name
        if a.out_json:
            o = Path(a.out_json)
            o.parent.mkdir(parents=True, exist_ok=True)
            o.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if a.out_md:
            o = Path(a.out_md)
            o.parent.mkdir(parents=True, exist_ok=True)
            o.write_text(batch_markdown(rep), encoding="utf-8")
        print(json.dumps(rep["summary"], indent=2, ensure_ascii=False))
        return 1 if a.fail_on_issues and rep["summary"]["critical_defects"] > 0 else 0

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
