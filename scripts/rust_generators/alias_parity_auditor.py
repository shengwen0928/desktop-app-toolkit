#!/usr/bin/env python3
"""Generic Command-Alias Parity Auditor.

100% portable (zero hardcoded paths). Audits a real target-application command
alias file (such as AutoCAD `.pgp` `ALIAS, *COMMAND` tables or JSON alias maps)
against the Rust port's live command catalog (from `--cli-cmd` or `--commands-json`)
to measure real alias resolution coverage and surface exact near-miss aliases
(e.g. `-ATTDEF` when `attdef` already exists) that can be wired immediately.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

UI_CMD_TUPLE_RE = re.compile(r'^\s*\(\s*"([a-zA-Z0-9_.-]+)"\s*,', re.MULTILINE)
UI_COMMANDS_BLOCK_RE = re.compile(r"const\s+UI_COMMANDS\s*:[^=]+=\s*&\[(?P<body>.*?)\]\s*;", re.DOTALL)
SYSVAR_TABLE_BLOCK_RE = re.compile(
    r"const\s+(?:SESSION_VARS|HEADER|SETTINGS|DOLLAR_VARS|READ_ONLY)\s*:[^=]+=\s*&\[(?P<body>.*?)\]\s*;",
    re.DOTALL,
)
SYSVAR_TABLE_ENTRY_RE = re.compile(
    r'(?:\(\s*"(?P<tuple>[A-Z0-9*_][A-Z0-9_]{1,})"\s*,|^\s*"(?P<array>[A-Z0-9*_][A-Z0-9_]{1,})"\s*,?\s*$)',
    re.MULTILINE,
)


def _import_strip_helpers():
    try:
        from rust_generators.sysvar_parity_auditor import strip_cfg_test_blocks, strip_rust_comments
    except ImportError:
        from sysvar_parity_auditor import strip_cfg_test_blocks, strip_rust_comments
    return strip_rust_comments, strip_cfg_test_blocks


def parse_pgp_aliases(path: Path) -> Tuple[List[Dict[str, str]], int]:
    """Parse standard `.pgp` `ALIAS, *COMMAND` lines; returns (aliases, external_cmd_count)."""
    text = path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
    aliases: List[Dict[str, str]] = []
    external_cmds = 0
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if "," not in line:
            continue
        left, right = line.split(",", 1)
        alias = left.strip()
        rhs = right.strip()
        if not alias or not rhs:
            continue
        if rhs.startswith("*"):
            target = rhs[1:].strip()
            if target:
                aliases.append({"line": str(idx), "alias": alias, "target": target})
        else:
            external_cmds += 1
    return aliases, external_cmds


def load_aliases(path: Path) -> Tuple[List[Dict[str, str]], int]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        out: List[Dict[str, str]] = []
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(k, str) and isinstance(v, str):
                    al = k.strip()
                    tgt = v.strip().lstrip("*").strip()
                    if al and tgt:
                        out.append({"line": "0", "alias": al, "target": tgt})
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and isinstance(item.get("alias"), str) and isinstance(item.get("command"), str):
                    al = item["alias"].strip()
                    tgt = item["command"].strip().lstrip("*").strip()
                    if al and tgt:
                        out.append({"line": "0", "alias": al, "target": tgt})
        else:
            raise ValueError("JSON alias file must be an object or a list of {alias, command} objects")
        return out, 0
    return parse_pgp_aliases(path)


def load_commands_catalog(commands_json: Optional[Path], cli_cmd: str) -> Tuple[Set[str], Dict[str, str]]:
    """Return (all_known_lower_names, lower_name -> canonical_id)."""
    if commands_json is not None:
        raw_text = commands_json.read_text(encoding="utf-8-sig")
    else:
        tokens = shlex.split(cli_cmd, posix=False)
        tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
        if not tokens:
            raise ValueError("CLI command (--cli-cmd) must not be empty")
        proc = subprocess.run(tokens, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"CLI command failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
        raw_text = proc.stdout.lstrip("\ufeff")

    data = json.loads(raw_text)
    if not isinstance(data, list):
        raise ValueError("Commands catalog JSON must be a list of command objects")

    known: Set[str] = set()
    to_id: Dict[str, str] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        cid = entry.get("id")
        if isinstance(cid, str) and cid.strip():
            low = cid.strip().lower()
            known.add(low)
            to_id[low] = cid.strip()
            for al in entry.get("aliases") or []:
                if isinstance(al, str) and al.strip():
                    al_low = al.strip().lower()
                    known.add(al_low)
                    to_id[al_low] = cid.strip()
    return known, to_id


def load_ui_commands(ui_src_paths: List[Path]) -> Set[str]:
    """Extract UI-only command ids from Rust `UI_COMMANDS` tables (excluding `ui.noop`)."""
    strip_rust_comments, strip_cfg_test_blocks = _import_strip_helpers()

    found: Set[str] = set()
    for path in ui_src_paths:
        if not path.is_file():
            raise ValueError(f"UI commands source file not found: {path}")
        raw = path.read_text(encoding="utf-8", errors="replace")
        clean = strip_cfg_test_blocks(strip_rust_comments(raw))
        blocks = [m.group("body") for m in UI_COMMANDS_BLOCK_RE.finditer(clean)]
        if not blocks:
            raise ValueError(f"No UI_COMMANDS table found in UI commands source: {path}")
        for body in blocks:
            for m in UI_CMD_TUPLE_RE.finditer(body):
                cid = m.group(1).strip().lower()
                if cid and cid != "ui.noop":
                    found.add(cid)
    return found


def load_sysvar_commands(sysvar_paths: List[Path]) -> Set[str]:
    """Extract implemented system variables from dedicated sysvar tables (excluding arbitrary match arms)."""
    strip_rust_comments, strip_cfg_test_blocks = _import_strip_helpers()

    found: Set[str] = set()
    for path in sysvar_paths:
        if not path.exists():
            raise ValueError(f"Sysvars source path not found: {path}")
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*.rs") if p.is_file())
        for f in files:
            raw = f.read_text(encoding="utf-8", errors="replace")
            clean = strip_cfg_test_blocks(strip_rust_comments(raw))
            blocks = [m.group("body") for m in SYSVAR_TABLE_BLOCK_RE.finditer(clean)]
            for body in blocks:
                for m in SYSVAR_TABLE_ENTRY_RE.finditer(body):
                    val = m.group("tuple") or m.group("array")
                    if val:
                        found.add(val.lower())
    if not found:
        raise ValueError("No sysvar definition tables found in --sysvars-src")
    return found


def load_baseline(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"Baseline file does not exist: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed baseline JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Baseline JSON must be an object")
    for field in ("resolved_count", "unresolved_count", "near_miss_count"):
        if field in data:
            v = data[field]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f"Baseline field '{field}' must be a non-negative integer, got {v!r}")
    if "resolved_count" not in data:
        raise ValueError("Baseline JSON must contain 'resolved_count'")
    return data


_PREFIX_3D_RENDER = (
    "3D",
    "SURF",
    "MESH",
    "SOLIDEDIT",
    "SOLIDHIST",
    "CVSHOW",
    "CVHIDE",
    "CVADD",
    "CVREMOVE",
    "CVREBUILD",
    "CONVTOSURFACE",
    "CONVTOSOLID",
    "CONVTOMESH",
    "CONVTONURBS",
    "POINTLIGHT",
    "SPOTLIGHT",
    "DISTANTLIGHT",
    "WEBLIGHT",
    "FREESPOT",
    "FREEWEB",
    "TARGETPOINT",
    "LIGHTLIST",
    "RENDER",
    "MATERIALS",
    "MATBROWSER",
    "MATERIALMAP",
    "VISUALSTYLE",
    "ANALYSIS",
    "SECTIONPLANE",
    "LIVESECTION",
    "FLATSHOT",
    "INTERFERE",
    "SLICE",
    "PRESSPULL",
    "SUNPROPERTIES",
    "GEOGRAPHICLOCATION",
    "ANIPATH",
    "WALKFLYSETTINGS",
    "CAMERA",
)

_PREFIX_DYNAMIC_BLOCKS = (
    "BACTION",
    "BPARAMETER",
    "BCPARAMETER",
    "BVSTATE",
    "BSEARCH",
    "BDETECT",
    "BTEST",
    "BCLOSE",
    "BEDIT",
    "BSAVE",
    "BCOUNT",
    "BATTSYNC",
    "BATTMAN",
)

_PREFIX_SHEETS_DATA = (
    "STANDARDS",
    "CHECKSTANDARDS",
    "SHEETSET",
    "NEWSHEETSET",
    "OPENSHEETSET",
    "DBCONNECT",
    "ADCENTER",
    "COORDINATIONMODEL",
    "DATAEXTRACTION",
    "DATALINK",
    "TABLE",
    "EXPORTTOAUTOCAD",
    "ETRANSMIT",
    "ARCHIVE",
    "PUBLISH",
    "MARKUP",
)

_PREFIX_CLOUD_MACROS = (
    "ACTIVITYINSIGHT",
    "AUTOCADASSISTANT",
    "ASSISTANT",
    "TRACEOPEN",
    "TRACECLOSE",
    "TRACEPALETTE",
    "SHARE",
    "OPENFROMWEBMOBILE",
    "SAVETOWEBMOBILE",
    "CLOUD",
    "ONLINE",
    "ALLPLAY",
    "ACTRECORD",
    "ACTSTOP",
    "ACTUSERMESSAGE",
    "ACTUSERINPUT",
    "ACTMANAGER",
)

_PREFIX_DRAFTING_UI = (
    "QSELECT",
    "FILTER",
    "SELECT",
    "MATCHPROP",
    "HIGHLIGHT",
    "ISOLATE",
    "UNISOLATE",
    "HIDEOBJECTS",
    "LAYER",
    "DIM",
    "TEXT",
    "MTEXT",
    "MLEADER",
    "HATCH",
    "GRADIENT",
    "BLOCK",
    "INSERT",
    "XREF",
    "IMAGE",
    "PDF",
    "DWF",
    "DGN",
    "UNDERLAY",
    "VIEW",
    "VPOINT",
    "ZOOM",
    "PAN",
    "UCS",
    "SNAP",
    "GRID",
    "OSNAP",
    "ORTHO",
    "POLAR",
    "PLOT",
    "PAGESETUP",
    "OPTIONS",
    "CUI",
    "TOOLPALETTES",
    "PROPERTIES",
    "QUICKCALC",
    "STYLE",
    "LINETYPE",
    "LWEIGHT",
    "COLOR",
    "UNITS",
    "PURGE",
    "AUDIT",
    "RECOVER",
    "OVERKILL",
    "JOIN",
    "EXPLODE",
    "OFFSET",
    "TRIM",
    "EXTEND",
    "FILLET",
    "CHAMFER",
    "BLEND",
    "ARRAY",
    "MIRROR",
    "ROTATE",
    "SCALE",
    "STRETCH",
    "LENGTHEN",
    "BREAK",
    "ALIGN",
    "SPLINE",
    "PLINE",
    "MLINE",
    "XLINE",
    "RAY",
    "REVCLOUD",
    "WIPEOUT",
    "REGION",
    "BOUNDARY",
)


def classify_unresolved_target(target: str) -> str:
    """Classify an unresolved command target into an engineering domain for action planning.

    Uses explicit command prefixes rather than loose substrings so commands like MATCHPROP,
    HIGHLIGHT, INTERSECTION, or EXTRACT are not misclassified. Unmatched commands go into
    an explicit 'unclassified' bucket rather than being silently merged into another domain.
    """
    t = target.lstrip("-_'").upper()
    if not t:
        return "unclassified"
    if t.startswith(_PREFIX_3D_RENDER):
        return "3d_surface_mesh_render"
    if t.startswith(_PREFIX_DYNAMIC_BLOCKS):
        return "dynamic_blocks"
    if t.startswith(_PREFIX_SHEETS_DATA):
        return "sheets_standards_data"
    if t.startswith(_PREFIX_CLOUD_MACROS):
        return "cloud_collab_macros"
    if t.startswith(_PREFIX_DRAFTING_UI):
        return "drafting_selection_ui"
    return "unclassified"


def build_unresolved_action_plan(unresolved: List[Dict[str, str]]) -> Dict[str, Any]:
    """Group unresolved alias rows by domain.

    `alias_count` counts alias entries (multiple aliases may map to the same canonical target);
    `unique_targets_count` counts distinct canonical targets (case-insensitive).
    """
    buckets: Dict[str, List[Dict[str, str]]] = {}
    for row in unresolved:
        target = str(row.get("target", ""))
        dom = classify_unresolved_target(target)
        buckets.setdefault(dom, []).append(row)
    summary: Dict[str, Any] = {}
    for dom in sorted(buckets, key=lambda k: (-len(buckets[k]), k)):
        items = buckets[dom]
        target_counts: Dict[str, int] = {}
        for r in items:
            t = str(r.get("target", "")).upper()
            if t:
                target_counts[t] = target_counts.get(t, 0) + 1
        unique_targets = sorted(target_counts)
        top_targets = [
            {"target": t, "alias_count": c}
            for t, c in sorted(target_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ]
        summary[dom] = {
            "alias_count": len(items),
            "unique_targets_count": len(unique_targets),
            "top_targets": top_targets,
            "targets": unique_targets,
        }
    return summary


_DOMAIN_RULES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("cloud_collab", _PREFIX_CLOUD_MACROS + ("A360", "TRUSTEDDWG", "SHAREDVIEW", "COLLAB", "SIGN", "MOBILE", "PUSHTO", "MARKUP", "SEQUENCEPLAY")),
    ("plotting_publish", (
        "PLOT", "PUBLISH", "PAGESETUP", "PREVIEW", "EXPORT", "ETRANSMIT", "ARCHIVE", "BATCHPLOT",
        "3DPRINT", "PLOTSTYLE", "PLOTTERMANAGER", "STYLESMANAGER", "LAYOUT", "MVIEW", "MSPACE", "PSPACE", "VPORTS",
    )),
    ("3d_surface_mesh", _PREFIX_3D_RENDER + (
        "EXTRUDE", "REVOLVE", "SWEEP", "LOFT", "BOX", "CONE", "CYLINDER", "SPHERE", "TORUS", "WEDGE", "PYRAMID",
        "POLYSOLID", "HELIX", "THICKEN", "UNION", "SUBTRACT", "INTERSECT", "SHELL", "IMPRINT", "SEPARATE",
        "SMOOTH", "REFINE", "CREASE", "UNCREASE", "SURFACE", "NURBS", "PLANESURF", "PROJECTGEOMETRY",
    )),
    ("blocks_xref", _PREFIX_DYNAMIC_BLOCKS + (
        "BLOCK", "WBLOCK", "INSERT", "MINSERT", "XREF", "XATTACH", "XBIND", "XCLIP", "XOPEN", "REFEDIT", "REFCLOSE",
        "REFSET", "ATT", "-ATT", "ATTDEF", "ATTEDIT", "ATTDISP", "ATTIPEDIT", "ATTREDEF", "ATTEXT", "BATT",
        "CLIPIT", "EATTEDIT", "EATTEXT", "DATAEXTRACTION", "DATALINK", "FIELD", "UPDATEFIELD", "DESIGNCENTER",
        "ADCENTER", "ADCCLOSE", "COORDINATIONMODEL", "POINTCLOUD", "ATTACH", "IMAGE", "PDFATTACH", "UNDERLAY", "DGNATTACH", "DWFATTACH", "OLE",
    )),
    ("view_nav_camera", (
        "VIEW", "VPOINT", "ZOOM", "PAN", "3DORBIT", "ORBIT", "DVIEW", "PLAN", "REGEN", "REDRAW", "NAVVCUBE",
        "NAVBAR", "STEERINGWHEEL", "SHOWMOTION", "VIEWGO", "VIEWPLAY", "VSCURRENT", "SCENE", "GRAPHSCR", "TEXTSCR",
        "UCS", "UCSMAN", "DDUCS", "SNAP", "GRID", "OSNAP", "ORTHO", "POLAR", "DSETTINGS", "DSETTING", "ISOPLANE",
        "NAVS", "NEWSHOT", "EDITSHOT", "DSVIEWER", "QVDRAWING", "QVLAYOUT", "CLEANSCREEN", "FULLSCREEN", "WORKSPACE", "WSSAVE", "WSSETTINGS", "TOOLBAR", "MENU", "RIBBON", "TASKBAR",
    )),
    ("drafting_ui", _PREFIX_DRAFTING_UI + (
        "LINE", "CIRCLE", "ARC", "ELLIPSE", "POLYGON", "RECTANG", "DONUT", "POINT", "DIVIDE", "MEASURE", "SKETCH",
        "MOVE", "COPY", "ERASE", "UNDO", "REDO", "OOPS", "GROUP", "CHPROP", "CHANGE", "LIST", "ID", "DIST", "AREA",
        "MASSPROP", "CAL", "SETVAR", "SAVE", "OPEN", "NEW", "QNEW", "CLOSE", "QUIT", "EXIT", "RENAME", "LTSCALE",
        "TOLERANCE", "LEADER", "QLEADER", "SPELL", "FIND", "DRAWORDER", "TEXTTOFRONT", "DIMSTYLE", "TABLESTYLE",
        "MLSTYLE", "MLEADERSTYLE", "QDIM", "TOOLPALETTE", "COMMANDLINE", "PROPERTIES", "PROPS", "OPM", "CUSTOMIZE",
        "ALIASEDIT", "PARAMETERS", "GEOMCONSTRAINT", "DIMCONSTRAINT", "AUTOCONSTRAINT", "DELCONSTRAINT",
        "CONSTRAINT", "SHOWPALETTE", "HIDEPALETTE", "ALL", "SETBYLAYER", "SCALELISTEDIT", "ANNO", "ADDSELECTED",
        "COPYCLIP", "CUTCLIP", "PASTECLIP", "PASTE", "COPYBASE", "COPYHIST", "COPYLINK", "PASTESPEC", "PASTEBLOCK",
        "PASTEORIG", "ALIGNSPACE", "BREAKLINE", "SUPERHATCH", "HATCHEDIT", "REVERSE", "OSNAPCOORD", "INSERTOBJ",
        "SNAPANG", "DDEDIT", "TEXTEDIT", "TXT", "STATUS", "TIME", "DBLIST", "HELP", "BASE", "DRAWINGRECOVERY",
        "GEOMETRYCLEANUP", "GEOMETRYERRORREVIEW", "GRAPHICSCONFIG", "PARTIALOPEN", "CTABLESTYLE", "QUICKCUI",
    )),
)


def classify_unresolved_domain(target: str) -> str:
    """Map an unresolved target to a generic functional domain (first matching prefix rule wins)."""
    t = target.lstrip("-_'").upper()
    if not t:
        return "other"
    for domain, prefixes in _DOMAIN_RULES:
        if t.startswith(tuple(p.lstrip("-") for p in prefixes)):
            return domain
    return "other"


def build_unresolved_by_domain(unresolved: List[Dict[str, str]], max_targets: int = 10) -> Dict[str, Any]:
    """Group unresolved aliases by functional domain, largest first.

    `count` = distinct unresolved targets; `alias_count` = alias rows (kept for the dashboard);
    `targets` = up to ``max_targets`` de-duplicated targets (sorted).
    """
    targets_by_dom: Dict[str, Set[str]] = {}
    aliases_by_dom: Dict[str, int] = {}
    for row in unresolved:
        target = str(row.get("target", "")).upper()
        if not target:
            continue
        dom = classify_unresolved_domain(target)
        targets_by_dom.setdefault(dom, set()).add(target)
        aliases_by_dom[dom] = aliases_by_dom.get(dom, 0) + 1
    out: Dict[str, Any] = {}
    for dom in sorted(targets_by_dom, key=lambda k: (-len(targets_by_dom[k]), k)):
        tg = sorted(targets_by_dom[dom])
        out[dom] = {"count": len(tg), "alias_count": aliases_by_dom[dom], "targets": tg[:max_targets]}
    return out


def build_multi_alias_targets(unresolved: List[Dict[str, str]], min_aliases: int = 2) -> List[Dict[str, Any]]:
    """Unresolved canonical targets that unlock at least ``min_aliases`` aliases (best ROI first)."""
    groups: Dict[str, List[str]] = {}
    for row in unresolved:
        t = str(row.get("target", "")).upper()
        if t:
            groups.setdefault(t, []).append(str(row.get("alias", "")))
    out: List[Dict[str, Any]] = []
    for t, names in groups.items():
        uniq = sorted(set(names))
        if len(uniq) >= min_aliases:
            out.append({
                "target": t,
                "alias_count": len(uniq),
                "aliases": uniq,
                "domain": classify_unresolved_target(t),
            })
    out.sort(key=lambda e: (-e["alias_count"], e["target"]))
    return out


def audit_aliases(
    alias_file: Path,
    commands_json: Optional[Path] = None,
    cli_cmd: str = "",
    ui_commands_src: Optional[List[Path]] = None,
    sysvars_src: Optional[List[Path]] = None,
    baseline_path: Optional[Path] = None,
    emit_action_plan: bool = False,
) -> Dict[str, Any]:
    aliases, external_cmds = load_aliases(alias_file)
    known, to_id = load_commands_catalog(commands_json, cli_cmd)
    ui_known = load_ui_commands(ui_commands_src) if ui_commands_src else set()
    sysvar_known = load_sysvar_commands(sysvars_src) if sysvars_src else set()

    resolved_engine: List[Dict[str, str]] = []
    resolved_ui: List[Dict[str, str]] = []
    resolved_sysvar: List[Dict[str, str]] = []
    unresolved: List[Dict[str, str]] = []
    near_misses: List[Dict[str, str]] = []

    for row in aliases:
        target_low = row["target"].lower()
        if target_low in known:
            resolved_engine.append({**row, "canonical_id": to_id[target_low]})
            continue
        if target_low in ui_known:
            resolved_ui.append({**row, "ui_command": target_low})
            continue
        if target_low in sysvar_known:
            resolved_sysvar.append({**row, "sysvar": target_low.upper()})
            continue
        # Detect dash-prefixed near-misses (e.g. `-ATTDEF` when `attdef` exists) or stripped-dash variants
        alt = target_low[1:] if target_low.startswith("-") else f"-{target_low}"
        if alt in known:
            near_misses.append({**row, "suggested_id": to_id[alt], "reason": "dash_prefix_variant"})
        elif alt in ui_known:
            near_misses.append({**row, "suggested_id": alt, "reason": "ui_dash_prefix_variant"})
        unresolved.append(row)

    total = len(aliases)
    resolved_total = len(resolved_engine) + len(resolved_ui) + len(resolved_sysvar)
    report: Dict[str, Any] = {
        "alias_file": str(alias_file),
        "external_commands_skipped": external_cmds,
        "total_aliases": total,
        "resolved_count": resolved_total,
        "resolved_engine_count": len(resolved_engine),
        "resolved_ui_count": len(resolved_ui),
        "resolved_sysvar_count": len(resolved_sysvar),
        "unresolved_count": len(unresolved),
        "resolution_pct": round((resolved_total / total) * 100.0, 2) if total else 0.0,
        "near_miss_count": len(near_misses),
        "near_misses": near_misses,
        "resolved_ui": resolved_ui,
        "resolved_sysvar": resolved_sysvar,
        "unresolved_sample": unresolved[:40],
        "multi_alias_targets": build_multi_alias_targets(unresolved),
    }
    report["unresolved_by_domain"] = build_unresolved_by_domain(unresolved)
    cloud_only_unresolved = int(report["unresolved_by_domain"].get("cloud_collab", {}).get("alias_count", 0))
    local_total = total - cloud_only_unresolved
    report["cloud_only_unresolved_count"] = cloud_only_unresolved
    report["local_unresolved_count"] = len(unresolved) - cloud_only_unresolved
    report["local_total_aliases"] = local_total
    if local_total > 0:
        report["local_resolution_pct"] = round(resolved_total / local_total * 100.0, 2)
    if emit_action_plan:
        report["unresolved_action_plan"] = build_unresolved_action_plan(unresolved)
    if baseline_path is not None:
        base = load_baseline(baseline_path)
        delta: Dict[str, Any] = {
            "delta_resolved": resolved_total - base["resolved_count"],
        }
        regressions: List[str] = []
        if delta["delta_resolved"] < 0:
            regressions.append(f"resolved_count dropped from {base['resolved_count']} to {resolved_total}")
        if "unresolved_count" in base:
            delta["delta_unresolved"] = len(unresolved) - base["unresolved_count"]
        if "near_miss_count" in base:
            delta["delta_near_miss"] = len(near_misses) - base["near_miss_count"]
            if delta["delta_near_miss"] > 0:
                regressions.append(f"near_miss_count increased from {base['near_miss_count']} to {len(near_misses)}")
        report["baseline_delta"] = delta
        if regressions:
            report["regressions"] = regressions
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generic Command-Alias Parity Auditor (.pgp / .json vs live CLI commands).")
    parser.add_argument("--alias-file", required=True, help="Original app alias file (.pgp or .json).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--commands-json", help="Path to target app commands catalog JSON.")
    group.add_argument("--cli-cmd", help='CLI command that prints commands JSON, e.g. "app-cli commands".')
    parser.add_argument("--ui-commands-src", nargs="*", default=[], help="Optional Rust UI commands source file(s) (e.g. menus.rs).")
    parser.add_argument("--sysvars-src", nargs="*", default=[], help="Optional Rust sysvars source file(s) resolved as bare commands.")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON report for delta tracking.")
    parser.add_argument("--emit-action-plan", action="store_true", help="Group unresolved targets by engineering domain to prioritize next implementation rounds.")
    parser.add_argument("--fail-on-near-miss", action="store_true", help="Exit 1 if any dash-prefix near-miss aliases remain.")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if resolved_count drops or near_miss_count increases vs --baseline.")
    parser.add_argument("--min-resolution-pct", type=float, default=-1.0, help="Exit 1 if resolution_pct is below this threshold.")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    args = parser.parse_args(argv)

    if args.fail_on_regression and not args.baseline:
        print("error: --fail-on-regression requires --baseline", file=sys.stderr)
        return 2

    alias_path = Path(args.alias_file)
    if not alias_path.is_file():
        print(f"error: alias file not found: {alias_path}", file=sys.stderr)
        return 2

    cmds_path = Path(args.commands_json) if args.commands_json else None
    if cmds_path is not None and not cmds_path.is_file():
        print(f"error: commands JSON not found: {cmds_path}", file=sys.stderr)
        return 2

    ui_paths = [Path(p) for p in args.ui_commands_src]
    sysvar_paths = [Path(p) for p in args.sysvars_src]
    baseline_path = Path(args.baseline) if args.baseline else None

    try:
        report = audit_aliases(
            alias_path,
            commands_json=cmds_path,
            cli_cmd=args.cli_cmd or "",
            ui_commands_src=ui_paths,
            sysvars_src=sysvar_paths,
            baseline_path=baseline_path,
            emit_action_plan=args.emit_action_plan,
        )
    except (OSError, ValueError, RuntimeError, ImportError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if args.fail_on_near_miss and report["near_miss_count"] > 0:
        return 1
    if args.min_resolution_pct >= 0.0 and report["resolution_pct"] < args.min_resolution_pct:
        return 1
    if args.fail_on_regression and report.get("regressions"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
