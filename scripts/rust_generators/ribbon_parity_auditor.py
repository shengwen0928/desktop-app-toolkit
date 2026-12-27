#!/usr/bin/env python3
"""Generic Ribbon Parity Auditor (dashboard dimension 11).

Portable (no hardcoded paths). Parses a Rust ribbon definition (``CuixTab`` /
``CuixPanel`` / ``Node::Button|Split|Control``) and checks that every button command
resolves to something the app can run:

- engine command ids / aliases (``CommandSpec::new("id"``, ``id: "..."``, macro
  invocations ``name!("id", ...)`` in files defining a CommandSpec macro, ``.alias(&[..])``,
  ``aliases: &[..]``);
- UI-only commands (``UI_COMMANDS`` tuples, first string of each entry);
- extra dispatch literals from the body of ``fn known`` in ``--ribbon-dispatch-rs``;
- system variable names from a sysvar audit JSON (case-insensitive).

Optionally compares panel ids with an unpacked reference ``RibbonRoot.cui`` XML.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

_STR = r'"((?:[^"\\]|\\.)*)"'
_BUTTON_RE = re.compile(r"Node::Button\s*\{([^{}]*)\}")
_CMD_RE = re.compile(r'\bcmd\s*:\s*' + _STR)
_LABEL_RE = re.compile(r'\blabel\s*:\s*' + _STR)
_ICON_RE = re.compile(r'\bicon\s*:\s*Some\(\s*' + _STR + r"\s*\)")
_CONTROL_RE = re.compile(r"Node::Control\s*\{\s*kind\s*:\s*(?:\w+::)*(\w+)")
_SPLIT_RE = re.compile(r"Node::Split\b")
_TAB_RE = re.compile(r"\bCuixTab\s*\{")
_PANEL_RE = re.compile(r"\bCuixPanel\s*\{")
_NOOP_CMD_RE = re.compile(r"(?i)(?:^|[.:_\-])no_?op$")
_NOOP_CAP = 50
_ID_RE = re.compile(r'\bid\s*:\s*' + _STR)
_TITLE_RE = re.compile(r'\btitle\s*:\s*' + _STR)

_SPEC_NEW_RE = re.compile(r'CommandSpec::new\(\s*' + _STR)
_ID_FIELD_RE = re.compile(r'\bid\s*:\s*' + _STR)
_MACRO_DEF_RE = re.compile(r"macro_rules!\s*(\w+)\s*\{(.*?)\n\}", re.S)
_ALIAS_RE = re.compile(r"(?:\.alias\(|\baliases\s*:)\s*&\s*\[([^\]]*)\]")
_STR_RE = re.compile(_STR)
_UI_ENTRY_RE = re.compile(r'^\s*\(\s*' + _STR, re.M)


def read_text(p: Path) -> str:
    return p.read_text(encoding="utf-8-sig", errors="replace")


def strip_comments(src: str) -> str:
    return re.sub(r"(?m)//[^\n]*$", "", src)


def match_brace(src: str, open_idx: int) -> int:
    """Index just past the ``}`` matching ``src[open_idx] == '{'`` (strings skipped)."""
    depth, i, n = 0, open_idx, len(src)
    while i < n:
        c = src[i]
        if c == '"':
            i += 1
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def parse_ribbon(src: str) -> Dict[str, Any]:
    src = strip_comments(src)
    tabs: List[Dict[str, Any]] = []
    for tm in _TAB_RE.finditer(src):
        end = match_brace(src, tm.end() - 1)
        body = src[tm.end():end]
        panels = []
        for pm in _PANEL_RE.finditer(body):
            pend = match_brace(body, pm.end() - 1)
            pbody = body[pm.end():pend]
            head = pbody.split("main_rows", 1)[0]
            pid = _ID_RE.search(head)
            ttl = _TITLE_RE.search(head)
            buttons, controls, splits = [], [], len(_SPLIT_RE.findall(pbody))
            for bm in _BUTTON_RE.finditer(pbody):
                b = bm.group(1)
                c, l, ic = _CMD_RE.search(b), _LABEL_RE.search(b), _ICON_RE.search(b)
                if c:
                    icon = ic.group(1) if ic else None
                    buttons.append({"cmd": c.group(1), "label": l.group(1) if l else "",
                                    "icon": icon})
            for cm in _CONTROL_RE.finditer(pbody):
                controls.append(cm.group(1))
            panels.append({"id": pid.group(1) if pid else "", "title": ttl.group(1) if ttl else "",
                           "buttons": buttons, "controls": controls, "splits": splits})
        head = body.split("panels", 1)[0]
        tid, ttl = _ID_RE.search(head), _TITLE_RE.search(head)
        tabs.append({"id": tid.group(1) if tid else "", "title": ttl.group(1) if ttl else "",
                     "panels": panels})
    return {"tabs": tabs}


def scan_noop_bindings(src: str) -> Dict[str, Any]:
    """Generic scan of every ``Node::Button { cmd: ... }`` binding for no-op placeholders
    (``noop``, ``ui.noop``, ``*.noop`` ...). Line numbers refer to the original source."""
    src = strip_comments(src)  # keeps newlines, so line numbers stay valid
    total, noops = 0, []
    for bm in _BUTTON_RE.finditer(src):
        c = _CMD_RE.search(bm.group(1))
        if not c:
            continue
        total += 1
        if _NOOP_CMD_RE.search(c.group(1).strip()):
            l = _LABEL_RE.search(bm.group(1))
            noops.append({"line": src.count("\n", 0, bm.start()) + 1,
                          "label": l.group(1) if l else "", "cmd": c.group(1)})
    wired = total - len(noops)
    return {"total": total, "count": len(noops),
            "wired_pct": round(100.0 * wired / total, 2) if total else 100.0,
            "items": noops[:_NOOP_CAP],
            "buttons": sorted(noops, key=lambda x: (x["line"], x["label"], x["cmd"]))}


def collect_engine_commands(root: Path) -> Dict[str, Set[str]]:
    ids: Set[str] = set()
    aliases: Set[str] = set()
    for f in sorted(root.rglob("*.rs")):
        try:
            src = strip_comments(read_text(f))
        except OSError:
            continue
        macros = [m.group(1) for m in _MACRO_DEF_RE.finditer(src) if "CommandSpec::new" in m.group(2)]
        for m in _SPEC_NEW_RE.finditer(src):
            ids.add(m.group(1).lower())
        for m in _ID_FIELD_RE.finditer(src):
            ids.add(m.group(1).lower())
        for name in macros:
            for m in re.finditer(r"\b" + re.escape(name) + r"!\(\s*" + _STR, src):
                ids.add(m.group(1).lower())
        for m in _ALIAS_RE.finditer(src):
            aliases.update(s.group(1).lower() for s in _STR_RE.finditer(m.group(1)))
    return {"ids": ids, "aliases": aliases}


_INTERACTIVE_RE = re.compile(r"\.\s*interactive\s*\(|\.\s*transparent\s*\(\s*\)")
# ``pat_1 | pat_2 [if <guard>] =>``: group 1 holds only the pattern side, so string
# literals inside the guard expression are never captured.
_ARM_RE = re.compile(r'((?:' + _STR + r'\s*\|?\s*)+)(?:\bif\b[^;{}]*?)?=>')
_MATCHES_RE = re.compile(r"\bmatches!\s*\(")


def _match_paren(src: str, open_idx: int) -> int:
    """Index just past the ``)`` matching ``src[open_idx] == '('`` (strings skipped)."""
    depth, i, n = 0, open_idx, len(src)
    while i < n:
        c = src[i]
        if c == '"':
            i += 1
            while i < n and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


_PARAMS_RE = re.compile(r"\.\s*params\s*\(\s*" + _STR)
# A run closure that ignores its second (params) argument: `|s, _|` / `|e, _p|`.
_IGNORES_PARAMS_RE = re.compile(r"\|\s*\w+\s*,\s*_\w*\s*\|")


def _split_top_level(body: str) -> List[str]:
    """Split a params doc on commas that sit outside any ``()``/``[]``/``{}`` nesting
    (the outermost braces of the doc itself are stripped first)."""
    body = body.strip()
    if body.startswith("{") and body.rstrip().endswith("}"):
        body = body.strip()[1:-1]
    parts: List[str] = []
    depth, cur = 0, []
    for ch in body:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip() and p.strip() != "..."]


def _all_params_have_defaults(body: str) -> bool:
    """True when a params doc documents at least one ``(default: ..)`` and every entry
    is optional (``name?``), so a click with no input runs the documented default."""
    if "(default" not in body.lower():
        return False
    entries = _split_top_level(body)
    if not entries:
        return False
    for e in entries:
        key = re.split(r"[\s:(]", e, maxsplit=1)[0]
        if not key.endswith("?"):
            return False
    return True


def _takes_no_input(spec_head: str, chain: str) -> bool:
    """True when a command needs no input to act: `.params("")`, `.params("{}...")`, no
    `.params(..)` at all, a run closure that discards its params argument, or a params
    doc whose entries are all optional with a documented ``(default: ..)``."""
    pm = _PARAMS_RE.search(chain)
    if pm is None:
        return True
    body = pm.group(1).strip()
    return (not body or bool(re.match(r"\{\s*\}", body))
            or bool(_IGNORES_PARAMS_RE.search(spec_head))
            or _all_params_have_defaults(body))


def collect_interactive_commands(root: Path) -> Dict[str, Any]:
    """Engine command ids split by whether their builder chain declares ``.interactive(``
    or ``.transparent()``. A chain runs from one ``CommandSpec::new`` to the next.

    Also returns ``immediate`` (plain commands taking no input, which act at once) and
    ``aliases`` (alias -> canonical id) so alias invocations resolve to the real command."""
    interactive: Set[str] = set()
    plain: Set[str] = set()
    immediate: Set[str] = set()
    aliases: Dict[str, str] = {}
    for f in sorted(root.rglob("*.rs")):
        try:
            src = strip_comments(read_text(f))
        except OSError:
            continue
        ms = list(_SPEC_NEW_RE.finditer(src))
        for i, m in enumerate(ms):
            end = ms[i + 1].start() if i + 1 < len(ms) else len(src)
            cid = m.group(1).lower()
            chain = src[m.end():end]
            if _INTERACTIVE_RE.search(chain):
                interactive.add(cid)
            else:
                plain.add(cid)
                head = src[m.end():_match_paren(src, src.index("(", m.start())) ]
                if _takes_no_input(head, chain):
                    immediate.add(cid)
            for am in _ALIAS_RE.finditer(chain):
                for s in _STR_RE.finditer(am.group(1)):
                    aliases.setdefault(s.group(1).lower(), cid)
    plain -= interactive
    all_ids = interactive | plain
    aliases = {a: c for a, c in aliases.items() if a not in all_ids}
    return {"interactive": interactive, "plain": plain,
            "immediate": immediate - interactive, "aliases": aliases}


def collect_ui_handlers(root: Path) -> Set[str]:
    """String literals that a UI source tree handles itself: match arms (``"cmd" =>``),
    ``matches!(.., "cmd")`` and ``UI_COMMANDS`` tables."""
    out: Set[str] = set()
    for f in sorted(root.rglob("*.rs")):
        try:
            src = strip_comments(read_text(f))
        except OSError:
            continue
        for m in _ARM_RE.finditer(src):
            out.update(s.group(1).lower() for s in _STR_RE.finditer(m.group(1)))
        for m in _MATCHES_RE.finditer(src):
            end = _match_paren(src, m.end() - 1)
            out.update(s.group(1).lower() for s in _STR_RE.finditer(src[m.end():end]))
        if "UI_COMMANDS" in src:
            out |= collect_ui_commands(f)
    return out


def scan_silent_noop_risks(ribbon_src: str, plain: Set[str], handled: Set[str],
                           immediate: Optional[Set[str]] = None,
                           aliases: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Ribbon buttons whose command exists in the engine without an interactive prompt
    machine and has no UI-side handler: the click would run with defaults or do nothing.

    Aliases resolve to their canonical command first. Plain commands that take no input
    (``immediate``) act at once, so they are counted as ``immediate_action_count`` and
    kept out of the risk list, which is limited to commands that expect parameters."""
    src = strip_comments(ribbon_src)
    immediate = immediate or set()
    aliases = aliases or {}
    seen: Set[str] = set()
    risks: List[Dict[str, Any]] = []
    immediate_n = 0
    for bm in _BUTTON_RE.finditer(src):
        c = _CMD_RE.search(bm.group(1))
        if not c:
            continue
        raw = c.group(1).strip().lower()
        if raw in seen or is_indicator_only(raw):
            continue
        seen.add(raw)
        low = aliases.get(raw, raw)
        if low not in plain or low in handled or raw in handled:
            continue
        if low in immediate:
            immediate_n += 1
            continue
        l = _LABEL_RE.search(bm.group(1))
        item = {"cmd": c.group(1), "label": l.group(1) if l else "",
                "line": src.count("\n", 0, bm.start()) + 1}
        if low != raw:
            item["alias_of"] = low
        risks.append(item)
    return {"count": len(risks), "immediate_action_count": immediate_n,
            "items": risks[:_NOOP_CAP]}


def collect_ui_commands(path: Path) -> Set[str]:
    src = strip_comments(read_text(path))
    m = re.search(r"\bUI_COMMANDS\b[^=]*=\s*&\[", src)
    out: Set[str] = set()
    if not m:
        return out
    start = m.end()
    depth, i = 1, start
    while i < len(src) and depth:
        c = src[i]
        if c == '"':
            i += 1
            while i < len(src) and src[i] != '"':
                i += 2 if src[i] == "\\" else 1
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
        i += 1
    for em in _UI_ENTRY_RE.finditer(src[start:i]):
        out.add(em.group(1).lower())
    return out


def collect_known_literals(path: Path) -> Set[str]:
    """String literals in the body of ``fn known`` (dispatch special cases)."""
    src = strip_comments(read_text(path))
    m = re.search(r"\bfn\s+known\s*\([^)]*\)[^{]*\{", src)
    if not m:
        return set()
    end = match_brace(src, m.end() - 1)
    return {s.group(1).lower() for s in _STR_RE.finditer(src[m.end():end])}


def collect_sysvars(path: Path) -> Set[str]:
    data = json.loads(read_text(path))
    out: Set[str] = set()
    for key in ("implemented_in_catalog", "options_wired_vars", "behavior_candidate_vars"):
        v = data.get(key)
        if isinstance(v, list):
            out.update(str(x).lower() for x in v if isinstance(x, str))
    return out


_CUIX_PANEL_RES = (
    re.compile(r'<RibbonPanelSource\b[^>]*?\sUID="([^"]+)"'),
    re.compile(r'<RibbonPanelSource\b[^>]*?\sElementID="([^"]+)"'),
)


def _expand_cuix_paths(paths: List[Path]) -> List[Path]:
    """Files stay as given; directories are scanned recursively for *.cui XML."""
    out: List[Path] = []
    for p in paths:
        if p.is_dir():
            out += sorted(f for f in p.rglob("*.cui") if f.is_file())
        else:
            out.append(p)
    return out


def collect_cuix_panels(paths: Any) -> Set[str]:
    """Panel ids from one path or many (files and/or directories) of CUI ribbon XML."""
    plist = [paths] if isinstance(paths, (str, Path)) else list(paths)
    ids: Set[str] = set()
    for f in _expand_cuix_paths([Path(x) for x in plist]):
        try:
            src = read_text(f)
        except OSError:
            continue
        for rx in _CUIX_PANEL_RES:
            ids.update(rx.findall(src))
    return ids


def is_indicator_only(cmd: str) -> bool:
    """`*.varies` entries are read-only mixed-state indicators, not executable commands."""
    return cmd.lower().endswith(".varies")


def audit(ribbon: Dict[str, Any], known: Set[str], sysvars: Set[str],
          cuix_panels: Optional[Set[str]],
          noop: Optional[Dict[str, Any]] = None,
          silent: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    by_cmd: Dict[str, Dict[str, Set[str]]] = {}
    panels_n = buttons_n = controls_n = 0
    icons: Set[str] = set()
    icon_assigned_n = 0
    for t in ribbon["tabs"]:
        for p in t["panels"]:
            panels_n += 1
            controls_n += len(p["controls"])
            for b in p["buttons"]:
                buttons_n += 1
                if b["icon"]:
                    icons.add(b["icon"])
                    icon_assigned_n += 1
                e = by_cmd.setdefault(b["cmd"], {"labels": set(), "panels": set()})
                e["labels"].add(b["label"])
                e["panels"].add(p["id"] or p["title"])
    unresolved = []
    indicators = []
    for cmd in sorted(by_cmd):
        low = cmd.lower()
        if is_indicator_only(cmd):
            indicators.append({"cmd": cmd, "labels": sorted(by_cmd[cmd]["labels"]),
                               "panels": sorted(by_cmd[cmd]["panels"])})
            continue
        if low in known or low in sysvars:
            continue
        unresolved.append({"cmd": cmd, "labels": sorted(by_cmd[cmd]["labels"]),
                           "panels": sorted(by_cmd[cmd]["panels"])})
    uniq = len(by_cmd) - len(indicators)  # executable commands only
    resolved = uniq - len(unresolved)
    summary: Dict[str, Any] = {
        "tabs_count": len(ribbon["tabs"]), "panels_count": panels_n, "buttons_total": buttons_n,
        "unique_commands_count": uniq, "indicator_only_count": len(indicators),
        "controls_count": controls_n,
        "icons_referenced_count": len(icons),
        "icon_assigned_count": icon_assigned_n,
        "icon_missing_count": buttons_n - icon_assigned_n,
        "icon_coverage_pct": round(100.0 * icon_assigned_n / buttons_n, 2)
        if buttons_n else 100.0,
        "commands_resolved_count": resolved, "commands_unresolved_count": len(unresolved),
        "command_resolution_pct": round(100.0 * resolved / uniq, 2) if uniq else 100.0,
    }
    noop = noop or {"total": 0, "count": 0, "wired_pct": 100.0, "items": []}
    summary["noop_commands_count"] = noop["count"]
    summary["wired_commands_pct"] = noop["wired_pct"]
    report: Dict[str, Any] = {"summary": summary, "unresolved_commands": unresolved,
                              "indicator_only_commands": indicators,
                              "noop_commands_count": noop["count"],
                              "wired_commands_pct": noop["wired_pct"],
                              "noop_commands": noop["items"],
                              "noop_buttons": noop.get("buttons", noop["items"])}
    silent = silent or {"count": 0, "immediate_action_count": 0, "items": []}
    summary["silent_noop_risk_count"] = silent["count"]
    summary["immediate_action_count"] = silent.get("immediate_action_count", 0)
    report_immediate = summary["immediate_action_count"]
    report["silent_noop_risk_count"] = silent["count"]
    report["immediate_action_count"] = report_immediate
    report["silent_noop_risks"] = silent["items"]
    if cuix_panels is not None:
        rust_ids = [p["id"] for t in ribbon["tabs"] for p in t["panels"] if p["id"]]
        unmatched = sorted({i for i in rust_ids if i not in cuix_panels})
        matched = len(set(rust_ids)) - len(unmatched)
        summary["cuix_panels_total"] = len(cuix_panels)
        summary["cuix_panels_matched"] = matched
        summary["panel_id_match_pct"] = (round(100.0 * matched / len(set(rust_ids)), 2)
                                         if rust_ids else 0.0)
        report["unmatched_rust_panel_ids"] = unmatched
    report["tabs"] = [{"id": t["id"], "title": t["title"], "panels": [
        {"id": p["id"], "title": p["title"], "buttons": len(p["buttons"]),
         "controls": len(p["controls"])} for p in t["panels"]]} for t in ribbon["tabs"]]
    return report


def render_md(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = ["# Ribbon Parity Report", "", "## KPI Summary", "",
             "| KPI | Value |", "|---|---|",
             f"| Buttons total | {s.get('buttons_total', 0)} |",
             f"| Icon coverage | {s.get('icon_assigned_count', 0)} / {s.get('buttons_total', 0)} "
             f"({s.get('icon_coverage_pct', 100.0)}%) |",
             f"| Wired commands % | {s.get('wired_commands_pct', 100.0)}% |",
             f"| No-op placeholders | {s.get('noop_commands_count', 0)} |",
             f"| Silent-noop risks | {s.get('silent_noop_risk_count', 0)} |",
             f"| Immediate actions | {s.get('immediate_action_count', 0)} |",
             f"| Command resolution % | {s.get('command_resolution_pct', 100.0)}% |",
             "", "## Full Metrics", "", "| Metric | Value |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in s.items()]
    lines += ["", f"## Unresolved commands ({len(report['unresolved_commands'])})", ""]
    for u in report["unresolved_commands"]:
        lines.append(f"- `{u['cmd']}` — {', '.join(u['labels'])} ({', '.join(u['panels'])})")
    if report.get("noop_commands"):
        lines += ["", f"## No-op placeholder bindings ({report['noop_commands_count']})", ""]
        for u in report["noop_commands"]:
            lines.append(f"- line {u['line']}: `{u['cmd']}` — {u['label']}")
    if report.get("noop_buttons"):
        lines += ["", "## Remaining No-Op Ribbon Buttons", "",
                  "| Line | Label | Cmd |", "|---|---|---|"]
        for u in report["noop_buttons"]:
            cells = [str(u[k]).replace("|", "\\|") for k in ("line", "label", "cmd")]
            lines.append("| " + " | ".join(cells) + " |")
    if report.get("silent_noop_risks"):
        lines += ["", f"## Silent-noop risks ({report['silent_noop_risk_count']})", ""]
        for u in report["silent_noop_risks"]:
            lines.append(f"- line {u['line']}: `{u['cmd']}` — {u['label']}")
    if report.get("indicator_only_commands"):
        lines += ["", f"## Indicator-only entries ({len(report['indicator_only_commands'])})", ""]
        for u in report["indicator_only_commands"]:
            lines.append(f"- `{u['cmd']}` — {', '.join(u['labels'])} ({', '.join(u['panels'])})")
    if report.get("unmatched_rust_panel_ids"):
        lines += ["", "## Panel ids not in reference XML", ""]
        lines += [f"- `{i}`" for i in report["unmatched_rust_panel_ids"]]
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Generic Ribbon Parity Auditor.")
    ap.add_argument("--ribbon-rs", required=True)
    ap.add_argument("--engine-cmd-dir")
    ap.add_argument("--ui-menus-rs")
    ap.add_argument("--ui-src-dir", type=Path, default=None,
                    help="UI source tree scanned for command handlers; with --engine-cmd-dir "
                         "enables silent-noop risk detection.")
    ap.add_argument("--max-silent-noop-risks", type=int, default=None,
                    help="Regression gate: exit 2 (after writing reports) when silent-noop risks "
                         "exceed this bound. Needs --engine-cmd-dir and --ui-src-dir.")
    ap.add_argument("--max-noop-commands", type=int, default=None,
                    help="Regression gate: exit 2 (after writing reports) when the count of "
                         "`noop` placeholder ribbon bindings exceeds this bound.")
    ap.add_argument("--fail-on-unresolved", action="store_true", default=False,
                    help="Exit 2 (after writing reports) when any ribbon command is unresolved.")
    ap.add_argument("--ribbon-dispatch-rs", help="File whose `fn known` lists extra dispatch literals.")
    ap.add_argument("--sysvar-report")
    ap.add_argument("--cuix-ribbon-xml", nargs="+",
                    help="One or more CUI XML files or directories (scanned recursively).")
    ap.add_argument("--output-json", required=True)
    ap.add_argument("--output-md", "--markdown", dest="output_md")
    a = ap.parse_args(argv)
    try:
        ribbon_src = read_text(Path(a.ribbon_rs))
        ribbon = parse_ribbon(ribbon_src)
        noop = scan_noop_bindings(ribbon_src)
        known: Set[str] = set()
        silent = None
        if a.engine_cmd_dir:
            e = collect_engine_commands(Path(a.engine_cmd_dir))
            known |= e["ids"] | e["aliases"]
        ui_cmds: Set[str] = set()
        if a.ui_menus_rs:
            ui_cmds = collect_ui_commands(Path(a.ui_menus_rs))
            known |= ui_cmds
        if a.engine_cmd_dir and a.ui_src_dir:
            ic = collect_interactive_commands(Path(a.engine_cmd_dir))
            handled = collect_ui_handlers(a.ui_src_dir) | ui_cmds
            silent = scan_silent_noop_risks(ribbon_src, ic["plain"], handled,
                                            ic["immediate"], ic["aliases"])
        if a.ribbon_dispatch_rs:
            known |= collect_known_literals(Path(a.ribbon_dispatch_rs))
        sysvars = collect_sysvars(Path(a.sysvar_report)) if a.sysvar_report else set()
        cuix = collect_cuix_panels(a.cuix_ribbon_xml) if a.cuix_ribbon_xml else None
    except (OSError, ValueError) as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 2
    report = audit(ribbon, known, sysvars, cuix, noop, silent)
    out = Path(a.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if a.output_md:
        Path(a.output_md).parent.mkdir(parents=True, exist_ok=True)
        Path(a.output_md).write_text(render_md(report), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2, ensure_ascii=False))
    rc = 0
    unresolved = report["unresolved_commands"]
    if a.fail_on_unresolved and report["summary"].get("commands_unresolved_count", 0) > 0:
        print(f"error: {len(unresolved)} unresolved ribbon commands (--fail-on-unresolved)",
              file=sys.stderr)
        for u in unresolved[:10]:
            print(f"  {u['cmd']} [{', '.join(u['labels'][:3])}]", file=sys.stderr)
        if len(unresolved) > 10:
            print(f"  ... {len(unresolved) - 10} more (see report)", file=sys.stderr)
        rc = 2
    if a.max_noop_commands is not None and noop["count"] > a.max_noop_commands:
        n = noop["count"]
        print(f"error: {n} ribbon noop placeholder commands exceed --max-noop-commands "
              f"{a.max_noop_commands}", file=sys.stderr)
        for it in noop["items"]:
            print(f"  line {it['line']}: {it['cmd']} [{it['label']}]", file=sys.stderr)
        if n > len(noop["items"]):
            print(f"  ... {n - len(noop['items'])} more (see report)", file=sys.stderr)
        rc = 2
    if a.max_silent_noop_risks is not None and silent is not None:
        n = silent["count"]
        if n > a.max_silent_noop_risks:
            print(f"error: {n} silent-noop ribbon risks exceed --max-silent-noop-risks "
                  f"{a.max_silent_noop_risks}", file=sys.stderr)
            for it in silent["items"]:
                alias = f" (alias of {it['alias_of']})" if it.get("alias_of") else ""
                print(f"  line {it['line']}: {it['cmd']}{alias} [{it['label']}]", file=sys.stderr)
            if n > len(silent["items"]):
                print(f"  ... {n - len(silent['items'])} more (see report)", file=sys.stderr)
            rc = 2
    return rc


if __name__ == "__main__":
    sys.exit(main())
