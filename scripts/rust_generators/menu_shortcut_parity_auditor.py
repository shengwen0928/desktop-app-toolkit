#!/usr/bin/env python3
"""Generic Menu / Context-Menu / Shortcut Parity Auditor.

100% portable (zero hardcoded paths). Statically audits a Rust desktop-app port:

1. Every command id invoked from menu, context-menu, shortcut-menu and quick-access
   sources (``--menu-files``) is cross-checked against the engine command registry
   (ids + aliases under ``--engine-cmd-dir``), the UI-only command table
   (``UI_COMMANDS``-style tuple tables found in the menu files) and, optionally,
   the sysvar names of a ``--sysvar-report`` JSON. Unresolved ids are dead menu
   entries and are reported with file and line.
2. Keyboard shortcuts (``.key("Cmd+Z")`` engine specs and UI command tuples with a
   ``Some("...")`` shortcut) are compared against a reference ``AcceleratorRoot.cui``
   style XML (``--accelerator-xml``). ``Cmd`` and ``Ctrl`` both map to CTRL.

Comments and ``#[cfg(test)]`` items are stripped first, so test-only calls never count.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:  # run as ``rust_generators.menu_shortcut_parity_auditor``
    from .sysvar_parity_auditor import strip_cfg_test_blocks, strip_rust_comments
except ImportError:  # run as a plain script
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from sysvar_parity_auditor import strip_cfg_test_blocks, strip_rust_comments  # type: ignore

ID_LIT = r'"([A-Za-z][A-Za-z0-9_.\-]*)"'
SYSVAR_RE = re.compile(r"^[A-Z][A-Z0-9_\-]*$")

SPEC_NEW_RE = re.compile(r'CommandSpec\s*::\s*new\s*\(\s*"([^"]+)"')
SPEC_STRUCT_RE = re.compile(r'CommandSpec\s*\{\s*id\s*:\s*"([^"]+)"')
ALIAS_RE = re.compile(r"\.alias\s*\(\s*&\s*\[([^\]]*)\]")
KEY_RE = re.compile(r'\.key\s*\(\s*"([^"]+)"\s*\)')
SHORTCUT_RE = re.compile(r'\.shortcut\s*\(\s*"([^"]+)"\s*\)')
STR_LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

# Direct invocation call forms with a literal command id.
CALL_RES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("item", re.compile(r"\bitem\s*\(\s*[\w&.]+\s*,\s*" + ID_LIT)),
    ("run", re.compile(r"\.(?:run|start|start_after_pick)\s*\(\s*" + ID_LIT)),
    ("activate", re.compile(r"\b(?:activate|run_transparent)\s*\(\s*[\w&.]+\s*,\s*" + ID_LIT)),
    ("label_run", re.compile(r'\brun\s*\(\s*"(?:[^"\\]|\\.)*"\s*,\s*' + ID_LIT)),
    ("entry_id", re.compile(r'\bid\s*:\s*"([A-Za-z][A-Za-z0-9_.\-]*)"\s*\.(?:into|to_string)\s*\(\s*\)')),
    ("cmdline", re.compile(r"\.cmdline\s*\(\s*" + ID_LIT + r"\s*\)")),
)
ITEMS_ARRAY_RE = re.compile(r"\bitems\s*\(\s*[\w&.]+\s*,\s*&\s*\[([^\]]*)\]")
SETVAR_RE = re.compile(
    r'\.run\s*\(\s*"(?:setvar|getvar)"\s*,\s*json!\s*\(\s*\{\s*"name"\s*:\s*"([A-Za-z0-9_\-]+)"'
)
LOOP_ARRAY_RE = re.compile(r"\bfor\s+[^{;]*?\bin\s*\[(?P<arr>[^\]]*)\]\s*\{(?P<body>.{0,600})", re.DOTALL)
ITER_ARRAY_RE = re.compile(r"\[(?P<arr>[^\]]*)\]\s*\.iter\s*\(\s*\)(?P<body>.{0,300})", re.DOTALL)
CONST_TABLE_RE = re.compile(
    r"\bconst\s+(?P<name>[A-Z][A-Z0-9_]*)\s*:\s*&\s*\[\s*(?P<ty>&\s*str|\(\s*&\s*str)[^=]*=\s*&\s*\[(?P<body>.*?)\]\s*;",
    re.DOTALL,
)
UI_TABLE_RE = re.compile(
    r"\bconst\s+(?P<name>[A-Z][A-Z0-9_]*)\s*:\s*&\s*\[\s*\(\s*&\s*str\s*,\s*&\s*str\s*,\s*&\s*\[\s*&\s*str\s*\]\s*,\s*Option\s*<\s*&\s*str\s*>\s*\)\s*\]\s*=\s*&\s*\[(?P<body>.*?)\n\]\s*;",
    re.DOTALL,
)
UI_ENTRY_RE = re.compile(
    r'\(\s*(?:"(?P<id>[^"]+)"|(?P<cid>[A-Z][A-Z0-9_]*))\s*,\s*"[^"]*"\s*,\s*&\s*\[[^\]]*\]\s*,\s*(?P<sc>None|Some\s*\(\s*"[^"]+"\s*\))\s*\)'
)
CONSUSE_BODY_RE = re.compile(r"\b(?:item|items|activate|find_command|run)\s*\(")


NOOP_IDS = {"ui.noop", "noop"}


def read_clean(path: Path) -> str:
    return strip_cfg_test_blocks(strip_rust_comments(path.read_text(encoding="utf-8", errors="replace")))


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def iter_rs(root: Path) -> List[Path]:
    return [root] if root.is_file() else sorted(p for p in root.rglob("*.rs") if p.is_file())


def collect_engine(
    cmd_dir: Path,
    locs: Optional[Dict[str, str]] = None,
    alias_map: Optional[Dict[str, str]] = None,
) -> Tuple[Set[str], Set[str], Dict[str, str]]:
    """Return (ids, aliases, id -> registry shortcut).

    When ``locs`` is given it is filled with ``id -> "file:line"`` of each ``.key(...)`` or
    ``.shortcut(...)`` declaration.
    When ``alias_map`` is given it is filled with ``alias -> canonical command id``.
    """
    ids: Set[str] = set()
    aliases: Set[str] = set()
    shortcuts: Dict[str, str] = {}
    for f in iter_rs(cmd_dir):
        clean = read_clean(f)
        events: List[Tuple[int, str, str]] = []
        key_matches = list(KEY_RE.finditer(clean)) + list(SHORTCUT_RE.finditer(clean))
        key_lines = {m.start(): line_of(clean, m.start()) for m in key_matches}
        for rx in (SPEC_NEW_RE, SPEC_STRUCT_RE):
            for m in rx.finditer(clean):
                events.append((m.start(), "id", m.group(1).lower()))
        for m in key_matches:
            events.append((m.start(), "key", m.group(1)))
        for m in ALIAS_RE.finditer(clean):
            for lit in STR_LIT_RE.findall(m.group(1)):
                aliases.add(lit.lower())
                events.append((m.start(), "alias", lit.lower()))
        current: Optional[str] = None
        for pos, kind, val in sorted(events):
            if kind == "id":
                current = val
                ids.add(val)
            elif kind == "alias":
                if alias_map is not None and current is not None:
                    alias_map[val] = current
            elif current is not None:
                shortcuts[current] = val
                if locs is not None:
                    locs[current] = f"{f.name}:{key_lines.get(pos, 0)}"
    return ids, aliases, shortcuts


def collect_ui_table(
    clean: str, locs: Optional[Dict[str, int]] = None
) -> Tuple[Dict[str, Optional[str]], Set[str]]:
    """UI-only command table entries: id -> shortcut or None, plus identifiers used as ids.

    When ``locs`` is given it is filled with ``id -> line`` of each table entry.
    """
    out: Dict[str, Optional[str]] = {}
    consts: Dict[str, str] = {}
    for m in re.finditer(r'\bpub\s+const\s+([A-Z][A-Z0-9_]*)\s*:\s*&str\s*=\s*"([^"]+)"\s*;|\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*&str\s*=\s*"([^"]+)"\s*;', clean):
        consts[m.group(1) or m.group(3)] = m.group(2) or m.group(4)
    for tm in UI_TABLE_RE.finditer(clean):
        for em in UI_ENTRY_RE.finditer(tm.group("body")):
            ident = em.group("id") or consts.get(em.group("cid") or "", "")
            if not ident:
                continue
            sc = em.group("sc")
            out[ident.lower()] = None if sc == "None" else STR_LIT_RE.search(sc).group(1)  # type: ignore[union-attr]
            if locs is not None:
                locs[ident.lower()] = line_of(clean, tm.start("body") + em.start())
    return out, set(consts.values())


def first_literals(arr: str) -> List[Tuple[str, int]]:
    """Command-id literals of an array body: tuple arrays use the first literal per tuple."""
    out: List[Tuple[str, int]] = []
    if "(" in arr:
        for tup in re.finditer(r"\(\s*" + ID_LIT, arr):
            out.append((tup.group(1), tup.start(1)))
    else:
        for m in re.finditer(ID_LIT, arr):
            out.append((m.group(1), m.start(1)))
    return out


def extract_invocations(path: Path) -> List[Dict[str, Any]]:
    clean = read_clean(path)
    found: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, int]] = set()

    def add(cid: str, pos: int, via: str) -> None:
        if ":" in cid or cid.startswith("__"):
            return
        key = (cid, line_of(clean, pos))
        if key in seen:
            return
        seen.add(key)
        found.append({"id": cid, "file": path.name, "line": key[1], "via": via})

    for via, rx in CALL_RES:
        for m in rx.finditer(clean):
            add(m.group(1), m.start(1), via)
    for m in ITEMS_ARRAY_RE.finditer(clean):
        for cid, off in first_literals(m.group(1)):
            add(cid, m.start(1) + off, "items_array")
    for rx in (LOOP_ARRAY_RE, ITER_ARRAY_RE):
        for m in rx.finditer(clean):
            if CONSUSE_BODY_RE.search(m.group("body")):
                for cid, off in first_literals(m.group("arr")):
                    add(cid, m.start("arr") + off, "array_loop")
    # Const id tables whose name is consumed by an item/activate call close by.
    for tm in CONST_TABLE_RE.finditer(clean):
        name = tm.group("name")
        used = False
        for um in re.finditer(r"\b" + name + r"\b", clean):
            if um.start() >= tm.start() and um.start() < tm.end():
                continue
            if CONSUSE_BODY_RE.search(clean[um.start() : um.start() + 400]):
                used = True
                break
        if used:
            for cid, off in first_literals(tm.group("body")):
                add(cid, tm.start("body") + off, f"const:{name}")
    for m in SETVAR_RE.finditer(clean):
        add("sysvar:" + m.group(1).upper(), m.start(1), "setvar")
    return found


def load_sysvars(path: Path) -> Set[str]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    names: Set[str] = set()

    def walk(obj: Any, key: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, k)
        elif isinstance(obj, list):
            for v in obj:
                if isinstance(v, str) and key in ("implemented_in_catalog", "options_wired_vars", "implemented_vars", "variables", "sysvars"):
                    names.add(v.upper())
                elif isinstance(v, (dict, list)):
                    walk(v, key)

    walk(data)
    return names


_MOD_ALIASES = {"CMD": "CTRL", "COMMAND": "CTRL", "CTRL": "CTRL", "CONTROL": "CTRL", "SHIFT": "SHIFT", "ALT": "ALT", "OPTION": "ALT"}
_KEY_ALIASES = {"PLUS": "+", "MINUS": "-", "PGUP": "PAGEUP", "PGDN": "PAGEDOWN", "PAGE_UP": "PAGEUP", "PAGE_DOWN": "PAGEDOWN", "ESC": "ESCAPE", "DEL": "DELETE", "RETURN": "ENTER", "BACKSPACE": "BACK"}


def norm_combo(mods: List[str], key: str) -> str:
    ms = sorted({_MOD_ALIASES.get(m.strip().upper(), m.strip().upper()) for m in mods if m.strip()})
    k = key.strip().upper()
    return "+".join(ms + [_KEY_ALIASES.get(k, k)])


RUNTIME_SC_RE = re.compile(
    r'\(\s*sc\s*\(\s*(?P<mods>[^,()]+?)\s*,\s*(?:egui::)?Key::(?P<key>[A-Za-z0-9]+)\s*\)\s*,\s*"(?P<cid>[^"]+)"\s*\)'
)
BUILTIN_SHORTCUTS_START_RE = re.compile(r"\bfn\s+builtin_shortcuts\s*\([^)]*\)[^{]*\{")
_RUNTIME_MOD_TOKENS = {"CMD": "CTRL", "COMMAND": "CTRL", "CTRL": "CTRL", "SHIFT": "SHIFT", "ALT": "ALT", "NONE": ""}


def runtime_mods(expr: str) -> List[str]:
    """`cmd`, `cmd_shift`, `Modifiers::NONE`, `Modifiers::CTRL | Modifiers::SHIFT` -> ordered modifier names."""
    out: List[str] = []
    for part in re.split(r"[|+]", expr):
        for tok in part.strip().split("::")[-1].split("_"):
            mapped = _RUNTIME_MOD_TOKENS.get(tok.strip().upper())
            if mapped and mapped not in out:
                out.append(mapped)
    return out


def runtime_key(name: str) -> Optional[str]:
    """egui `Key::` variant -> key name (`Num0` -> `0`, `F2` -> `F2`, `Tab` -> `TAB`)."""
    m = re.fullmatch(r"Num([0-9])", name)
    if m:
        return m.group(1)
    return name.upper() if name else None


def norm_registry_shortcut(sc: str) -> Optional[str]:
    parts = [p for p in sc.replace(" ", "").split("+") if p]
    if sc.endswith("++"):
        parts.append("+")
    if len(parts) < 1:
        return None
    return norm_combo(parts[:-1], parts[-1])


def collect_builtin_shortcuts(menu_files: List[Path]) -> Set[Tuple[str, str]]:
    """Collect normalized (shortcut, command id) pairs registered by builtin_shortcuts()."""
    bound: Set[Tuple[str, str]] = set()
    for path in menu_files:
        clean = read_clean(path)
        for function in BUILTIN_SHORTCUTS_START_RE.finditer(clean):
            depth = 1
            end = function.end()
            while end < len(clean) and depth:
                depth += (clean[end] == "{") - (clean[end] == "}")
                end += 1
            body = clean[function.end():end - 1]
            for entry in RUNTIME_SC_RE.finditer(body):
                key = runtime_key(entry.group("key"))
                if key:
                    bound.add((norm_combo(runtime_mods(entry.group("mods")), key), entry.group("cid").lower()))
    return bound


def parse_unbound_exclusion(value: str) -> Tuple[str, str]:
    shortcut, sep, command_id = value.partition(":")
    combo = norm_registry_shortcut(shortcut)
    if not sep or not combo or not command_id.strip():
        raise ValueError(f"invalid unbound shortcut exclusion {value!r}; expected KEY:ID")
    return combo, command_id.strip().lower()


def load_accelerators(path: Path) -> List[Dict[str, str]]:
    root = ET.parse(path).getroot()
    out: List[Dict[str, str]] = []
    for acc in root.iter("Accelerator"):
        kc = acc.find("KeyCombo")
        if kc is None:
            continue
        key = kc.get("VirtualChar") if kc.get("bUseVirtual", "false").lower() == "true" else kc.get("AccelChar")
        if not key:
            key = kc.get("VirtualChar") or kc.get("AccelChar") or ""
        if not key:
            continue
        mods = (kc.get("accKeys") or "").split("+")
        macro = acc.find("./MenuItem/MacroRef")
        macro_id = (macro.get("MenuMacroID") if macro is not None else "") or ""
        label = (acc.get("Name") or acc.get("Label") or "") if acc is not None else ""
        out.append(
            {
                "combo": norm_combo(mods, key),
                "shortcut": "+".join([m for m in mods if m] + [key]),
                "macro": macro_id,
                "command": macro_id,
                "label": label or macro_id,
            }
        )
    return out


def equivalent_commands(macro: str, known: Set[str]) -> List[str]:
    """AIWCAD ids/aliases/UI ids equal to the macro id with its ``ID_``/``MM_`` prefix stripped."""
    base = re.sub(r"^(?:ID_|MM_|ID)", "", macro, flags=re.IGNORECASE).lower().replace("_", "")
    if not base:
        return []
    return sorted(k for k in known if k.replace("_", "").replace(".", "") == base or k.split(".")[-1].replace("_", "") == base)


def audit(
    menu_files: List[Path],
    engine_cmd_dir: Path,
    sysvar_report: Optional[Path] = None,
    accelerator_xml: Optional[Path] = None,
    sample_limit: int = 50,
    audit_unbound_shortcuts: bool = False,
    exclude_unbound_shortcuts: Optional[List[str]] = None,
) -> Dict[str, Any]:
    engine_locs: Dict[str, str] = {}
    alias_to_canonical: Dict[str, str] = {}
    ids, aliases, engine_keys = collect_engine(engine_cmd_dir, engine_locs, alias_to_canonical)
    ui_cmds: Dict[str, Optional[str]] = {}
    ui_locs: Dict[str, str] = {}
    for f in menu_files:
        line_map: Dict[str, int] = {}
        table, _ = collect_ui_table(read_clean(f), line_map)
        ui_cmds.update(table)
        ui_locs.update({k: f"{f.name}:{v}" for k, v in line_map.items()})
    sysvars = load_sysvars(sysvar_report) if sysvar_report else set()

    invocations: List[Dict[str, Any]] = []
    for f in menu_files:
        invocations.extend(extract_invocations(f))

    known_ids = ids | set(ui_cmds)
    resolved: Dict[str, str] = {}
    unresolved: List[Dict[str, Any]] = []
    unique: Dict[str, Dict[str, Any]] = {}
    for inv in invocations:
        raw = inv["id"]
        low = raw.lower()
        if raw.startswith("sysvar:"):
            name = raw.split(":", 1)[1]
            kind = "sysvar" if (not sysvars or name in sysvars) else None
            low = name.lower()
        elif low in known_ids:
            kind = "engine_command" if low in ids else "ui_command"
        elif low in aliases:
            kind = "engine_alias"
        elif raw.upper() in sysvars:
            kind = "sysvar"
        else:
            kind = None
        if low not in unique:
            unique[low] = {"id": low, "kind": kind, "first": f"{inv['file']}:{inv['line']}", "via": inv["via"], "sites": []}
        unique[low]["sites"].append(f"{inv['file']}:{inv['line']}")
        if kind:
            resolved[low] = kind
    for low, u in sorted(unique.items()):
        if u["kind"] is None:
            unresolved.append({"id": low, "file": u["first"].rsplit(":", 1)[0], "line": int(u["first"].rsplit(":", 1)[1]), "via": u["via"], "sites": u["sites"][:5]})

    # Idle placeholder invocations (buttons not yet wired to a real feature).
    noop_invocations = [
        {"file": inv["file"], "line": inv["line"], "command": inv["id"]}
        for inv in invocations
        if inv["id"].lower() in NOOP_IDS
    ]

    total = len(unique)
    res_n = total - len(unresolved)
    kinds: Dict[str, int] = {}
    for k in resolved.values():
        kinds[k] = kinds.get(k, 0) + 1

    # Shortcuts defined by the port.
    ours: Dict[str, List[str]] = {}
    ours_detail: Dict[str, List[Dict[str, str]]] = {}
    sources = [(c, s, "engine", engine_locs.get(c, "")) for c, s in engine_keys.items()]
    sources += [(c, s, "ui", ui_locs.get(c, "")) for c, s in ui_cmds.items() if s]
    seen_pairs: Set[Tuple[str, str]] = set()

    def record(combo: str, cid: str, sc: str, origin: str, loc: str) -> None:
        pair = (combo, cid.lower())
        if pair in seen_pairs:
            return
        seen_pairs.add(pair)
        ours.setdefault(combo, []).append(cid)
        ours_detail.setdefault(combo, []).append({"command": cid, "shortcut": sc, "origin": origin, "source": loc})

    for cid, sc, origin, loc in sources:
        combo = norm_registry_shortcut(sc)
        if combo:
            record(combo, cid, sc, origin, loc)
    shown_shortcuts = [(c, s, "engine", engine_locs.get(c, "")) for c, s in engine_keys.items()]
    shown_shortcuts += [(c, s, "ui", ui_locs.get(c, "")) for c, s in ui_cmds.items() if s]
    # Runtime `(sc(<mods>, Key::X), "cmd_id")` KeyboardShortcut table entries.
    for f in menu_files:
        clean = read_clean(f)
        for m in RUNTIME_SC_RE.finditer(clean):
            mods = runtime_mods(m.group("mods"))
            key = runtime_key(m.group("key"))
            if key is None:
                continue
            combo = norm_combo(mods, key)
            record(combo, m.group("cid"), "+".join(mods + [key]), "runtime", f"{f.name}:{line_of(clean, m.start())}")

    if audit_unbound_shortcuts:
        builtin_pairs = collect_builtin_shortcuts(menu_files)
        exclusions = {parse_unbound_exclusion(item) for item in (exclude_unbound_shortcuts or [])}
        unbound: List[Dict[str, str]] = []
        for cid, shortcut, origin, source in shown_shortcuts:
            combo = norm_registry_shortcut(shortcut)
            if not combo:
                continue
            command = cid.lower()
            satisfied = (combo, command) in builtin_pairs
            if not satisfied and not command.startswith("ui."):
                satisfied = (combo, f"ui.{command}") in builtin_pairs
            if not satisfied and (combo, command) not in exclusions:
                unbound.append({"shortcut": combo, "command_id": command, "source": source or origin})
        unbound.sort(key=lambda item: (item["shortcut"], item["command_id"], item["source"]))
    else:
        unbound = []

    def canonical_base(cmd_id: str) -> str:
        base = (cmd_id[3:] if cmd_id.lower().startswith("ui.") else cmd_id).lower()
        return alias_to_canonical.get(base, base)

    # An engine command and its `ui.` wrapper sharing one combo are ONE logical
    # command bound across two layers, not a real conflict.
    wrapper_pairs: List[Dict[str, Any]] = []
    for combo, ids_ in sorted(ours.items()):
        if len(ids_) > 1 and len({canonical_base(i) for i in ids_}) == 1:
            wrapper_pairs.append(
                {"combo": combo, "canonical": canonical_base(ids_[0]), "commands": sorted(ids_), "entries": ours_detail[combo]}
            )
    wrapper_combos = {w["combo"] for w in wrapper_pairs}
    duplicate_shortcuts = [
        {"shortcut": combo, "commands": sorted({cid.lower() for cid in command_ids})}
        for combo, command_ids in sorted(ours.items())
        if len({canonical_base(cid) for cid in command_ids}) > 1
    ]

    report: Dict[str, Any] = {
        "menu_files": [str(p) for p in menu_files],
        "engine_commands_total": len(ids),
        "engine_aliases_total": len(aliases),
        "ui_commands_total": len(ui_cmds),
        "menu_invocation_sites": len(invocations),
        "menu_commands_total": total,
        "menu_commands_resolved": res_n,
        "menu_commands_unresolved": len(unresolved),
        "menu_command_resolution_pct": round(res_n / total * 100.0, 2) if total else 0.0,
        "resolved_by_kind": dict(sorted(kinds.items())),
        "unresolved_commands": unresolved,
        "noop_invocations_count": len(noop_invocations),
        "noop_invocations": noop_invocations,
        "own_shortcuts_total": sum(len(v) for v in ours.values()),
        "own_shortcut_combos_total": len(ours),
        "own_shortcut_conflicts": {c: v for c, v in sorted(ours.items()) if len(v) > 1 and c not in wrapper_combos},
        "own_shortcut_conflict_details": [
            {"combo": c, "entries": d} for c, d in sorted(ours_detail.items()) if len(d) > 1 and c not in wrapper_combos
        ],
        "own_shortcut_wrapper_pairs": wrapper_pairs,
        "duplicate_shortcuts_count": len(duplicate_shortcuts),
        "duplicate_shortcuts": duplicate_shortcuts,
    }
    if audit_unbound_shortcuts:
        report["unbound_shown_shortcuts_count"] = len(unbound)
        report["unbound_shown_shortcuts"] = unbound
    if accelerator_xml is not None:
        acc = load_accelerators(accelerator_xml)
        matched = [a for a in acc if a["combo"] in ours]
        missing = [a for a in acc if a["combo"] not in ours]
        report.update(
            {
                "accelerators_total": len(acc),
                "accelerators_matched": len(matched),
                "accelerator_match_pct": round(len(matched) / len(acc) * 100.0, 2) if acc else 0.0,
                "missing_accelerators_sample": missing[:sample_limit],
                "missing_accelerators": [
                    dict(
                        a,
                        aiwcad_equivalents=equivalent_commands(a["macro"], known_ids | aliases),
                        has_aiwcad_equivalent=bool(equivalent_commands(a["macro"], known_ids | aliases)),
                    )
                    for a in missing
                ],
                "matched_accelerators_sample": [dict(a, ours=ours[a["combo"]]) for a in matched[:sample_limit]],
            }
        )
    return report


def to_markdown(r: Dict[str, Any]) -> str:
    lines = [
        "# Menu / Shortcut Parity Audit",
        "",
        f"- Menu commands: {r['menu_commands_resolved']}/{r['menu_commands_total']} resolved ({r['menu_command_resolution_pct']}%)",
        f"- Invocation sites: {r['menu_invocation_sites']}; engine commands: {r['engine_commands_total']}; UI commands: {r['ui_commands_total']}",
        f"- Resolved by kind: {r['resolved_by_kind']}",
    ]
    duplicates = r.get("duplicate_shortcuts", [])
    lines.append(f"- Duplicate shortcuts: {r.get('duplicate_shortcuts_count', len(duplicates))}")
    for duplicate in duplicates:
        commands = ", ".join(f"`{command}`" for command in duplicate["commands"])
        lines.append(f"  - `{duplicate['shortcut']}`: {commands}")
    if r.get("noop_invocations_count", 0) > 0:
        locs = [f"{n['file']}:{n['line']}" for n in r["noop_invocations"]]
        shown = ", ".join(locs[:10]) + (f", ... +{len(locs) - 10} more" if len(locs) > 10 else "")
        lines.append(f"- No-op placeholder invocations: {r['noop_invocations_count']} ({shown})")
    if "accelerators_total" in r:
        lines.append(f"- Accelerators: {r['accelerators_matched']}/{r['accelerators_total']} matched ({r['accelerator_match_pct']}%)")
    lines += ["", "## Unresolved (dead) menu commands", ""]
    if r["unresolved_commands"]:
        lines += ["| id | file:line | via |", "|---|---|---|"]
        lines += [f"| `{u['id']}` | {u['file']}:{u['line']} | {u['via']} |" for u in r["unresolved_commands"]]
    else:
        lines.append("None.")
    if "missing_accelerators" in r:
        lines += ["", "## Missing Reference Accelerators", ""]
        if r["missing_accelerators"]:
            lines += ["| shortcut | macro/command | label | AIWCAD equivalent exists |", "|---|---|---|---|"]
            for a in r["missing_accelerators"]:
                eq = ", ".join(f"`{e}`" for e in a["aiwcad_equivalents"]) if a["has_aiwcad_equivalent"] else "no"
                lines.append(f"| `{a['shortcut']}` | {a['command']} | {a['label']} | {eq} |")
        else:
            lines.append("None.")
    lines += ["", "## Own Shortcut Conflicts", ""]
    if r["own_shortcut_conflict_details"]:
        lines += ["| shortcut | command A | command B | source A | source B |", "|---|---|---|---|---|"]
        for c in r["own_shortcut_conflict_details"]:
            e = c["entries"]
            for i in range(len(e)):
                for j in range(i + 1, len(e)):
                    lines.append(
                        f"| `{c['combo']}` | `{e[i]['command']}` | `{e[j]['command']}` | {e[i]['source'] or e[i]['origin']} | {e[j]['source'] or e[j]['origin']} |"
                    )
    else:
        lines.append("None.")
    if r.get("own_shortcut_wrapper_pairs"):
        lines += ["", "## Info: Engine / UI Wrapper Pairs (not conflicts)", "",
                  "| shortcut | canonical command | bound as |", "|---|---|---|"]
        for w in r["own_shortcut_wrapper_pairs"]:
            lines.append(f"| `{w['combo']}` | `{w['canonical']}` | {' / '.join(f'`{c}`' for c in w['commands'])} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic Menu / Context-Menu / Shortcut Parity Auditor.")
    p.add_argument("--menu-files", nargs="+", required=True, help="Rust menu / context-menu / shortcut-menu / QAT files.")
    p.add_argument("--engine-cmd-dir", required=True, help="Directory (or file) of engine command modules.")
    p.add_argument("--sysvar-report", default="", help="Optional sysvar audit JSON report.")
    p.add_argument("--accelerator-xml", default="", help="Optional reference AcceleratorRoot.cui XML.")
    p.add_argument("--output-json", required=True)
    p.add_argument("--output-md", "--markdown", dest="output_md", default=None, metavar="PATH",
                   help="Optional Markdown summary path (resolved/unresolved commands, shortcut conflicts, no-op placeholders).")
    p.add_argument("--sample-limit", type=int, default=50)
    p.add_argument("--fail-on-unresolved", action="store_true", help="Exit 1 when any menu command is unresolved.")
    p.add_argument("--audit-unbound-shortcuts", action="store_true", help="Report shown shortcuts not registered in builtin_shortcuts().")
    p.add_argument("--fail-on-unbound-shortcuts", action="store_true", help="Exit 1 when a shown shortcut is not registered in builtin_shortcuts().")
    p.add_argument("--exclude-unbound-shortcut", action="append", default=[], metavar="KEY:ID",
                   help="Exclude an externally handled shown shortcut; may be repeated.")
    a = p.parse_args(argv)

    menu_files = [Path(x) for x in a.menu_files]
    for f in menu_files:
        if not f.is_file():
            print(f"error: menu file not found: {f}", file=sys.stderr)
            return 2
    cmd_dir = Path(a.engine_cmd_dir)
    if not cmd_dir.exists():
        print(f"error: engine command path not found: {cmd_dir}", file=sys.stderr)
        return 2
    sv = Path(a.sysvar_report) if a.sysvar_report else None
    ax = Path(a.accelerator_xml) if a.accelerator_xml else None
    for extra in (sv, ax):
        if extra is not None and not extra.is_file():
            print(f"error: file not found: {extra}", file=sys.stderr)
            return 2
    try:
        report = audit(menu_files, cmd_dir, sv, ax, a.sample_limit,
                       a.audit_unbound_shortcuts or a.fail_on_unbound_shortcuts,
                       a.exclude_unbound_shortcut)
    except (ValueError, ET.ParseError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(a.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if a.output_md:
        md = Path(a.output_md)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(to_markdown(report), encoding="utf-8")
    print(to_markdown(report))
    return 1 if ((a.fail_on_unresolved and report["menu_commands_unresolved"])
                 or (a.fail_on_unbound_shortcuts and report.get("unbound_shown_shortcuts_count", 0) > 0)) else 0


if __name__ == "__main__":
    sys.exit(main())
