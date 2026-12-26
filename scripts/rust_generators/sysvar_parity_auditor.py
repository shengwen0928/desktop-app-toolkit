#!/usr/bin/env python3
"""Generic System-Variable / Config-Setting Parity Auditor.

100% portable (zero hardcoded paths). Works for any desktop-app port (CAD
system variables, editor preferences, engine config keys) to track how many
target-application variables are actually implemented in the engine and wired
into UI options dialogs.

Features:
- Scans ``--source-dir`` (comment-stripped, ``#[cfg(test)]`` excluded by
  default) for implemented variable names in table/array/match definitions.
- Optional ``--catalog`` (JSON list/object or Rust ``name: "..."`` catalog) to
  compute exact coverage percentage and missing variable list.
- Optional ``--options-dir`` to cross-reference which variables are wired in
  UI options dialogs.
- Optional ``--baseline`` JSON report for delta tracking (strict validation:
  exit code 2 on missing, malformed, non-object, or boolean-typed baselines).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

CATALOG_RUST_NAME_RE = re.compile(r'\bname\s*:\s*"([^"]+)"')
TABLE_OR_MATCH_STR_RE = re.compile(
    r'(?:\(\s*"(?P<tuple>[A-Z0-9*_][A-Z0-9_-]{1,})"\s*,|'
    r'"(?P<match>[A-Z0-9*_][A-Z0-9_-]{1,})"\s*(?:\||=>)|'
    r'^\s*"(?P<array>[A-Z0-9*_][A-Z0-9_-]{1,})"\s*,?\s*$)',
    re.MULTILINE,
)
STRICT_TABLE_BLOCK_RE = re.compile(
    # Named tables, plus any `[pub[(..)]] const <X>VAR[S]<Y>: &[&str | (&str, ..)] = &[ ... ];` (e.g. `pub const DIMVARS`).
    r"(?:const\s+(?:SESSION_VARS|HEADER|SETTINGS|DOLLAR_VARS|READ_ONLY)\s*:[^=]+=\s*&\[|"
    r"(?:pub(?:\([^)]*\))?\s+)?const\s+[A-Z0-9_]*VARS?[A-Z0-9_]*\s*:\s*&\s*\[[^=;]+=\s*&\[)"
    r"(?P<body>.*?)\]\s*;",
    re.DOTALL,
)
STRICT_TABLE_ENTRY_RE = re.compile(
    r'(?:\(\s*"(?P<tuple>[A-Z0-9*_][A-Z0-9_-]{1,})"\s*,|^\s*"(?P<array>[A-Z0-9*_][A-Z0-9_-]{1,})"\s*,?\s*$)',
    re.MULTILINE,
)
# Strict-mode extras: a whole match arm `"A" | "B" | "C" =>` (optionally `if guard`) that starts a line,
# and typed header accessors (`h.i64("X", d)`, `header.set_f64("X", v)`, `x.header.get("X")`).
STRICT_ARM_RE = re.compile(
    r'^[ \t]*(?P<chain>"[A-Z0-9*_][A-Z0-9_-]{1,}"(?:\s*\|\s*"[A-Z0-9*_][A-Z0-9_-]{1,}")*)\s*(?:if\b[^\n=]*)?=>',
    re.MULTILINE,
)
STRICT_ARM_LIT_RE = re.compile(r'"([A-Z0-9*_][A-Z0-9_-]{1,})"')
STRICT_HEADER_ACCESS_RE = re.compile(
    r'(?:\.(?:set_)?(?:f64|i64|str|point)\s*\(\s*"(?P<typed>[A-Z0-9*_][A-Z0-9_-]{1,})"'
    r'|\bheader\s*\.\s*(?:get|set)\s*\(\s*"(?P<hdr>[A-Z0-9*_][A-Z0-9_-]{1,})")'
)
OPTIONS_SYSVAR_CALL_RE = re.compile(
    r'(?:setvar[^;\n]*?"name"\s*:\s*"(?P<setvar>[A-Z0-9*_][A-Z0-9_-]{1,})"|'
    r'pending_set\s*\(\s*"(?P<pending>[A-Z0-9*_][A-Z0-9_-]{1,})"|'
    r'header\.(?:i64|f64|str|get)\s*\(\s*"(?P<header>[A-Z0-9*_][A-Z0-9_-]{1,})"|'
    r'getvar\s*\([^;\n]*?"(?P<getvar>[A-Z0-9*_][A-Z0-9_-]{1,})")'
)
# Match ONLY `#[cfg(test)]` or `#[cfg(all(..., test, ...))]` (never `not(test)` or `any(test, ...)`).
CFG_TEST_RE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*(?:test\s*|all\s*\((?:[^()]|\([^()]*\))*\btest\b(?:[^()]|\([^()]*\))*\)\s*)\)\s*\]"
)


def _try_consume_raw_string(text: str, i: int) -> Optional[int]:
    """If a Rust raw string (r\"...\", r#\"...\"#, br#\"...\"#) starts at i, return end index."""
    n = len(text)
    j = i
    if text[j] == "b" and j + 1 < n and text[j + 1] == "r":
        j += 2
    elif text[j] == "r":
        j += 1
    else:
        return None
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j >= n or text[j] != '"':
        return None
    j += 1
    end_delim = '"' + ("#" * hashes)
    end_pos = text.find(end_delim, j)
    if end_pos == -1:
        return n
    return end_pos + len(end_delim)


def _try_consume_char_literal(text: str, i: int) -> Optional[int]:
    """If a Rust char literal ('a', '\\'', '\"', '\\x7f', '\\u{...}') starts at i, return end index.
    Does not consume lifetimes like 'a or 'static.
    """
    n = len(text)
    if i >= n or text[i] != "'":
        return None
    if i + 2 < n and text[i + 1] == "\\":
        j = i + 2
        if j < n and text[j] == "u" and j + 1 < n and text[j + 1] == "{":
            close_b = text.find("}", j + 2)
            if close_b != -1 and close_b + 1 < n and text[close_b + 1] == "'":
                return close_b + 2
        elif j < n:
            # Handle \', \", \\, \n, \xNN
            end_q = text.find("'", j + 1)
            if end_q != -1 and end_q - i <= 6 and "\n" not in text[i:end_q]:
                return end_q + 1
        return None
    if i + 2 < n and text[i + 1] != "'" and text[i + 1] != "\n" and text[i + 2] == "'":
        return i + 3
    return None


def strip_rust_comments(text: str) -> str:
    """Strip // and nested /* ... */ comments while preserving regular strings, raw strings,
    char literals, and lifetimes.
    """
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # Raw strings r"...", r#"..."#, br#"..."#
        if ch in ("r", "b"):
            raw_end = _try_consume_raw_string(text, i)
            if raw_end is not None:
                out.append(text[i:raw_end])
                i = raw_end
                continue
        # Char literals (not lifetimes)
        if ch == "'":
            char_end = _try_consume_char_literal(text, i)
            if char_end is not None:
                out.append(text[i:char_end])
                i = char_end
                continue
            out.append(ch)
            i += 1
            continue
        # Regular string literals
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                i += 1
            continue
        # Line comments
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Nested block comments
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                c = text[i]
                c2 = text[i + 1] if i + 1 < n else ""
                if c == "/" and c2 == "*":
                    depth += 1
                    i += 2
                elif c == "*" and c2 == "/":
                    depth -= 1
                    i += 2
                else:
                    if c == "\n":
                        out.append("\n")
                    i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_pure_test_cfg(attr_text: str) -> bool:
    """Return True only for `#[cfg(test)]` or `#[cfg(all(..., test, ...))]` without `not(` or `any(`."""
    if not CFG_TEST_RE.fullmatch(attr_text.strip()):
        return False
    inner = attr_text.split("(", 1)[1].rsplit(")", 1)[0]
    if re.search(r"\b(?:not|any)\s*\(", inner):
        return False
    return True


def strip_cfg_test_blocks(text: str) -> str:
    """Single-pass character scanner that removes `#[cfg(test)]` / `#[cfg(all(test, ...))]` items.

    Properly skips multi-line strings, raw strings, char literals, and tracks `()`/`[]` depth so
    semicolons inside array types like `[u8; 3]` in multi-line signatures do not terminate early.
    """
    out: List[str] = []
    i = 0
    n = len(text)

    def advance_literal(pos: int) -> Optional[int]:
        ch = text[pos]
        if ch in ("r", "b"):
            raw_end = _try_consume_raw_string(text, pos)
            if raw_end is not None:
                return raw_end
        if ch == "'":
            char_end = _try_consume_char_literal(text, pos)
            if char_end is not None:
                return char_end
        if ch == '"':
            j = pos + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == '"':
                    return j + 1
                j += 1
            return n
        return None

    while i < n:
        lit_end = advance_literal(i)
        if lit_end is not None:
            out.append(text[i:lit_end])
            i = lit_end
            continue

        if text[i] == "#":
            m = CFG_TEST_RE.match(text, i)
            if m and _is_pure_test_cfg(m.group(0)):
                # Preserve newlines for accurate line structure, then skip the attached item.
                out.append("\n" * m.group(0).count("\n"))
                j = m.end()
                brace_depth = 0
                paren_depth = 0
                bracket_depth = 0
                seen_brace = False
                while j < n:
                    le = advance_literal(j)
                    if le is not None:
                        out.append("\n" * text[j:le].count("\n"))
                        j = le
                        continue
                    c = text[j]
                    if c == "\n":
                        out.append("\n")
                    if c == "(":
                        paren_depth += 1
                    elif c == ")":
                        paren_depth = max(0, paren_depth - 1)
                    elif c == "[":
                        bracket_depth += 1
                    elif c == "]":
                        bracket_depth = max(0, bracket_depth - 1)
                    elif c == "{":
                        brace_depth += 1
                        seen_brace = True
                    elif c == "}":
                        brace_depth -= 1
                        if seen_brace and brace_depth <= 0:
                            j += 1
                            break
                    elif c == ";" and not seen_brace and paren_depth == 0 and bracket_depth == 0:
                        j += 1
                        break
                    j += 1
                i = j
                continue

        out.append(text[i])
        i += 1
    return "".join(out)


def load_catalog(catalog_path: Path) -> List[str]:
    """Load target-app variable names from a JSON file or Rust catalog file."""
    text = catalog_path.read_text(encoding="utf-8", errors="replace")
    names: Set[str] = set()
    if catalog_path.suffix.lower() == ".json":
        data = json.loads(text)
        items: Any = data
        if isinstance(data, dict):
            for key in ("variables", "sysvars", "entries", "items"):
                if isinstance(data.get(key), list):
                    items = data[key]
                    break
        if not isinstance(items, list):
            raise ValueError("JSON catalog must be a list or an object with a variables/sysvars/entries list")
        for item in items:
            if isinstance(item, str) and item.strip():
                names.add(item.strip().upper())
            elif isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip():
                names.add(item["name"].strip().upper())
    else:
        clean = strip_cfg_test_blocks(strip_rust_comments(text))
        for m in CATALOG_RUST_NAME_RE.finditer(clean):
            val = m.group(1).strip()
            if val:
                names.add(val.upper())
    if not names:
        raise ValueError(f"Catalog file yielded 0 variable names: {catalog_path}")
    return sorted(names)


_META_FIELDS: Tuple[str, ...] = ("data_type", "storage", "default_value")
_RUST_STR = r'"((?:[^"\\]|\\.)*)"'
CATALOG_RUST_ENTRY_RE = re.compile(
    r'\bname\s*:\s*' + _RUST_STR
    + r''.join(rf'(?:\s*,\s*{f}\s*:\s*{_RUST_STR})?' for f in _META_FIELDS)
)


def _unescape_rust_str(val: str) -> str:
    return val.replace("\\\\", "\x00").replace('\\"', '"').replace("\x00", "\\")


def load_catalog_metadata(catalog_path: Path) -> Dict[str, Dict[str, str]]:
    """Best-effort ``{NAME: {data_type, storage, default_value}}`` from a catalog (JSON or Rust)."""
    text = catalog_path.read_text(encoding="utf-8", errors="replace")
    meta: Dict[str, Dict[str, str]] = {}
    if catalog_path.suffix.lower() == ".json":
        data = json.loads(text)
        items: Any = data
        if isinstance(data, dict):
            for key in ("variables", "sysvars", "entries", "items"):
                if isinstance(data.get(key), list):
                    items = data[key]
                    break
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip():
                    meta[item["name"].strip().upper()] = {
                        f: str(item.get(f, "")) for f in _META_FIELDS
                    }
        return meta
    clean = strip_cfg_test_blocks(strip_rust_comments(text))
    for m in CATALOG_RUST_ENTRY_RE.finditer(clean):
        name = m.group(1).strip()
        if name:
            meta[name.upper()] = {
                f: _unescape_rust_str(m.group(i + 2) or "") for i, f in enumerate(_META_FIELDS)
            }
    return meta


def iter_source_files(root: Path, extensions: Set[str], exclude_dirs: Set[str]) -> List[Path]:
    if root.is_file():
        return [root]
    files: List[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix.lower() not in extensions:
            continue
        rel_parts = set(p.relative_to(root).parts[:-1])
        if rel_parts & exclude_dirs:
            continue
        files.append(p)
    return files


def scan_implemented_vars(
    source_paths: List[Path],
    extensions: Set[str],
    exclude_dirs: Set[str],
    include_tests: bool = False,
    var_regex: Optional[re.Pattern[str]] = None,
    strict_tables: bool = False,
) -> Tuple[Set[str], Dict[str, List[str]]]:
    """Scan one or more source files/directories for implemented variable definitions."""
    found: Set[str] = set()
    by_file: Dict[str, List[str]] = {}
    for source_dir in source_paths:
        for f in iter_source_files(source_dir, extensions, exclude_dirs):
            raw = f.read_text(encoding="utf-8", errors="replace")
            clean = strip_rust_comments(raw)
            if not include_tests:
                clean = strip_cfg_test_blocks(clean)
            file_vars: Set[str] = set()
            if var_regex is not None:
                for m in var_regex.finditer(clean):
                    g = m.group(1) if m.lastindex else m.group(0)
                    if g:
                        file_vars.add(g.upper())
            elif strict_tables:
                for bm in STRICT_TABLE_BLOCK_RE.finditer(clean):
                    for m in STRICT_TABLE_ENTRY_RE.finditer(bm.group("body")):
                        val = m.group("tuple") or m.group("array")
                        if val:
                            file_vars.add(val.upper())
                for am in STRICT_ARM_RE.finditer(clean):
                    file_vars.update(v.upper() for v in STRICT_ARM_LIT_RE.findall(am.group("chain")))
                for hm in STRICT_HEADER_ACCESS_RE.finditer(clean):
                    val = hm.group("typed") or hm.group("hdr")
                    if val:
                        file_vars.add(val.upper())
            else:
                for m in TABLE_OR_MATCH_STR_RE.finditer(clean):
                    val = m.group("tuple") or m.group("match") or m.group("array")
                    if val:
                        file_vars.add(val.upper())
            if file_vars:
                rel = f.name if source_dir.is_file() else f.relative_to(source_dir).as_posix()
                by_file[rel] = sorted(file_vars)
                found.update(file_vars)
    if strict_tables and not found:
        raise ValueError("No sysvar definition tables matched under --strict-tables")
    return found, by_file


def scan_options_references(
    options_dir: Path,
    known_vars: Set[str],
    extensions: Set[str],
    exclude_dirs: Set[str],
    include_tests: bool = False,
) -> List[str]:
    """Find which known variables are wired in UI options via setvar/pending_set/header/getvar calls
    (case-sensitive uppercase match so UI display labels like \"Grips\" are never counted).
    """
    referenced: Set[str] = set()
    for f in iter_source_files(options_dir, extensions, exclude_dirs):
        raw = f.read_text(encoding="utf-8", errors="replace")
        clean = strip_rust_comments(raw)
        if not include_tests:
            clean = strip_cfg_test_blocks(clean)
        for m in OPTIONS_SYSVAR_CALL_RE.finditer(clean):
            lit = m.group("setvar") or m.group("pending") or m.group("header") or m.group("getvar")
            if lit and lit in known_vars:
                referenced.add(lit)
    return sorted(referenced)


def load_baseline(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"Baseline file does not exist: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed baseline JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Baseline JSON must be an object")
    for field in ("implemented_count", "implemented_in_catalog_count", "options_wired_count", "behavior_candidate_count"):
        if field in data:
            v = data[field]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f"Baseline field '{field}' must be a non-negative integer, got {v!r}")
    if "implemented_count" not in data and "implemented_in_catalog_count" not in data:
        raise ValueError("Baseline JSON must contain 'implemented_count' or 'implemented_in_catalog_count'")
    return data


DEFAULT_BEHAVIOR_EXCLUDE_PATTERNS: Tuple[str, ...] = (
    "settings.rs",
    "sysvars.rs",
    "sysvars/table.rs",
    "sysvars/catalog.rs",
    "cmd/options.rs",
    "options/acad.rs",
    "options/acad_tabs.rs",
)


def _matches_exclude_pattern(rel_posix: str, patterns: Set[str]) -> bool:
    rel_l = rel_posix.lower()
    for pat in patterns:
        p = pat.replace("\\", "/").strip().lower()
        if not p:
            continue
        if "/" in p:
            if rel_l == p or rel_l.endswith("/" + p):
                return True
        else:
            if rel_l == p or rel_l.endswith("/" + p):
                return True
    return False


def scan_behavior_consumers(
    behavior_dirs: List[Path],
    implemented_vars: Set[str],
    extensions: Set[str],
    exclude_dirs: Set[str],
    exclude_patterns: Set[str],
    include_tests: bool,
) -> List[str]:
    """Scan non-definition source files to detect candidate runtime consumers of implemented vars.

    This is a conservative static upper bound (excludes obvious `setvar` write literals and requires
    an explicit `settings.` receiver for field/helper access; no substring matching).
    """
    if not implemented_vars or not behavior_dirs:
        return []
    lower_to_var = {v.lower(): v for v in implemented_vars}
    helper_to_var: Dict[str, str] = {}
    for low, var in lower_to_var.items():
        for prefix in ("exceeds_", "get_", "is_"):
            helper_to_var[prefix + low] = var
    upper_lit_re = re.compile(r'"([A-Z0-9_-]{2,40})"')
    settings_ref_re = re.compile(r"\bsettings\.([a-z][a-z0-9_]{1,48})\b")
    setvar_prefix_re = re.compile(r'(?:"name"\s*:\s*|set_(?:i64|f64|str|var)\s*\(\s*)$')
    found: Set[str] = set()
    for root in behavior_dirs:
        for fpath in iter_source_files(root, extensions, exclude_dirs):
            rel_posix = fpath.name if root.is_file() else fpath.relative_to(root).as_posix()
            if _matches_exclude_pattern(rel_posix, exclude_patterns):
                continue
            raw = fpath.read_text(encoding="utf-8", errors="replace")
            clean = strip_rust_comments(raw)
            if not include_tests:
                clean = strip_cfg_test_blocks(clean)
            for m in upper_lit_re.finditer(clean):
                name = m.group(1)
                if name in implemented_vars:
                    ctx_before = clean[max(0, m.start() - 40) : m.start()]
                    if setvar_prefix_re.search(ctx_before):
                        continue
                    found.add(name)
            for m in settings_ref_re.finditer(clean):
                ident = m.group(1)
                compact = ident.replace("_", "")
                if ident in lower_to_var:
                    found.add(lower_to_var[ident])
                elif compact in lower_to_var:
                    found.add(lower_to_var[compact])
                elif ident in helper_to_var:
                    found.add(helper_to_var[ident])
    return sorted(found)


_SYSVAR_DOMAIN_PREFIXES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("dimension", ("DIM", "ANNO", "CANNOSCALE", "MSLTSCALE", "PSLTSCALE")),
    ("3d_render_surface", ("3D", "SURF", "MESH", "SOLID", "RENDER", "LIGHT", "SUN", "SKY", "SHADOW", "VS", "FACET", "ISOLINES", "DISPSILH", "CAM")),
    ("selection_grips", ("GRIP", "PICK", "SELECT", "PREVIEW", "HIGHLIGHT", "PROP", "QP", "ROLLOVER", "GROUP")),
    ("drafting_snap_grid", ("SNAP", "GRID", "OSNAP", "AUTOSNAP", "POLAR", "ORTHO", "DYN", "APERTURE", "APBOX", "TRACK")),
    ("view_layout_plot", ("VIEW", "VP", "LAYOUT", "PLOT", "PAGE", "PUBLISH", "PAPER", "TILE", "ZOOM", "UCS", "NAV")),
    ("blocks_xref_att", ("BLOCK", "BEDIT", "BACTION", "BPARAM", "XREF", "XLOAD", "XEDIT", "XCLIP", "ATT", "INS")),
    ("text_table_hatch", ("TEXT", "MTEXT", "MLEADER", "TABLE", "FIELD", "HATCH", "HP", "FONT", "STYLE")),
    ("file_save_system", ("SAVE", "ISAVE", "FILE", "LOG", "BACKUP", "THUMB", "DWG", "DXF", "PROXY", "TRUST", "SECURE", "INPUTSEARCH", "CMD", "TOOLTIP", "SHORTCUT", "DBLCLK")),
)


def classify_missing_sysvar(name: str) -> str:
    """Classify a missing sysvar into an engineering domain by explicit prefix."""
    u = name.strip().upper()
    for dom, prefixes in _SYSVAR_DOMAIN_PREFIXES:
        if u.startswith(prefixes):
            return dom
    return "unclassified"


def build_missing_action_plan(missing: List[str]) -> Dict[str, Any]:
    buckets: Dict[str, List[str]] = {}
    for var in missing:
        buckets.setdefault(classify_missing_sysvar(var), []).append(var)
    plan: Dict[str, Any] = {}
    for dom in sorted(buckets, key=lambda k: (-len(buckets[k]), k)):
        items = sorted(buckets[dom])
        plan[dom] = {
            "count": len(items),
            "sample_vars": items[:20],
        }
    return plan


_STORAGE_PRIORITY = {"drawing": 0, "registry": 1, "not saved": 3}
_TYPE_PRIORITY = {"integer": 0, "switch": 0, "real": 1, "string": 2}


def build_top_missing_by_domain(
    missing: List[str],
    meta: Dict[str, Dict[str, str]],
    limit: int = 15,
) -> Dict[str, List[Dict[str, str]]]:
    """Per domain, the ``limit`` most actionable missing sysvars.

    Ranking: persisted storage (Drawing, Registry) before session-only, simple scalar types before
    strings, then alphabetical, so the next implementation batch is deterministic.
    """
    buckets: Dict[str, List[str]] = {}
    for var in missing:
        buckets.setdefault(classify_missing_sysvar(var), []).append(var)

    def rank(var: str) -> Tuple[int, int, str]:
        m = meta.get(var, {})
        return (
            _STORAGE_PRIORITY.get(m.get("storage", "").strip().lower(), 2),
            _TYPE_PRIORITY.get(m.get("data_type", "").strip().lower(), 3),
            var,
        )

    out: Dict[str, List[Dict[str, str]]] = {}
    for dom in sorted(buckets, key=lambda k: (-len(buckets[k]), k)):
        out[dom] = [
            {
                "name": v,
                "data_type": meta.get(v, {}).get("data_type", ""),
                "storage": meta.get(v, {}).get("storage", ""),
                "default_value": meta.get(v, {}).get("default_value", ""),
            }
            for v in sorted(buckets[dom], key=rank)[:limit]
        ]
    return out


def _meta_or_unknown(meta: Dict[str, Dict[str, str]], var: str, field: str) -> str:
    return (meta.get(var, {}).get(field, "") or "").strip() or "unknown"


def _count_desc(values: List[str]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for v in values:
        counts[v] = counts.get(v, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def build_missing_metadata_breakdown(
    missing: List[str],
    meta: Dict[str, Dict[str, str]],
    drawing_limit: int = 30,
) -> Dict[str, Any]:
    """Group missing catalog vars by storage / data_type (``unknown`` when the catalog lacks them)."""
    drawing = [v for v in sorted(missing) if _meta_or_unknown(meta, v, "storage").lower() == "drawing"]
    return {
        "missing_by_storage": _count_desc([_meta_or_unknown(meta, v, "storage") for v in missing]),
        "missing_by_data_type": _count_desc([_meta_or_unknown(meta, v, "data_type") for v in missing]),
        "next_missing_drawing_vars": [
            {
                "name": v,
                "data_type": _meta_or_unknown(meta, v, "data_type"),
                "default_value": meta.get(v, {}).get("default_value", ""),
            }
            for v in drawing[:drawing_limit]
        ],
    }


def audit(
    source_paths: List[Path],
    catalog_path: Optional[Path] = None,
    options_dir: Optional[Path] = None,
    exclude_dirs: Optional[List[str]] = None,
    include_tests: bool = False,
    var_regex_str: str = "",
    baseline_path: Optional[Path] = None,
    sample_missing_limit: int = 50,
    strict_tables: bool = False,
    behavior_scan_dirs: Optional[List[Path]] = None,
    behavior_exclude_files: Optional[List[str]] = None,
    no_default_behavior_excludes: bool = False,
    emit_action_plan: bool = False,
) -> Dict[str, Any]:
    exts = {".rs"}
    excludes = set(exclude_dirs or [])
    var_re = re.compile(var_regex_str) if var_regex_str else None

    implemented, by_file = scan_implemented_vars(
        source_paths=source_paths,
        extensions=exts,
        exclude_dirs=excludes,
        include_tests=include_tests,
        var_regex=var_re,
        strict_tables=strict_tables,
    )

    catalog: List[str] = []
    catalog_set: Set[str] = set()
    if catalog_path is not None:
        catalog = load_catalog(catalog_path)
        catalog_set = set(catalog)

    # Wildcard catalog entries (e.g. "*_TOOLPALETTEPATH" = profile-prefixed registry keys)
    # are matched against implemented vars by fnmatch or by suffix after stripping leading '*'.
    wildcard_matched: Dict[str, List[str]] = {}
    for cat in sorted(c for c in catalog_set if "*" in c):
        cat_upper = cat.upper()
        suffix = cat_upper.lstrip("*")
        hits = sorted(
            v for v in implemented
            if fnmatch.fnmatchcase(v.upper(), cat_upper)
            or (suffix and not suffix.strip("_") == "" and v.upper().endswith(suffix.lstrip("_")))
        )
        if hits:
            wildcard_matched[cat] = hits
    wildcard_hit_vars = {v for hits in wildcard_matched.values() for v in hits}

    in_catalog = sorted((implemented & catalog_set) | set(wildcard_matched)) if catalog_set else []
    missing = sorted(catalog_set - implemented - set(wildcard_matched)) if catalog_set else []
    extra = sorted(implemented - catalog_set - wildcard_hit_vars) if catalog_set else []
    coverage_pct = round((len(in_catalog) / len(catalog_set)) * 100.0, 2) if catalog_set else 0.0

    universe = catalog_set | implemented
    options_wired: List[str] = []
    if options_dir is not None:
        options_wired = scan_options_references(
            options_dir=options_dir,
            known_vars=universe,
            extensions=exts,
            exclude_dirs=excludes,
            include_tests=include_tests,
        )

    report: Dict[str, Any] = {
        "source_paths": [str(p) for p in source_paths],
        "implemented_count": len(implemented),
        "files_scanned_with_vars": len(by_file),
        "catalog_count": len(catalog_set),
        "implemented_in_catalog_count": len(in_catalog),
        "missing_from_engine_count": len(missing),
        "coverage_pct": coverage_pct,
        "options_wired_count": len(options_wired),
        "options_wired_vars": options_wired,
        "implemented_in_catalog": in_catalog,
        "wildcard_matched_vars": wildcard_matched,
        "missing_sample": missing[:sample_missing_limit],
        "extra_engine_vars_count": len(extra),
    }
    if catalog_path is not None:
        report.update(build_missing_metadata_breakdown(missing, load_catalog_metadata(catalog_path)))
    if emit_action_plan and missing:
        report["missing_by_domain"] = build_missing_action_plan(missing)
        report["top_missing_by_domain"] = build_top_missing_by_domain(
            missing, load_catalog_metadata(catalog_path) if catalog_path is not None else {}
        )

    if behavior_scan_dirs:
        excl_patterns: Set[str] = set() if no_default_behavior_excludes else set(DEFAULT_BEHAVIOR_EXCLUDE_PATTERNS)
        if behavior_exclude_files:
            excl_patterns.update(behavior_exclude_files)
        behavior_candidates = scan_behavior_consumers(
            behavior_dirs=behavior_scan_dirs,
            implemented_vars=implemented,
            extensions=exts,
            exclude_dirs=excludes,
            exclude_patterns=excl_patterns,
            include_tests=include_tests,
        )
        candidate_set = set(behavior_candidates)
        no_consumer = sorted(implemented - candidate_set)
        report["behavior_candidate_count"] = len(behavior_candidates)
        report["no_consumer_detected_count"] = len(no_consumer)
        report["behavior_candidate_pct"] = round((len(behavior_candidates) / len(implemented)) * 100.0, 2) if implemented else 0.0
        report["behavior_candidate_vars"] = behavior_candidates
        report["no_consumer_detected_vars"] = no_consumer

    if baseline_path is not None:
        base = load_baseline(baseline_path)
        delta: Dict[str, Any] = {}
        regressions: List[str] = []
        if "implemented_count" in base:
            d_impl = report["implemented_count"] - base["implemented_count"]
            delta["delta_implemented"] = d_impl
            if d_impl < 0:
                regressions.append(f"implemented_count dropped from {base['implemented_count']} to {report['implemented_count']}")
        if "implemented_in_catalog_count" in base and "implemented_in_catalog_count" in report:
            d_cat = report["implemented_in_catalog_count"] - base["implemented_in_catalog_count"]
            delta["delta_implemented_in_catalog"] = d_cat
            if d_cat < 0:
                regressions.append(f"implemented_in_catalog_count dropped from {base['implemented_in_catalog_count']} to {report['implemented_in_catalog_count']}")
        if "options_wired_count" in base and "options_wired_count" in report:
            d_opt = report["options_wired_count"] - base["options_wired_count"]
            delta["delta_options_wired"] = d_opt
            if d_opt < 0:
                regressions.append(f"options_wired_count dropped from {base['options_wired_count']} to {report['options_wired_count']}")
        if "behavior_candidate_count" in base:
            if "behavior_candidate_count" in report:
                d_beh = report["behavior_candidate_count"] - base["behavior_candidate_count"]
                delta["delta_behavior_candidates"] = d_beh
                if d_beh < 0:
                    regressions.append(f"behavior_candidate_count dropped from {base['behavior_candidate_count']} to {report['behavior_candidate_count']}")
            else:
                delta["behavior_comparison_skipped"] = True
        report["baseline_delta"] = delta
        if regressions:
            report["regressions"] = regressions

    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generic System-Variable / Config-Setting Parity Auditor.")
    parser.add_argument("--source-dir", nargs="+", required=True, help="One or more engine source directories or files to scan.")
    parser.add_argument("--catalog", default="", help="Optional target-app variable catalog (.json or .rs).")
    parser.add_argument("--options-dir", default="", help="Optional UI options directory to cross-reference wired vars.")
    parser.add_argument("--exclude-dirs", nargs="*", default=[], help="Subdirectory names to exclude from scanning.")
    parser.add_argument("--include-tests", action="store_true", help="Include #[cfg(test)] blocks when scanning.")
    parser.add_argument("--var-regex", default="", help="Optional custom regex (group 1 or match) for variable names.")
    parser.add_argument("--strict-tables", action="store_true", help="Only extract sysvars from named definition tables (SESSION_VARS/HEADER/SETTINGS/DOLLAR_VARS/READ_ONLY).")
    parser.add_argument("--behavior-scan-dirs", nargs="*", default=[], help="Optional source directories to audit candidate runtime behavior consumers (static upper bound).")
    parser.add_argument("--behavior-exclude-files", nargs="*", default=[], help="Additional relative path suffixes to exclude during behavior scan (appended to defaults).")
    parser.add_argument("--no-default-behavior-excludes", action="store_true", help="Do not apply the default definition-file exclusions during behavior scan.")
    parser.add_argument("--min-coverage-pct", type=float, default=-1.0, help="Exit 1 if coverage_pct is below this threshold.")
    parser.add_argument("--baseline", default="", help="Optional baseline JSON report for delta tracking.")
    parser.add_argument("--emit-action-plan", action="store_true", help="Group missing catalog sysvars by engineering domain.")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if implemented, options-wired, or behavior-candidate counts drop vs --baseline.")
    parser.add_argument("--output-report", default="", help="Optional path to write JSON report.")
    args = parser.parse_args(argv)

    if args.strict_tables and args.var_regex:
        print("error: --strict-tables cannot be combined with --var-regex", file=sys.stderr)
        return 2
    if args.min_coverage_pct >= 0.0 and not args.catalog:
        print("error: --min-coverage-pct requires --catalog", file=sys.stderr)
        return 2
    if args.fail_on_regression and not args.baseline:
        print("error: --fail-on-regression requires --baseline", file=sys.stderr)
        return 2

    source_paths = [Path(p) for p in args.source_dir]
    for sp in source_paths:
        if not sp.exists():
            print(f"error: source path not found: {sp}", file=sys.stderr)
            return 2

    catalog_path = Path(args.catalog) if args.catalog else None
    if catalog_path is not None and not catalog_path.is_file():
        print(f"error: catalog file not found: {catalog_path}", file=sys.stderr)
        return 2

    options_dir = Path(args.options_dir) if args.options_dir else None
    if options_dir is not None and not options_dir.exists():
        print(f"error: options path not found: {options_dir}", file=sys.stderr)
        return 2

    behavior_dirs = [Path(p) for p in args.behavior_scan_dirs]
    for bp in behavior_dirs:
        if not bp.exists():
            print(f"error: behavior scan path not found: {bp}", file=sys.stderr)
            return 2

    baseline_path = Path(args.baseline) if args.baseline else None
    try:
        report = audit(
            source_paths=source_paths,
            catalog_path=catalog_path,
            options_dir=options_dir,
            exclude_dirs=args.exclude_dirs,
            include_tests=args.include_tests,
            var_regex_str=args.var_regex,
            baseline_path=baseline_path,
            strict_tables=args.strict_tables,
            behavior_scan_dirs=behavior_dirs,
            behavior_exclude_files=args.behavior_exclude_files or None,
            no_default_behavior_excludes=args.no_default_behavior_excludes,
            emit_action_plan=args.emit_action_plan,
        )
    except (ValueError, re.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if args.min_coverage_pct >= 0.0 and report["coverage_pct"] < args.min_coverage_pct:
        return 1
    if args.fail_on_regression and report.get("baseline_delta", {}).get("behavior_comparison_skipped"):
        print("error: baseline includes behavior_candidate_count; pass --behavior-scan-dirs with --fail-on-regression", file=sys.stderr)
        return 2
    if args.fail_on_regression and report.get("regressions"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
