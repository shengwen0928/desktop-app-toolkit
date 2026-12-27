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

# The left boundary keeps `menu_button(`, `small_button(`, `radio_button(` etc. from matching as `button(`.
CALL_START_RE = re.compile(r'(?<![A-Za-z0-9_])(?:[A-Za-z_][A-Za-z0-9_]*\.)?(button)\(\s*"([^"]+)"')
ALL_CTRL_START_RE = re.compile(r'(?<![A-Za-z0-9_])(?:[A-Za-z_][A-Za-z0-9_]*\.)?(button|checkbox|slider|edit_h|edit|radio)\(\s*"([^"]+)"')
MENU_BUTTON_RE = re.compile(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*menu_button\s*\(')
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
PLACEHOLDER_RE = re.compile(
    r"\b(?:not\s+wired\s+yet|not\s+yet\s+wired|not\s+yet\s+implemented|"
    r"not\s+yet\s+supported|placeholder\s+only)\b",
    re.IGNORECASE,
)
RUST_STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"|r(#+)?"[\s\S]*?"\1')
UNWIRED_STATUS_RE = re.compile(r"not\s+yet\s+wired|not\s+yet\s+implemented|coming\s+soon", re.IGNORECASE)


def audit_unwired_status_notes(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find partial/unwired runtime notices in non-test Rust string literals."""
    locations: List[Dict[str, Any]] = []
    if source_dir.is_file() and _is_test_file(source_dir):
        return {"unwired_status_notes_count": 0, "unwired_status_notes": []}
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for literal in RUST_STRING_RE.finditer(cleaned):
            value = literal.group(0)
            for match in UNWIRED_STATUS_RE.finditer(value):
                line = cleaned.count("\n", 0, literal.start() + match.start()) + 1
                line_start = cleaned.rfind("\n", 0, literal.start() + match.start()) + 1
                line_end = cleaned.find("\n", literal.start() + match.end())
                if line_end == -1:
                    line_end = len(cleaned)
                snippet = " ".join(cleaned[line_start:line_end].split())[:180]
                locations.append({"file": rel, "line": line, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unwired_status_notes_count": len(locations), "unwired_status_notes": locations}


def audit_placeholders(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find unfinished UI notices inside Rust string literals, excluding comments and tests."""
    locations: List[Dict[str, Any]] = []
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        raw = rust_file.read_text(encoding="utf-8", errors="ignore")
        cleaned = _clean_source(raw)
        rel = rust_file.name if source_dir.is_file() else str(rust_file.relative_to(source_dir)).replace("\\", "/")
        for literal in RUST_STRING_RE.finditer(cleaned):
            value = literal.group(0)
            for match in PLACEHOLDER_RE.finditer(value):
                line = cleaned.count("\n", 0, literal.start() + match.start()) + 1
                line_start = cleaned.rfind("\n", 0, literal.start() + match.start()) + 1
                line_end = cleaned.find("\n", literal.start() + match.end())
                if line_end == -1:
                    line_end = len(cleaned)
                snippet = " ".join(cleaned[line_start:line_end].split())[:180]
                locations.append({"file": rel, "line": line, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    by_file = Counter(item["file"] for item in locations)
    return {"count": len(locations), "by_file": dict(sorted(by_file.items())), "locations": locations}


ACCESSIBLE_MARKER_RE = re.compile(r'\.\s*(?:labelled_by|accessible_name|widget_info)\s*\(')
BINDING_RE = re.compile(r'\blet\s+([A-Za-z_]\w*)\s*=')


def bounded_scope(text: str, start: int, var: str) -> str:
    """Return text through the first enclosing-block exit or variable rebind."""
    limit = min(len(text), start + 800)
    rebinding_re = re.compile(rf'\blet\s+(?:mut\s+)?{re.escape(var)}\b')
    depth = 0
    i = start
    while i < limit:
        rebind = rebinding_re.match(text, i)
        if rebind:
            return text[start:i]
        ch = text[i]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth < 0:
                return text[start:i]
        i += 1
    rebind = rebinding_re.search(text, start, limit)
    if rebind:
        return text[start:rebind.start()]
    return text[start:limit]


def direct_response_label(scope: str, var: str) -> bool:
    direct_re = re.compile(
        rf'\b{re.escape(var)}(?:\.response)*\s*(?:\.\s*clone\s*\(\s*\))?'
        r'\s*\.\s*(?:labelled_by|accessible_name|widget_info)\s*\('
    )
    return bool(direct_re.search(scope))


def _builder_text_label(text: str, start: int, end: int) -> bool:
    """Check top-level methods chained from a builder expression for non-empty text."""
    i = start
    while i < end:
        if text[i] == "(":
            close = _find_matching_paren(text, i)
            if close == -1 or close >= end:
                return False
            i = close + 1
            continue
        if text[i] == "{":
            close = _matching_delimiter(text, i, "{", "}")
            if close == -1 or close >= end:
                return False
            i = close + 1
            continue
        if text[i] == ".":
            method = re.match(r'\.\s*([A-Za-z_]\w*)\s*\(', text[i:end])
            if method:
                open_idx = i + method.end() - 1
                close = _find_matching_paren(text, open_idx)
                if close == -1 or close >= end:
                    return False
                if method.group(1) == "text":
                    argument = text[open_idx + 1:close].strip()
                    return bool(argument and argument not in {'""', "''"})
                i = close + 1
                continue
        i += 1
    return False


def _matching_delimiter(text: str, open_idx: int, opening: str, closing: str) -> int:
    """Find a balanced Rust delimiter pair in comment-cleaned source."""
    depth = 0
    in_str = False
    i = open_idx
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < len(text):
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _combo_statement_end(text: str, call_end: int) -> int:
    """Find the statement semicolon after a combo call, including show_ui closures."""
    i = call_end + 1
    while i < len(text):
        ch = text[i]
        if ch == "(":
            close = _find_matching_paren(text, i)
            if close == -1:
                return -1
            i = close + 1
            continue
        if ch == "{":
            close = _matching_delimiter(text, i, "{", "}")
            if close == -1:
                return -1
            i = close + 1
            continue
        if ch == "}" or ch == ",":
            return i - 1
        if ch == ";":
            return i
        i += 1
    return -1


def audit_unlabeled_combos(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find egui and Win32 ComboBox statements without a direct accessible label."""
    locations: List[Dict[str, Any]] = []
    combo_start = re.compile(
        r'\b(?:ComboBox\s*::\s*from_id_salt|win32_dlg\s*::\s*combo_box|'
        r'ComboBox\s*::\s*from_label)\s*\('
    )
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in combo_start.finditer(cleaned):
            open_idx = cleaned.find("(", match.start(), match.end())
            call_end = _find_matching_paren(cleaned, open_idx)
            if call_end == -1:
                continue
            invocation = cleaned[match.start():call_end + 1]
            if "from_label" in match.group(0):
                first_arg = cleaned[open_idx + 1:call_end].lstrip()
                if first_arg.startswith('"') and not first_arg.startswith('""'):
                    continue
                if not first_arg.startswith('""'):
                    continue

            statement_end = _combo_statement_end(cleaned, call_end)
            if statement_end == -1:
                continue
            statement = cleaned[match.start():statement_end + 1]
            show_match = re.search(r'\.\s*(?:show_ui|show_index)\s*\(', statement)
            if not show_match:
                continue
            labeled = False
            show_open = match.start() + show_match.end() - 1
            show_close = _find_matching_paren(cleaned, show_open)
            if show_close != -1:
                # Only inspect the chain after the complete show call; closure contents
                # belong to popup children and cannot label the ComboBox response.
                outside_tail = cleaned[show_close + 1:statement_end]
                labeled = bool(ACCESSIBLE_MARKER_RE.search(outside_tail))
                if not labeled:
                    before_start = match.start()
                    boundary = max(cleaned.rfind(";", 0, before_start), cleaned.rfind("{", 0, before_start), cleaned.rfind("}", 0, before_start))
                    prefix = cleaned[boundary + 1:before_start]
                    binding = re.search(r'\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*(?:(?:[A-Za-z_]\w*)\s*::\s*)*$', prefix)
                    if binding:
                        var = binding.group(1)
                        follow_start = statement_end + 1
                        labeled = direct_response_label(bounded_scope(cleaned, follow_start, var), var)
            if labeled:
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            locations.append({"file": rel, "line": line, "snippet": " ".join(statement.split())[:180]})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unlabeled_combos_count": len(locations), "unlabeled_combos": locations}


def single_statement_builder_label(text: str, start: int, var: str) -> bool:
    """Check a builder only within one UI add statement and its response scope."""
    scope = bounded_scope(text, start, var)
    call = re.search(
        rf'\bui\s*\.\s*(?:add|add_sized|add_enabled|put)\s*\([^;]*?\b{re.escape(var)}\b',
        scope, re.S,
    )
    if not call:
        return False
    statement_end = scope.find(';', call.end())
    if statement_end == -1:
        statement_end = len(scope)
    call_statement = scope[call.start():statement_end]
    if ACCESSIBLE_MARKER_RE.search(call_statement):
        return True
    response_binding = re.search(
        r'\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*$',
        scope[max(0, call.start() - 120):call.start()],
    )
    if not response_binding:
        return False
    response_var = response_binding.group(1)
    response_start = start + min(len(scope), statement_end + 1)
    return direct_response_label(bounded_scope(text, response_start, response_var), response_var)


def audit_unlabeled_text_inputs(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find TextEdit statements without an accessible label or widget info."""
    locations: List[Dict[str, Any]] = []
    text_edit_start = re.compile(r'\bTextEdit\s*::\s*(?:singleline|multiline)\s*\(')
    binding_re = BINDING_RE

    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in text_edit_start.finditer(cleaned):
            end = cleaned.find(";", match.end())
            if end == -1:
                end = len(cleaned)
            statement = cleaned[match.start():end + (end < len(cleaned))]
            if ACCESSIBLE_MARKER_RE.search(statement):
                continue
            line_start = cleaned.rfind("\n", 0, match.start()) + 1
            prior_start = max(0, line_start - 1200)
            prior = cleaned[prior_start:match.start()]
            prior = prior[prior.rfind(";") + 1:]
            bindings = list(binding_re.finditer(prior))
            binding = bindings[-1] if bindings else None
            var = binding.group(1) if binding else None
            follow_start = end + (end < len(cleaned))
            labeled = False
            if var:
                response_scope = bounded_scope(cleaned, follow_start, var)
                labeled = direct_response_label(response_scope, var)
                if not labeled:
                    labeled = single_statement_builder_label(cleaned, follow_start, var)
            if labeled:
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            snippet = " ".join(statement.split())[:180]
            locations.append({"file": rel, "line": line, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unlabeled_text_inputs_count": len(locations), "unlabeled_text_inputs": locations}


def audit_unlabeled_drag_values(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find egui DragValue statements without accessible labels or widget info."""
    locations: List[Dict[str, Any]] = []
    drag_value_start = re.compile(r'\bDragValue\s*::\s*new\s*\(')
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in drag_value_start.finditer(cleaned):
            end = cleaned.find(';', match.end())
            if end == -1:
                end = len(cleaned)
            statement = cleaned[match.start():end + (end < len(cleaned))]
            if ACCESSIBLE_MARKER_RE.search(statement):
                continue
            prior = cleaned[max(0, match.start() - 1200):match.start()]
            prior = prior[prior.rfind(";") + 1:]
            bindings = list(BINDING_RE.finditer(prior))
            var = bindings[-1].group(1) if bindings else None
            follow_start = end + (end < len(cleaned))
            labeled = False
            if var:
                labeled = direct_response_label(bounded_scope(cleaned, follow_start, var), var)
                if not labeled:
                    labeled = single_statement_builder_label(cleaned, follow_start, var)
            if labeled:
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            locations.append({"file": rel, "line": line, "snippet": " ".join(statement.split())[:180]})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unlabeled_drag_values_count": len(locations), "unlabeled_drag_values": locations}


def audit_unlabeled_sliders(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find egui Slider builders without visible text or accessibility labels."""
    locations: List[Dict[str, Any]] = []
    slider_start = re.compile(r'\bSlider\s*::\s*new\s*\(')
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in slider_start.finditer(cleaned):
            open_idx = cleaned.find("(", match.start(), match.end())
            call_end = _find_matching_paren(cleaned, open_idx)
            if call_end == -1:
                continue
            statement_end = call_end + 1
            while statement_end < len(cleaned):
                ch = cleaned[statement_end]
                if ch == "(":
                    close = _find_matching_paren(cleaned, statement_end)
                    if close == -1:
                        statement_end = -1
                        break
                    statement_end = close + 1
                    continue
                if ch == "{":
                    close = _matching_delimiter(cleaned, statement_end, "{", "}")
                    if close == -1:
                        statement_end = -1
                        break
                    statement_end = close + 1
                    continue
                if ch == ";":
                    break
                if ch == "}":
                    statement_end -= 1
                    break
                statement_end += 1
            if statement_end == -1:
                continue
            statement = cleaned[match.start():statement_end + 1]
            text_labeled = _builder_text_label(cleaned, call_end + 1, statement_end)
            if text_labeled or ACCESSIBLE_MARKER_RE.search(statement):
                continue
            line_start = cleaned.rfind("\n", 0, match.start()) + 1
            prior = cleaned[max(0, line_start - 1200):match.start()]
            prior = prior[prior.rfind(";") + 1:]
            bindings = list(BINDING_RE.finditer(prior))
            var = bindings[-1].group(1) if bindings else None
            labeled = False
            if var:
                follow_start = statement_end + 1
                labeled = direct_response_label(bounded_scope(cleaned, follow_start, var), var)
                if not labeled:
                    labeled = single_statement_builder_label(cleaned, match.start(), var)
                if not labeled:
                    builder_scope = bounded_scope(cleaned, match.start(), var)
                    split_builder = re.search(rf'\b{re.escape(var)}\s*\.\s*text\s*\(', builder_scope)
                    if split_builder:
                        text_open = builder_scope.find("(", split_builder.start(), split_builder.end())
                        text_close = _find_matching_paren(builder_scope, text_open)
                        if text_close != -1:
                            argument = builder_scope[text_open + 1:text_close].strip()
                            labeled = bool(argument and argument not in {'""', "''"})
            if labeled:
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            locations.append({"file": rel, "line": line, "snippet": " ".join(statement.split())[:180]})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unlabeled_sliders_count": len(locations), "unlabeled_sliders": locations}


def audit_unlabeled_checkboxes(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find empty-label checkbox calls without an accessibility label."""
    locations: List[Dict[str, Any]] = []
    checkbox_start = re.compile(
        r'\b(?:[A-Za-z_]\w*\s*::\s*)?Checkbox\s*::\s*new\s*\('
        r'|\b(?:[A-Za-z_]\w*\s*::\s*)?checkbox\s*\('
    )
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in checkbox_start.finditer(cleaned):
            open_idx = cleaned.find("(", match.start(), match.end())
            call_end = _find_matching_paren(cleaned, open_idx)
            if call_end == -1:
                continue
            args = cleaned[open_idx + 1:call_end]
            parts: List[str] = []
            depth = 0
            in_str = False
            last = 0
            i = 0
            while i < len(args):
                ch = args[i]
                if in_str:
                    if ch == "\\" and i + 1 < len(args):
                        i += 2
                        continue
                    if ch == '"':
                        in_str = False
                elif ch == '"':
                    in_str = True
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                elif ch == "," and depth == 0:
                    parts.append(args[last:i].strip())
                    last = i + 1
                i += 1
            parts.append(args[last:].strip())
            while parts and not parts[-1]:
                parts.pop()
            if not parts or parts[-1] not in {'""', 'r""', 'r#""#'}:
                continue
            statement_end = call_end + 1
            while statement_end < len(cleaned):
                ch = cleaned[statement_end]
                if ch == "(":
                    close = _find_matching_paren(cleaned, statement_end)
                    if close == -1:
                        statement_end = -1
                        break
                    statement_end = close + 1
                    continue
                if ch == "{":
                    close = _matching_delimiter(cleaned, statement_end, "{", "}")
                    if close == -1:
                        statement_end = -1
                        break
                    statement_end = close + 1
                    continue
                if ch == ";":
                    break
                if ch == "}":
                    statement_end -= 1
                    break
                statement_end += 1
            if statement_end < 0:
                continue
            statement = cleaned[match.start():statement_end + (statement_end < len(cleaned))]
            if ACCESSIBLE_MARKER_RE.search(statement):
                continue
            line_start = cleaned.rfind("\n", 0, match.start()) + 1
            prior = cleaned[max(0, line_start - 1200):match.start()]
            prior = prior[prior.rfind(";") + 1:]
            bindings = list(BINDING_RE.finditer(prior))
            var = bindings[-1].group(1) if bindings else None
            follow_start = statement_end + (statement_end < len(cleaned))
            if var and direct_response_label(bounded_scope(cleaned, follow_start, var), var):
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            locations.append({"file": rel, "line": line, "snippet": " ".join(statement.split())[:180]})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unlabeled_checkboxes_count": len(locations), "unlabeled_checkboxes": locations}


def audit_unlabeled_radios(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find empty-label radio calls without an accessibility label."""
    locations: List[Dict[str, Any]] = []
    radio_start = re.compile(
        r'\b(?:[A-Za-z_]\w*\s*::\s*)?RadioButton\s*::\s*new\s*\('
        r'|\b(?:[A-Za-z_]\w*\s*::\s*)?radio_value\s*\('
        r'|\b(?:[A-Za-z_]\w*\s*::\s*)?radio\s*\('
    )
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in radio_start.finditer(cleaned):
            open_idx = cleaned.find("(", match.start(), match.end())
            call_end = _find_matching_paren(cleaned, open_idx)
            if call_end == -1:
                continue
            args = cleaned[open_idx + 1:call_end]
            parts: List[str] = []
            depth = 0
            in_str = False
            last = 0
            i = 0
            while i < len(args):
                ch = args[i]
                if in_str:
                    if ch == "\\" and i + 1 < len(args):
                        i += 2
                        continue
                    if ch == '"':
                        in_str = False
                elif ch == '"':
                    in_str = True
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                elif ch == "," and depth == 0:
                    parts.append(args[last:i].strip())
                    last = i + 1
                i += 1
            parts.append(args[last:].strip())
            while parts and not parts[-1]:
                parts.pop()
            if not parts or parts[-1] not in {'""', 'r""', 'r#""#'}:
                continue
            statement_end = call_end + 1
            while statement_end < len(cleaned):
                ch = cleaned[statement_end]
                if ch == "(":
                    close = _find_matching_paren(cleaned, statement_end)
                    if close == -1:
                        statement_end = -1
                        break
                    statement_end = close + 1
                    continue
                if ch == "{":
                    close = _matching_delimiter(cleaned, statement_end, "{", "}")
                    if close == -1:
                        statement_end = -1
                        break
                    statement_end = close + 1
                    continue
                if ch == ";":
                    break
                if ch == "}":
                    statement_end -= 1
                    break
                statement_end += 1
            if statement_end < 0:
                continue
            statement = cleaned[match.start():statement_end + (statement_end < len(cleaned))]
            if ACCESSIBLE_MARKER_RE.search(statement):
                continue
            line_start = cleaned.rfind("\n", 0, match.start()) + 1
            prior = cleaned[max(0, line_start - 1200):match.start()]
            prior = prior[prior.rfind(";") + 1:]
            bindings = list(BINDING_RE.finditer(prior))
            var = bindings[-1].group(1) if bindings else None
            follow_start = statement_end + (statement_end < len(cleaned))
            if var and direct_response_label(bounded_scope(cleaned, follow_start, var), var):
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            locations.append({"file": rel, "line": line, "snippet": " ".join(statement.split())[:180]})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unlabeled_radios_count": len(locations), "unlabeled_radios": locations}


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


def _strip_rust_string_literals(text: str) -> str:
    """Blank Rust string literals while preserving offsets and line numbers."""
    return RUST_STRING_RE.sub(lambda match: _blank_preserving_newlines(match.group(0)), text)


def audit_panic_safety(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find panic-prone unwrap/expect and explicit panic macros in non-test Rust source."""
    patterns = (
        ("unwrap", re.compile(r"\.\s*unwrap\s*\(")),
        ("expect", re.compile(r"\.\s*expect\s*\(")),
        ("panic!", re.compile(r"\bpanic!\s*\(")),
        ("todo!", re.compile(r"\btodo!\s*\(")),
        ("unimplemented!", re.compile(r"\bunimplemented!\s*\(")),
    )
    locations: List[Dict[str, Any]] = []
    if source_dir.exists():
        for rust_file in iter_rust_files(source_dir, exclude_dirs):
            try:
                cleaned = _strip_rust_string_literals(
                    _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
                )
            except OSError:
                continue
            rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
            for kind, pattern in patterns:
                for match in pattern.finditer(cleaned):
                    line = cleaned.count("\n", 0, match.start()) + 1
                    line_start = cleaned.rfind("\n", 0, match.start()) + 1
                    line_end = cleaned.find("\n", match.start())
                    if line_end == -1:
                        line_end = len(cleaned)
                    snippet = " ".join(cleaned[line_start:line_end].split())[:180]
                    locations.append({"file": rel, "line": line, "kind": kind, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return {"panic_safety_violations_count": len(locations), "panic_safety_violations": locations}


def audit_unsafe_code(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find unsafe Rust constructs and unsafe_code lint allowances in non-test source."""
    patterns = (
        ("unsafe_block", re.compile(r"\bunsafe\s*\{")),
        ("unsafe_fn", re.compile(r'\bunsafe\s+(?:extern\s+(?:"[^"]*"\s+)?)?fn\b')),
        ("unsafe_impl_trait", re.compile(r"\bunsafe\s+(?:impl|trait)\b")),
        ("allow_unsafe_code", re.compile(r"\ballow\s*\(\s*unsafe_code\s*\)")),
    )
    locations: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return {"unsafe_code_violations_count": 0, "unsafe_code_violations": locations}
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _strip_rust_string_literals(
                _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
            )
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for kind, pattern in patterns:
            for match in pattern.finditer(cleaned):
                line = cleaned.count("\n", 0, match.start()) + 1
                line_start = cleaned.rfind("\n", 0, match.start()) + 1
                line_end = cleaned.find("\n", match.start())
                if line_end == -1:
                    line_end = len(cleaned)
                snippet = " ".join(cleaned[line_start:line_end].split())[:180]
                locations.append({"file": rel, "line": line, "kind": kind, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return {"unsafe_code_violations_count": len(locations), "unsafe_code_violations": locations}


def audit_deprecated_egui(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find deprecated egui APIs in non-test Rust source files."""
    patterns = (
        ("egui::Id::new", re.compile(r'\begui\s*::\s*Id\s*::\s*new\s*\(')),
        ("ui.id()", re.compile(r'\b(?:ui|self\s*\.\s*ui)\s*\.\s*id\s*\(\s*\)')),
        ("vertical_align", re.compile(r'\.\s*vertical_align\s*\(')),
        ("state.offset()", re.compile(r'\.\s*state\s*\.\s*offset\s*\(\s*\)')),
    )
    locations: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return {"deprecated_egui_count": 0, "deprecated_egui": locations}
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for api, pattern in patterns:
            for match in pattern.finditer(cleaned):
                line = cleaned.count("\n", 0, match.start()) + 1
                line_start = cleaned.rfind("\n", 0, match.start()) + 1
                line_end = cleaned.find("\n", match.start())
                if line_end == -1:
                    line_end = len(cleaned)
                snippet = " ".join(cleaned[line_start:line_end].split())[:180]
                locations.append({"file": rel, "line": line, "api": api, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["api"]))
    return {"deprecated_egui_count": len(locations), "deprecated_egui": locations}


def audit_scroll_shrink(source_dir: Path, exclude_dirs: List[str] | None = None) -> Dict[str, Any]:
    """Find vertical scroll areas that shrink without a minimum scrolled height."""
    locations: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return {"unbounded_scroll_shrink_count": 0, "unbounded_scroll_shrink": locations}
    scroll_start = re.compile(r'\bScrollArea\s*::\s*vertical\s*\(\s*\)')
    for rust_file in iter_rust_files(source_dir, exclude_dirs):
        try:
            cleaned = _clean_source(rust_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
        rel = rust_file.name if source_dir.is_file() else rust_file.relative_to(source_dir).as_posix()
        for match in scroll_start.finditer(cleaned):
            # Stop at the earliest `.show(` or statement terminator so a stored
            # builder cannot bleed into a later statement.
            tail = cleaned[match.end():]
            boundary = re.search(r';|\.\s*show\s*\(', tail)
            if not boundary or tail[boundary.start()] == ";":
                continue
            end = match.end() + boundary.end()
            chain = cleaned[match.start():end]
            if not re.search(r'\.\s*auto_shrink\s*\(\s*\[\s*false\s*,\s*true\s*\]\s*\)', chain):
                continue
            if re.search(r'\.\s*min_scrolled_height\s*\(', chain):
                continue
            line = cleaned.count("\n", 0, match.start()) + 1
            line_start = cleaned.rfind("\n", 0, match.start()) + 1
            line_end = cleaned.find("\n", end)
            if line_end == -1:
                line_end = len(cleaned)
            snippet = " ".join(cleaned[line_start:line_end].split())[:180]
            locations.append({"file": rel, "line": line, "snippet": snippet})
    locations.sort(key=lambda item: (item["file"], item["line"], item["snippet"]))
    return {"unbounded_scroll_shrink_count": len(locations), "unbounded_scroll_shrink": locations}


# ---- Standard `egui::Ui` control auditing (opt-in via --include-egui) ----
EGUI_CALL_RE = re.compile(
    r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*'
    r'(button|small_button|checkbox|selectable_label|selectable_value|radio|radio_value|toggle_value|link|add|add_sized|add_enabled)\s*\(')
EGUI_WIDGET_RE = re.compile(r'(?:egui::)?\b(Button|ImageButton|SelectableLabel|RadioButton|Checkbox|Link)\s*::')
# Method name -> (normalized kind, True if the Response must be consumed (no `&mut` state binding)).
EGUI_METHOD_KIND = {
    "button": ("button", True), "small_button": ("button", True), "link": ("button", True),
    "selectable_label": ("selectable", True), "radio": ("radio", True),
    "checkbox": ("checkbox", False), "selectable_value": ("selectable", False),
    "radio_value": ("radio", False), "toggle_value": ("checkbox", False),
}
EGUI_WIDGET_KIND = {
    "Button": ("button", True), "ImageButton": ("button", True), "Link": ("button", True),
    "SelectableLabel": ("selectable", True), "RadioButton": ("radio", True), "Checkbox": ("checkbox", False),
}
# Chained Response methods that merely decorate and never consume the click/change.
EGUI_NEUTRAL_METHODS = {
    "on_hover_text", "on_hover_text_at_pointer", "on_disabled_hover_text", "on_hover_ui", "on_hover_ui_at_pointer",
    "on_disabled_hover_ui", "on_hover_cursor", "highlight", "labelled_by", "widget_info", "request_focus",
    "scroll_to_me", "context_menu", "interact", "surrender_focus",
}
# Chained Response methods that read a click/change bool (still discarded when the statement ends with `;`).
EGUI_READ_METHODS = {
    "clicked", "changed", "secondary_clicked", "double_clicked", "triple_clicked", "middle_clicked",
    "clicked_by", "gained_focus", "lost_focus", "drag_started", "dragged", "hovered",
}
DISCARD_LET_RE = re.compile(r'^(?:let\s+_\w*\s*(?::[^=]+)?=|_\s*=)$')


def _split_top_args(call_body: str) -> List[str]:
    """Split ``(a, b, c)`` into top-level argument strings."""
    args: List[str] = []
    depth = 0
    in_str = False
    cur: List[str] = []
    i = 1
    n = len(call_body) - 1
    while i < n:
        ch = call_body[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(call_body[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _parse_call_chain(text: str, idx: int) -> tuple[List[str], int]:
    """Parse ``.method(...)`` links following ``idx``; return method names and the index after the chain."""
    methods: List[str] = []
    n = len(text)
    while True:
        j = idx
        while j < n and text[j].isspace():
            j += 1
        if j >= n or text[j] != ".":
            break
        j += 1
        while j < n and text[j].isspace():
            j += 1
        k = j
        while k < n and (text[k].isalnum() or text[k] == "_"):
            k += 1
        if k == j:
            break
        name = text[j:k]
        p = k
        while p < n and text[p].isspace():
            p += 1
        if p >= n or text[p] != "(":
            break
        close = _find_matching_paren(text, p)
        if close == -1:
            break
        methods.append(name)
        idx = close + 1
    return methods, idx


def _is_ui_receiver(name: str) -> bool:
    low = name.lower()
    return low == "ui" or low.startswith("ui_") or low.endswith("_ui") or bool(re.fullmatch(r"ui\d+", low))


def _scan_egui_calls(cleaned: str, rel: str) -> Dict[str, Any]:
    """Classify standard egui interactive control calls as handled / unwired / disabled / bound-by-reference."""
    out: Dict[str, Any] = {"unwired": [], "handled": [], "disabled": [], "starts": set()}
    # `ui.menu_button(label, |ui| { ... })` expands a submenu through its closure; only an empty body is dead.
    for m in MENU_BUTTON_RE.finditer(cleaned):
        if not _is_ui_receiver(m.group(1)):
            continue
        paren_open = m.end() - 1
        paren_close = _find_matching_paren(cleaned, paren_open)
        if paren_close == -1:
            continue
        call_body = cleaned[paren_open:paren_close + 1]
        args = _split_top_args(call_body)
        closure = args[-1] if args else ""
        cm = re.fullmatch(r'(?:move\s*)?\|[^|]*\|\s*(.*)', closure, re.S)
        body = cm.group(1).strip() if cm else ""
        line_no = cleaned.count("\n", 0, m.start()) + 1
        line_start = cleaned.rfind("\n", 0, m.start()) + 1
        sm = re.search(r'"([^"]*)"', call_body)
        label = sm.group(1) if sm else ""
        base = {"file": rel, "line": line_no, "kind": "button", "key": label or f"menu_button@{rel}:{line_no}",
                "label": label, "source": "egui", "egui_call": "menu_button"}
        if cm and re.fullmatch(r'\{\s*\}', body):
            snippet = " ".join(cleaned[line_start:paren_close + 2].split())[:180]
            out["unwired"].append({**base, "reason": "empty_handler", "snippet": snippet})
        else:
            out["handled"].append({**base, "reason": "submenu_closure"})
    for m in EGUI_CALL_RE.finditer(cleaned):
        if not _is_ui_receiver(m.group(1)):
            continue
        method = m.group(2)
        paren_open = m.end() - 1
        paren_close = _find_matching_paren(cleaned, paren_open)
        if paren_close == -1:
            continue
        call_body = cleaned[paren_open:paren_close + 1]
        args = _split_top_args(call_body)
        disabled = False
        if method in EGUI_METHOD_KIND:
            kind, needs_response = EGUI_METHOD_KIND[method]
        else:
            wm = EGUI_WIDGET_RE.search(call_body)
            if not wm:
                continue  # `ui.add(Label/Slider/...)`: not a click-style control
            kind, needs_response = EGUI_WIDGET_KIND[wm.group(1)]
            if method == "add_enabled" and args and args[0].strip() == "false":
                disabled = True
            if re.search(r'\.enabled\(\s*false\s*\)|Sense::hover\(\)', call_body):
                disabled = True
        out["starts"].add(m.start())
        bound = not needs_response  # signature takes `&mut` state (may be a reborrow/fn result), so it is wired by reference
        line_no = cleaned.count("\n", 0, m.start()) + 1
        line_start = cleaned.rfind("\n", 0, m.start()) + 1
        sm = re.search(r'"([^"]*)"', call_body)
        label = sm.group(1) if sm else ""
        key = label or f"{method}@{rel}:{line_no}"
        snippet = " ".join(cleaned[line_start:paren_close + 2].split())[:180]
        base = {"file": rel, "line": line_no, "kind": kind, "key": key, "label": label, "source": "egui", "egui_call": method}
        if disabled:
            out["disabled"].append({**base, "reason": "disabled_by_design", "snippet": snippet})
            continue
        if bound:
            out["handled"].append({**base, "reason": "bound_by_reference"})
            continue
        methods, end_idx = _parse_call_chain(cleaned, paren_close + 1)
        tail = cleaned[end_idx:].lstrip()
        boundary = max(cleaned.rfind(c, 0, m.start()) for c in ";{}")
        stmt_prefix = " ".join(cleaned[boundary + 1:m.start()].split())
        known = EGUI_NEUTRAL_METHODS | EGUI_READ_METHODS
        if stmt_prefix in ("if", "else if"):
            if methods and tail.startswith("{") and tail[1:].lstrip().startswith("}") and all(x in known for x in methods):
                out["unwired"].append({**base, "reason": "empty_handler", "snippet": snippet})
            else:
                out["handled"].append({**base, "reason": "condition"})
            continue
        statement_start = stmt_prefix == "" or bool(DISCARD_LET_RE.match(stmt_prefix))
        if statement_start and tail.startswith(";") and all(x in known for x in methods):
            out["unwired"].append({**base, "reason": "discarded_result", "snippet": snippet})
        else:
            out["handled"].append({**base, "reason": "consumed"})
    return out


def scan_ui_dir(source_dir: Path, include_controls: bool = False, exclude_dirs: List[str] | None = None,
                include_egui: bool = False) -> Dict[str, Any]:
    unwired: List[Dict[str, Any]] = []
    handled: List[Dict[str, Any]] = []
    disabled: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return {"unwired": unwired, "handled": handled, "disabled": disabled}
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
        egui_starts: set = set()
        if include_egui:
            eg = _scan_egui_calls(cleaned, rel)
            unwired.extend(eg["unwired"])
            handled.extend(eg["handled"])
            disabled.extend(eg["disabled"])
            egui_starts = eg["starts"]
        for m in pat.finditer(cleaned):
            if m.start() in egui_starts:
                continue  # already classified by the egui scanner (avoid double counting `ui.button("..")`)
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
    return {"unwired": unwired, "handled": handled, "disabled": disabled}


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


LEGACY_CONTROL_RES = [
    re.compile(r'\bui\s*\.\s*checkbox\s*\('),
    re.compile(r'\bui\s*\.\s*radio_value\s*\('),
    re.compile(r'\bui\s*\.\s*radio\s*\('),
    re.compile(r'\begui\s*::\s*Checkbox\s*::\s*new\s*\('),
    re.compile(r'\begui\s*::\s*RadioButton\s*::\s*new\s*\('),
]
# Legacy ComboBox (with or without the egui:: path); not counted inside the style module itself.
LEGACY_COMBO_RE = re.compile(r'(?<![\w:])(?:egui\s*::\s*)?ComboBox\s*::\s*from_id_salt\s*\(')


UNMIGRATED_LOCATIONS_LIMIT = 50


def audit_control_style(source_dir: Path, styled_prefix: str, exclude_files: List[str],
                        exclude_dirs: List[str] | None = None,
                        only_styled_files: bool = False) -> Dict[str, Any]:
    """Count legacy egui checkbox/radio/ComboBox calls vs project-styled wrapper calls per file.

    With only_styled_files, files that never mention styled_prefix (e.g. dark side panels
    next to light styled modal dialogs) are skipped and counted in skipped_non_styled_files.
    """
    prefix_re = re.compile(r'(?<!\w)' + re.escape(styled_prefix))
    skipped_non_styled = 0
    styled_res = [re.compile(r'(?<!\w)' + re.escape(styled_prefix) + name + r'\s*\(')
                  for name in ("checkbox", "radio_value", "combo_box")]
    style_stem = styled_prefix.rstrip(":").strip().lower()
    excl_names = {Path(n.strip()).name.lower() for n in exclude_files if n.strip() and "/" not in n.strip() and "\\" not in n.strip()}
    excl_paths = {n.strip().replace("\\", "/").lower() for n in exclude_files if n.strip() and ("/" in n.strip() or "\\" in n.strip())}
    files = iter_rust_files(source_dir, exclude_dirs) if source_dir.exists() else []
    rows: List[Dict[str, Any]] = []
    legacy_total = styled_total = 0
    locations: List[Dict[str, Any]] = []
    for rf in files:
        rel = rf.name if source_dir.is_file() else str(rf.relative_to(source_dir)).replace("\\", "/")
        if rf.name.lower() in excl_names or rel.lower() in excl_paths:
            continue
        cleaned = _clean_source(rf.read_text(encoding="utf-8", errors="ignore"))
        if only_styled_files and not prefix_re.search(cleaned):
            skipped_non_styled += 1
            continue
        legacy_res = LEGACY_CONTROL_RES if rf.stem.lower() == style_stem else LEGACY_CONTROL_RES + [LEGACY_COMBO_RE]
        legacy_hits = sorted({(cleaned.count("\n", 0, m.start()) + 1, re.sub(r'\s*', '', m.group(0)).rstrip("("))
                              for rx in legacy_res for m in rx.finditer(cleaned)})
        legacy_lines = sorted({ln for ln, _ in legacy_hits})
        legacy_n = sum(len(rx.findall(cleaned)) for rx in legacy_res)
        styled_n = sum(len(rx.findall(cleaned)) for rx in styled_res)
        if not legacy_n and not styled_n:
            continue
        rows.append({"file": rel, "legacy_count": legacy_n, "styled_count": styled_n, "lines": legacy_lines})
        legacy_total += legacy_n
        styled_total += styled_n
        locations.extend({"file": rel, "line": ln, "widget": w} for ln, w in legacy_hits)
    rows.sort(key=lambda r: (-r["legacy_count"], r["file"]))
    total = legacy_total + styled_total
    result = {
        "styled_prefix": styled_prefix,
        "styled_count": styled_total,
        "legacy_count": legacy_total,
        "consistency_pct": round(100.0 * styled_total / total, 2) if total else 100.0,
        "by_file": rows,
        "unmigrated_locations": sorted(locations, key=lambda r: (r["file"], r["line"]))[:UNMIGRATED_LOCATIONS_LIMIT],
    }
    if only_styled_files:
        result["only_styled_files"] = True
        result["skipped_non_styled_files"] = skipped_non_styled
    return result


MENU_DIALOG_ASSIGN_RE = re.compile(r'\bdialog\s*=\s*Some\(\s*"([^"]+)"\s*(?:\.to_string\(\)|\.into\(\)|\.to_owned\(\)|\.into_owned\(\))?\s*\)')
MENU_DIALOG_ID_VAR_RE = re.compile(r'\bdialog\s*=\s*Some\(\s*id\s*\.\s*to_string\(\)\s*\)')
DISPATCH_ARM_RE = re.compile(r'((?:"[^"\n]+"\s*\|\s*)*"[^"\n]+")\s*(?:if\b[^=\n]*)?=>')
STRING_LIT_RE = re.compile(r'"([^"\n]+)"')
DISPATCH_PREFIX_RE = re.compile(r'\.(?:strip_prefix|starts_with)\(\s*"([^"\n]+)"\s*\)')


def audit_menu_dialog_dispatch(menus_rs: Path, dispatch_sources: List[Path]) -> Dict[str, Any]:
    """Cross-check dialog ids opened by ``menus.rs`` against ``"<id>" =>`` dispatch arms."""
    menu_ids: set[str] = set()
    if menus_rs.is_file():
        menus_text = _clean_source(menus_rs.read_text(encoding="utf-8", errors="ignore"))
        menu_ids.update(m.group(1) for m in MENU_DIALOG_ASSIGN_RE.finditer(menus_text))
        # `Some(id.to_string())`: ids come from sibling literal match arms / string literals bound to `id`.
        for m in MENU_DIALOG_ID_VAR_RE.finditer(menus_text):
            # Nearest preceding literal match arm (`"a" | "b" => ... Some(id.to_string())`).
            arms = list(DISPATCH_ARM_RE.finditer(menus_text, 0, m.start()))
            if arms:
                menu_ids.update(STRING_LIT_RE.findall(arms[-1].group(1)))
    dispatched: set[str] = set()
    prefixes: set[str] = set()
    for src in dispatch_sources:
        if not src.is_file():
            continue
        text = _clean_source(src.read_text(encoding="utf-8", errors="ignore"))
        for m in DISPATCH_ARM_RE.finditer(text):
            dispatched.update(STRING_LIT_RE.findall(m.group(1)))
        prefixes.update(DISPATCH_PREFIX_RE.findall(text))
    missing = sorted(i for i in menu_ids if i not in dispatched and not any(i.startswith(p) for p in prefixes))
    return {
        "menus_dialog_ids_count": len(menu_ids),
        "dispatched_prefixes": sorted(prefixes),
        "missing_dialog_dispatches": missing,
        "missing_dialog_dispatches_count": len(missing),
    }


def _normalize_dialog_id(name: str) -> str:
    """Case-insensitive screen/dialog key with an optional ``_dialog`` suffix removed."""
    key = str(name).strip().lower()
    return key[: -len("_dialog")] if key.endswith("_dialog") else key


def _screen_names_from_visual_report(data: Any) -> List[str]:
    """Screen names from a batch visual report (``per_screen`` / ``screens``, ``screen_id`` or ``name``)."""
    names: List[str] = []
    if not isinstance(data, dict):
        return names
    for key in ("per_screen", "screens"):
        items = data.get(key)
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict):
                    nm = it.get("screen_id") or it.get("name")
                    if isinstance(nm, str) and nm:
                        names.append(nm)
    return names


def audit_dialog_visual_coverage(dialog_sources: List[Path], visual_report: Path) -> Dict[str, Any]:
    """Compare registered dialog ids (``"<id>" =>`` dispatch arms) against visually audited screens."""
    registered: set[str] = set()
    for src in dialog_sources:
        if not src.is_file():
            continue
        text = _clean_source(src.read_text(encoding="utf-8", errors="ignore"))
        for m in DISPATCH_ARM_RE.finditer(text):
            registered.update(STRING_LIT_RE.findall(m.group(1)))
    covered = {_normalize_dialog_id(n) for n in _screen_names_from_visual_report(
        json.loads(visual_report.read_text(encoding="utf-8-sig")))}
    audited = sorted(i for i in registered if _normalize_dialog_id(i) in covered)
    missing = sorted(registered - set(audited))
    total = len(registered)
    return {
        "total_registered_dialogs": total,
        "visually_audited_count": len(audited),
        "missing_visual_audit_count": len(missing),
        "coverage_pct": round(len(audited) / total * 100.0, 2) if total else 100.0,
        "audited_dialogs": audited,
        "missing_visual_audit_dialogs": missing,
    }


def build_missing_capture_plan(missing: List[str], wait_ms: int = 400) -> Dict[str, Any]:
    """``live_ui_capture.py`` plan with one command+screenshot step per dialog lacking a visual audit."""
    steps = []
    for dlg in missing:
        safe = re.sub(r"[^0-9A-Za-z]+", "_", dlg).strip("_") or "dialog"
        steps.append({"action": "screenshot", "name": f"{safe}_dialog", "command": dlg,
                      "wait_ms": wait_ms, "out_png": f"{safe}_dialog.png",
                      "close_after": True})
    return {"host": "127.0.0.1", "port": 0, "steps": steps}


def render_markdown(report: Dict[str, Any]) -> str:
    """Concise Markdown summary of the audit report."""
    lines = [
        "# Dialog binding audit", "",
        "## Unwired controls", "",
        f"- Controls: {report.get('total_unwired_controls', 0)}",
        f"- Buttons: {report.get('total_unwired_buttons', 0)}",
        f"- Combos: {report.get('total_unwired_combos', 0)}", "",
    ]
    style = report.get("control_style_consistency")
    if style:
        styled, legacy = style.get("styled_count", 0), style.get("legacy_count", 0)
        lines += ["## Control style consistency", "",
                  f"- Styled: {styled} / {styled + legacy} ({style.get('consistency_pct')}%)", ""]
        locs = style.get("unmigrated_locations") or []
        if locs:
            lines += ["| file | line | widget |", "| --- | --- | --- |"]
            lines += [f"| {r['file']} | {r['line']} | {r['widget']} |" for r in locs]
            lines.append("")
    if "menus_dialog_ids_count" in report:
        missing = report.get("missing_dialog_dispatches") or []
        lines += ["## Menu-to-dialog dispatch", "",
                  f"- Menu dialog ids: {report['menus_dialog_ids_count']}",
                  f"- Dispatched prefixes: {', '.join(report.get('dispatched_prefixes') or []) or 'none'}",
                  f"- Missing dispatches: {report.get('missing_dialog_dispatches_count', len(missing))}"]
        lines += [f"  - {m}" for m in missing]
        lines.append("")
    placeholders = report.get("placeholder_audit")
    if placeholders is not None:
        lines += ["## Unfinished UI Placeholders", "", f"- Notices: {placeholders.get('count', 0)}"]
        for item in placeholders.get("locations", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['snippet']}")
        lines.append("")
    if "unlabeled_drag_values_count" in report:
        lines += ["## Unlabeled DragValue controls", "",
                  f"- Unlabeled controls: {report.get('unlabeled_drag_values_count', 0)}"]
        for item in report.get("unlabeled_drag_values", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['snippet']}")
        lines.append("")
    if "unlabeled_combos_count" in report:
        lines += ["## Unlabeled ComboBox controls", "",
                  f"- Unlabeled controls: {report.get('unlabeled_combos_count', 0)}"]
        for item in report.get("unlabeled_combos", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['snippet']}")
        lines.append("")
    if "unlabeled_sliders_count" in report:
        lines += ["## Unlabeled Slider controls", "",
                  f"- Unlabeled controls: {report.get('unlabeled_sliders_count', 0)}"]
        for item in report.get("unlabeled_sliders", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['snippet']}")
        lines.append("")
    if "unlabeled_checkboxes_count" in report:
        lines += ["## Unlabeled Checkbox controls", "",
                  f"- Unlabeled controls: {report.get('unlabeled_checkboxes_count', 0)}"]
        for item in report.get("unlabeled_checkboxes", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['snippet']}")
        lines.append("")
    if "unlabeled_radios_count" in report:
        lines += ["## Unlabeled Radio controls", "",
                  f"- Unlabeled controls: {report.get('unlabeled_radios_count', 0)}"]
        for item in report.get("unlabeled_radios", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['snippet']}")
        lines.append("")
    if "deprecated_egui_count" in report:
        lines += ["## Deprecated egui APIs", "",
                  f"- Deprecated API calls: {report.get('deprecated_egui_count', 0)}"]
        for item in report.get("deprecated_egui", []):
            lines.append(f"  - `{item['file']}:{item['line']}` — `{item['api']}` — {item['snippet']}")
        lines.append("")
    if "panic_safety_violations_count" in report:
        violations = report.get("panic_safety_violations") or []
        lines += ["## Panic/unwrap safety", "",
                  f"- Violations: {report.get('panic_safety_violations_count', 0)}"]
        for item in violations:
            lines.append(f"  - `{item['file']}:{item['line']}` \u2014 {item['kind']}: {item['snippet']}")
        lines.append("")
    if "unsafe_code_violations_count" in report:
        violations = report.get("unsafe_code_violations") or []
        lines += ["## Unsafe code", "",
                  f"- Violations: {report.get('unsafe_code_violations_count', 0)}"]
        for item in violations:
            lines.append(f"  - `{item['file']}:{item['line']}` — {item['kind']}: {item['snippet']}")
        lines.append("")
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit unwired/dead UI button calls in Rust UI code.")
    parser.add_argument("--audit-control-style", action="store_true", help="Add control_style_consistency to the report: legacy ui.checkbox/radio calls vs --styled-prefix wrappers under --source-dir.")
    parser.add_argument("--styled-prefix", default="win32_dlg::", help="Prefix of the project's styled control wrappers (e.g. win32_dlg::checkbox).")
    parser.add_argument("--exclude-style-files", action="append", default=[], metavar="FILE", help="File basename or source-relative path to skip in the style audit; repeat for multiple files (wrapper definition files are always skipped).")
    parser.add_argument("--only-styled-files", action="store_true", help="With --audit-control-style, only count files that mention --styled-prefix (skips e.g. dark side panels); skipped count is reported as skipped_non_styled_files.")
    parser.add_argument("--fail-on-legacy-controls", action="store_true", help="With --audit-control-style, exit 2 when legacy_count > 0.")
    parser.add_argument("--min-style-consistency-pct", type=float, default=None, help="With --audit-control-style, exit 2 and list unmigrated file:line entries when consistency_pct is strictly below this threshold.")
    parser.add_argument("--source-dir", "--ui-root", dest="source_dir", required=True, help="UI source directory or file to scan.")
    parser.add_argument("--include-controls", action="store_true", help="Also audit checkbox(), slider(), edit_h(), and radio() bindings in addition to button().")
    parser.add_argument("--include-egui", action="store_true", help="Also audit standard egui::Ui controls (ui.button/small_button/checkbox/selectable_label/selectable_value/add(Button::new ..)); only explicitly discarded responses count as unwired. Default off keeps legacy counts unchanged.")
    parser.add_argument("--baseline", default="", help="Optional previous JSON report to compute closure delta.")
    parser.add_argument("--emit-action-plan", action="store_true", help="Include prefix-grouped unwired control action plan in the JSON report.")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if unwired button or control counts increase vs --baseline.")
    parser.add_argument("--output-report", "--output-json", "--json-out", dest="output_report", default="", help="Optional JSON report output path.")
    parser.add_argument("--exclude-dirs", nargs="*", default=list(DEFAULT_EXCLUDE_DIRS), help="Directory names to skip while scanning (default: tests). Test files (tests.rs, *_tests.rs) and #[cfg(test)] blocks are always skipped.")
    parser.add_argument("--menus-rs", default=None, help="Optional menus source file: cross-check string dialog ids it opens (`.dialog = Some(\"id\".to_string())`) against `\"id\" =>` dispatch arms; adds menus_dialog_ids_count / missing_dialog_dispatches(_count) to the report.")
    parser.add_argument("--dialogs-rs", default=None, help="With --menus-rs, dispatch source file (default: every dialogs.rs under --source-dir, else all scanned files).")
    parser.add_argument("--audit-dialog-visual-coverage", action="store_true", help="Add dialog_visual_coverage: registered dialog ids (--dialogs-rs dispatch arms) vs screens in --visual-report.")
    parser.add_argument("--visual-report", default=None, help="Batch JSON from visual_screenshot_parity_auditor.py (required by --audit-dialog-visual-coverage).")
    parser.add_argument("--emit-missing-capture-plan", default=None, metavar="PATH", help="With --audit-dialog-visual-coverage, write a live_ui_capture.py plan JSON with one step per dialog lacking a visual audit.")
    parser.add_argument("--fail-on-missing-dialog-dispatch", action="store_true", help="With --menus-rs, exit 2 when missing_dialog_dispatches_count > 0.")
    parser.add_argument("--markdown", default=None, help="Optional Markdown summary output path (unwired counts, control style consistency, menu dispatch status).")
    parser.add_argument("--audit-placeholders", action="store_true", help="Add unfinished UI string-literal notices to the report.")
    parser.add_argument("--audit-unlabeled-inputs", action="store_true", help="Add TextEdit singleline/multiline statements without accessibility labels to the report.")
    parser.add_argument("--fail-on-unlabeled-inputs", action="store_true", help="With --audit-unlabeled-inputs, exit 1 when unlabeled text inputs are found.")
    parser.add_argument("--audit-unlabeled-drag-values", action="store_true", help="Add egui DragValue controls without accessible labels to the report.")
    parser.add_argument("--fail-on-unlabeled-drag-values", action="store_true", help="With --audit-unlabeled-drag-values, exit 1 when unlabeled DragValue controls are found.")
    parser.add_argument("--audit-unlabeled-combos", action="store_true", help="Add ComboBox controls without accessible labels to the report.")
    parser.add_argument("--fail-on-unlabeled-combos", action="store_true", help="With --audit-unlabeled-combos, exit 1 when unlabeled ComboBox controls are found.")
    parser.add_argument("--audit-unlabeled-sliders", action="store_true", help="Add egui Slider controls without visible text or accessible labels to the report.")
    parser.add_argument("--fail-on-unlabeled-sliders", action="store_true", help="With --audit-unlabeled-sliders, exit 1 when unlabeled Slider controls are found.")
    parser.add_argument("--audit-unlabeled-checkboxes", action="store_true", help="Add empty-label checkbox calls without accessibility labels to the report.")
    parser.add_argument("--fail-on-unlabeled-checkboxes", action="store_true", help="With --audit-unlabeled-checkboxes, exit 1 when unlabeled checkboxes are found.")
    parser.add_argument("--audit-unlabeled-radios", action="store_true", help="Add empty-label radio calls without accessibility labels to the report.")
    parser.add_argument("--fail-on-unlabeled-radios", action="store_true", help="With --audit-unlabeled-radios, exit 1 when unlabeled radios are found.")
    parser.add_argument("--audit-all-static-a11y", action="store_true", help="Audit unlabeled TextEdit, DragValue, ComboBox, Slider, Checkbox, and Radio controls.")
    parser.add_argument("--fail-on-all-static-a11y", action="store_true", help="Audit all six static accessibility control types and exit 1 when any unlabeled controls are found.")
    parser.add_argument("--audit-all-rust-safety", action="store_true", help="Audit deprecated egui APIs, panic-safety calls, unsafe code, and unbounded scroll shrink chains.")
    parser.add_argument("--fail-on-all-rust-safety", action="store_true", help="Audit all four Rust static code-quality/safety checks and exit 1 when any violations are found.")
    parser.add_argument("--fail-on-placeholders", action="store_true", help="Exit 1 when placeholder notices are found (also enables the audit).")
    parser.add_argument("--audit-unwired-status-notes", action="store_true", help="Add partial/unwired runtime status string notices to the report.")
    parser.add_argument("--max-unwired-status-notes", type=int, default=None, help="Exit 1 when the unwired runtime status note count exceeds this value; also enables the audit.")
    parser.add_argument("--fail-on-unwired-status-notes", action="store_true", help="Exit 1 when any unwired runtime status notes are found (equivalent to --max-unwired-status-notes 0).")
    parser.add_argument("--audit-scroll-shrink", action="store_true", help="Audit vertical ScrollArea auto_shrink([false, true]) chains without min_scrolled_height.")
    parser.add_argument("--fail-on-scroll-shrink", action="store_true", help="With --audit-scroll-shrink, exit 1 when unbounded scroll shrink chains are found.")
    parser.add_argument("--audit-deprecated-egui", action="store_true", help="Find deprecated egui APIs in non-test Rust source files.")
    parser.add_argument("--fail-on-deprecated-egui", action="store_true", help="With --audit-deprecated-egui, exit 1 when deprecated egui APIs are found.")
    parser.add_argument("--audit-panic-safety", action="store_true", help="Find unwrap/expect calls and panic/todo/unimplemented macros in non-test Rust source files.")
    parser.add_argument("--fail-on-panic-safety", action="store_true", help="With --audit-panic-safety, exit 1 when panic-safety violations are found.")
    parser.add_argument("--audit-unsafe-code", action="store_true", help="Find unsafe blocks, functions, impls/traits, and unsafe_code allowances in non-test Rust source files.")
    parser.add_argument("--fail-on-unsafe-code", action="store_true", help="With --audit-unsafe-code, exit 1 when unsafe-code violations are found.")
    args = parser.parse_args(argv)

    if args.max_unwired_status_notes is not None and args.max_unwired_status_notes < 0:
        parser.error("--max-unwired-status-notes must be non-negative")

    if args.audit_all_static_a11y or args.fail_on_all_static_a11y:
        args.audit_unlabeled_inputs = True
        args.audit_unlabeled_drag_values = True
        args.audit_unlabeled_combos = True
        args.audit_unlabeled_sliders = True
        args.audit_unlabeled_checkboxes = True
        args.audit_unlabeled_radios = True
    if args.fail_on_all_static_a11y:
        args.fail_on_unlabeled_inputs = True
        args.fail_on_unlabeled_drag_values = True
        args.fail_on_unlabeled_combos = True
        args.fail_on_unlabeled_sliders = True
        args.fail_on_unlabeled_checkboxes = True
        args.fail_on_unlabeled_radios = True

    if args.audit_all_rust_safety or args.fail_on_all_rust_safety:
        args.audit_deprecated_egui = True
        args.audit_panic_safety = True
        args.audit_unsafe_code = True
        args.audit_scroll_shrink = True
    if args.fail_on_all_rust_safety:
        args.fail_on_deprecated_egui = True
        args.fail_on_panic_safety = True
        args.fail_on_unsafe_code = True
        args.fail_on_scroll_shrink = True

    if args.fail_on_regression and not args.baseline:
        print("error: --fail-on-regression requires --baseline", file=sys.stderr)
        return 2
    if args.fail_on_scroll_shrink and not args.audit_scroll_shrink:
        print("error: --fail-on-scroll-shrink requires --audit-scroll-shrink", file=sys.stderr)
        return 2
    if args.fail_on_deprecated_egui and not args.audit_deprecated_egui:
        print("error: --fail-on-deprecated-egui requires --audit-deprecated-egui", file=sys.stderr)
        return 2
    if args.fail_on_panic_safety and not args.audit_panic_safety:
        print("error: --fail-on-panic-safety requires --audit-panic-safety", file=sys.stderr)
        return 2
    if args.fail_on_unsafe_code and not args.audit_unsafe_code:
        print("error: --fail-on-unsafe-code requires --audit-unsafe-code", file=sys.stderr)
        return 2
    if args.fail_on_unlabeled_inputs and not args.audit_unlabeled_inputs:
        print("error: --fail-on-unlabeled-inputs requires --audit-unlabeled-inputs", file=sys.stderr)
        return 2
    if args.fail_on_unlabeled_drag_values and not args.audit_unlabeled_drag_values:
        print("error: --fail-on-unlabeled-drag-values requires --audit-unlabeled-drag-values", file=sys.stderr)
        return 2
    if args.fail_on_unlabeled_combos and not args.audit_unlabeled_combos:
        print("error: --fail-on-unlabeled-combos requires --audit-unlabeled-combos", file=sys.stderr)
        return 2
    if args.fail_on_unlabeled_sliders and not args.audit_unlabeled_sliders:
        print("error: --fail-on-unlabeled-sliders requires --audit-unlabeled-sliders", file=sys.stderr)
        return 2
    if args.fail_on_unlabeled_checkboxes and not args.audit_unlabeled_checkboxes:
        print("error: --fail-on-unlabeled-checkboxes requires --audit-unlabeled-checkboxes", file=sys.stderr)
        return 2
    if args.fail_on_unlabeled_radios and not args.audit_unlabeled_radios:
        print("error: --fail-on-unlabeled-radios requires --audit-unlabeled-radios", file=sys.stderr)
        return 2

    res = scan_ui_dir(Path(args.source_dir), include_controls=args.include_controls, exclude_dirs=args.exclude_dirs, include_egui=args.include_egui)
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
    if args.audit_placeholders or args.fail_on_placeholders:
        report["placeholder_audit"] = audit_placeholders(src_root, args.exclude_dirs)
    if args.audit_unwired_status_notes or args.fail_on_unwired_status_notes or args.max_unwired_status_notes is not None:
        report.update(audit_unwired_status_notes(src_root, args.exclude_dirs))
    if args.audit_unlabeled_inputs:
        report.update(audit_unlabeled_text_inputs(src_root, args.exclude_dirs))
    if args.audit_unlabeled_drag_values:
        report.update(audit_unlabeled_drag_values(src_root, args.exclude_dirs))
    if args.audit_unlabeled_combos:
        report.update(audit_unlabeled_combos(src_root, args.exclude_dirs))
    if args.audit_unlabeled_sliders:
        report.update(audit_unlabeled_sliders(src_root, args.exclude_dirs))
    if args.audit_unlabeled_checkboxes:
        report.update(audit_unlabeled_checkboxes(src_root, args.exclude_dirs))
    if args.audit_unlabeled_radios:
        report.update(audit_unlabeled_radios(src_root, args.exclude_dirs))
    if args.audit_scroll_shrink:
        report.update(audit_scroll_shrink(src_root, args.exclude_dirs))
    if args.audit_deprecated_egui:
        report.update(audit_deprecated_egui(src_root, args.exclude_dirs))
    if args.audit_panic_safety:
        report.update(audit_panic_safety(src_root, args.exclude_dirs))
    if args.audit_unsafe_code:
        report.update(audit_unsafe_code(src_root, args.exclude_dirs))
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

    if args.include_egui:
        egui_unwired = [it for it in unwired if it.get("source") == "egui"]
        egui_handled = [it for it in handled if it.get("source") == "egui"]
        egui_disabled = res.get("disabled", [])
        report["include_egui"] = True
        report["total_egui_unwired"] = len(egui_unwired)
        report["total_egui_handled"] = len(egui_handled)
        report["total_egui_bound_by_reference"] = sum(1 for it in egui_handled if it.get("reason") == "bound_by_reference")
        report["total_egui_disabled_by_design"] = len(egui_disabled)
        report["egui_unwired_by_reason"] = dict(sorted(Counter(it.get("reason", "") for it in egui_unwired).items()))
        report["egui_unwired_by_call"] = dict(sorted(Counter(it.get("egui_call", "") for it in egui_unwired).items()))
        report["egui_unwired_items"] = [
            {k: it.get(k, "") for k in ("file", "line", "egui_call", "label", "reason")}
            for it in sorted(egui_unwired, key=lambda x: (x["file"], x["line"]))
        ][:UNWIRED_ITEMS_LIMIT]
        report["egui_disabled_by_design_items"] = [
            {k: it.get(k, "") for k in ("file", "line", "egui_call", "label")}
            for it in sorted(egui_disabled, key=lambda x: (x["file"], x["line"]))
        ][:UNWIRED_ITEMS_LIMIT]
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

    if args.audit_control_style:
        report["control_style_consistency"] = audit_control_style(
            src_root, args.styled_prefix, ["win32_dlg.rs", *args.exclude_style_files], args.exclude_dirs,
            only_styled_files=args.only_styled_files)

    if args.menus_rs:
        if args.dialogs_rs:
            dispatch_sources = [Path(args.dialogs_rs)]
        else:
            dispatch_sources = [f for f in rs_files if f.name == "dialogs.rs"] or list(rs_files)
        report.update(audit_menu_dialog_dispatch(Path(args.menus_rs), dispatch_sources))
    elif args.fail_on_missing_dialog_dispatch:
        print("error: --fail-on-missing-dialog-dispatch requires --menus-rs", file=sys.stderr)
        return 2

    if args.audit_dialog_visual_coverage or args.emit_missing_capture_plan:
        if not args.visual_report:
            print("error: --audit-dialog-visual-coverage requires --visual-report", file=sys.stderr)
            return 2
        if args.dialogs_rs:
            cov_sources = [Path(args.dialogs_rs)]
        else:
            cov_sources = [f for f in rs_files if f.name == "dialogs.rs"] or list(rs_files)
        try:
            cov = audit_dialog_visual_coverage(cov_sources, Path(args.visual_report))
        except (OSError, ValueError) as e:
            print(f"error: cannot read --visual-report: {e}", file=sys.stderr)
            return 2
        report["dialog_visual_coverage"] = cov
        if args.emit_missing_capture_plan:
            plan_path = Path(args.emit_missing_capture_plan)
            plan_path.parent.mkdir(parents=True, exist_ok=True)
            plan_path.write_text(json.dumps(build_missing_capture_plan(cov["missing_visual_audit_dialogs"]),
                                            ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    if args.markdown:
        md_path = Path(args.markdown)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(report), encoding="utf-8")
    print(text)
    if args.fail_on_regression and regressions:
        return 1
    if args.fail_on_placeholders and report.get("placeholder_audit", {}).get("count", 0) > 0:
        count = report["placeholder_audit"]["count"]
        print(f"unfinished UI placeholders found: {count}", file=sys.stderr)
        return 1
    unwired_status_count = report.get("unwired_status_notes_count", 0)
    if args.fail_on_unwired_status_notes and unwired_status_count > 0:
        print(f"unwired runtime status notes found: {unwired_status_count}", file=sys.stderr)
        return 1
    if args.max_unwired_status_notes is not None and unwired_status_count > args.max_unwired_status_notes:
        print(f"unwired runtime status notes {unwired_status_count} exceed maximum {args.max_unwired_status_notes}", file=sys.stderr)
        return 1
    if args.fail_on_scroll_shrink and report.get("unbounded_scroll_shrink_count", 0) > 0:
        count = report["unbounded_scroll_shrink_count"]
        print(f"unbounded vertical scroll shrink chains found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_deprecated_egui and report.get("deprecated_egui_count", 0) > 0:
        count = report["deprecated_egui_count"]
        print(f"deprecated egui API calls found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_panic_safety and report.get("panic_safety_violations_count", 0) > 0:
        count = report["panic_safety_violations_count"]
        print(f"panic-safety violations found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unsafe_code and report.get("unsafe_code_violations_count", 0) > 0:
        count = report["unsafe_code_violations_count"]
        print(f"unsafe-code violations found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unlabeled_inputs and report.get("unlabeled_text_inputs_count", 0) > 0:
        count = report["unlabeled_text_inputs_count"]
        print(f"unlabeled TextEdit inputs found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unlabeled_drag_values and report.get("unlabeled_drag_values_count", 0) > 0:
        count = report["unlabeled_drag_values_count"]
        print(f"unlabeled DragValue controls found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unlabeled_combos and report.get("unlabeled_combos_count", 0) > 0:
        count = report["unlabeled_combos_count"]
        print(f"unlabeled ComboBox controls found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unlabeled_sliders and report.get("unlabeled_sliders_count", 0) > 0:
        count = report["unlabeled_sliders_count"]
        print(f"unlabeled Slider controls found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unlabeled_checkboxes and report.get("unlabeled_checkboxes_count", 0) > 0:
        count = report["unlabeled_checkboxes_count"]
        print(f"unlabeled checkbox controls found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_unlabeled_radios and report.get("unlabeled_radios_count", 0) > 0:
        count = report["unlabeled_radios_count"]
        print(f"unlabeled radio controls found: {count}", file=sys.stderr)
        return 1
    if args.fail_on_missing_dialog_dispatch and report.get("missing_dialog_dispatches_count", 0) > 0:
        print(f'missing dialog dispatch: {", ".join(report["missing_dialog_dispatches"])}', file=sys.stderr)
        return 2
    if args.fail_on_legacy_controls and args.audit_control_style and report["control_style_consistency"]["legacy_count"] > 0:
        return 2
    if args.audit_control_style and args.min_style_consistency_pct is not None:
        audit = report["control_style_consistency"]
        if audit["consistency_pct"] < args.min_style_consistency_pct:
            locs = ", ".join(f'{r["file"]}:{r["line"]}' for r in audit["unmigrated_locations"])
            print(f'control style regression: consistency {audit["consistency_pct"]}% < {args.min_style_consistency_pct}%; '
                  f'unmigrated ({audit["legacy_count"]}): {locs}', file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
