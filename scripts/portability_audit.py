#!/usr/bin/env python3
"""Generic Toolkit Portability Auditor & Path Normalizer (`portability-audit`).

Scans any skill, script collection, or repository for machine-specific absolute
paths (e.g., `C:\\Users\\<user>\\...`, `D:\\<project>\\...`, `/Users/<user>/...`,
`/home/<user>/...`) that break portability across machines, and optionally
normalizes documentation/instructions (`SKILL.md`, `README.md`) to portable
placeholders (`<TOOLKIT_DIR>`, `<TARGET_WORKSPACE>`, `<APP_ROOT>`, `<UNPACKED_ROOT>`).
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


_ABS_PATH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("windows_user_path", re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:\\Users\\[A-Za-z0-9_.-]+(?:\\[^\s`'\"<>|]+)*")),
    ("windows_non_system_drive", re.compile(r"(?<![A-Za-z0-9_])[D-Z]:\\(?![nrt]\b)(?:[A-Za-z0-9_.-]+\\)*[A-Za-z0-9_.-]{2,}")),
    ("posix_home_path", re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9_.-]+(?:/[^\s`'\"<>|]+)*")),
]

_PORTABLE_REWRITES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"C:\\Users\\[A-Za-z0-9_.-]+\\\.gemini\\config\\skills\\desktop-app-toolkit", re.IGNORECASE),
        "<TOOLKIT_DIR>",
    ),
    (
        re.compile(r"C:/Users/[A-Za-z0-9_.-]+/\.gemini/config/skills/desktop-app-toolkit", re.IGNORECASE),
        "<TOOLKIT_DIR>",
    ),
    (
        re.compile(r"[A-Za-z]:\\aiwcad-private\\toolkit-evolution\\desktop-app-toolkit", re.IGNORECASE),
        "<TOOLKIT_DIR>",
    ),
    (
        re.compile(r"[A-Za-z]:\\aiwcad-private", re.IGNORECASE),
        "<TARGET_WORKSPACE>",
    ),
    (
        re.compile(r"[A-Za-z]:\\AutoCAD2027_unpacked", re.IGNORECASE),
        "<UNPACKED_ROOT>",
    ),
    (
        re.compile(r"[A-Za-z]:\\AutoCAD2027_rust_workspace", re.IGNORECASE),
        "<RUST_WORKSPACE>",
    ),
    (
        re.compile(r"[A-Za-z]:\\AutoCAD2027\\AutoCAD 2027", re.IGNORECASE),
        "<APP_ROOT>",
    ),
    (
        re.compile(r"[A-Za-z]:\\AutoCAD2027", re.IGNORECASE),
        "<APP_INSTALL_DIR>",
    ),
    (
        re.compile(r"[A-Za-z]:\\desktop-app-toolkit", re.IGNORECASE),
        "<TOOLKIT_DIR>",
    ),
    (
        re.compile(r"C:\\Users\\[A-Za-z0-9_.-]+", re.IGNORECASE),
        "<USER_HOME>",
    ),
]

_SKIP_DIRS = {".git", "bin", "obj", "target", "__pycache__", "node_modules"}
_SCAN_EXTS = {".py", ".ps1", ".sh", ".md", ".json", ".toml", ".yaml", ".yml"}
_ENCODING_SCAN_EXTS = {".py", ".md", ".rs", ".tsv", ".json", ".toml"}


def scan_portability(root: Path, *, include_docs: bool = True) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    by_file: dict[str, int] = {}

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        ext = p.suffix.lower()
        if ext not in _SCAN_EXTS:
            continue
        if not include_docs and ext == ".md":
            continue
        rel = p.relative_to(root).as_posix()
        try:
            text = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for kind, pat in _ABS_PATH_PATTERNS:
                for m in pat.finditer(line):
                    val = m.group(0)
                    # Ignore regex/example comments inside portability_audit itself
                    if rel.endswith("portability_audit.py"):
                        continue
                    by_file[rel] = by_file.get(rel, 0) + 1
                    if len(findings) < 500:
                        findings.append({
                            "file": rel,
                            "line": lineno,
                            "kind": kind,
                            "match": val,
                        })

    return {
        "schema": "toolkit-portability-audit-v1",
        "root": str(root),
        "summary": {
            "files_with_hardcoded_paths": len(by_file),
            "total_occurrences": sum(by_file.values()),
            "portable": len(by_file) == 0,
        },
        "by_file": dict(sorted(by_file.items(), key=lambda kv: -kv[1])),
        "sample_findings": findings[:100],
    }


def rewrite_file_portable(path: Path) -> int:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    new_text = text
    total = 0
    for pat, repl in _PORTABLE_REWRITES:
        new_text, count = pat.subn(repl, new_text)
        total += count
    if total > 0:
        path.write_text(new_text, encoding="utf-8", newline="\n")
    return total


def scan_encoding_corruptions(root: Path) -> list[dict[str, Any]]:
    corruptions: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in _ENCODING_SCAN_EXTS:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            data = path.read_bytes()
        except OSError:
            continue

        decoded = data.decode("utf-8", errors="replace")
        lines = decoded.splitlines()
        invalid_lines: set[int] = set()
        offset = 0
        for raw_line in data.splitlines(keepends=True):
            try:
                raw_line.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                invalid_lines.add(offset + 1)
            offset += raw_line.count(b"\n")

        def add(line_no: int, reason: str, snippet: str) -> None:
            corruptions.append({"file": rel, "line": line_no, "reason": reason, "snippet": snippet[:160]})

        for line_no in sorted(invalid_lines):
            line = lines[line_no - 1] if line_no <= len(lines) else ""
            add(line_no, "invalid_utf8", line)
        for line_no, line in enumerate(lines, start=1):
            if "\ufffd" in line:
                add(line_no, "replacement_character", line)
            if re.search(r"\?{4,}", line):
                add(line_no, "consecutive_question_marks", line)
    return corruptions


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="Toolkit or repo directory to audit")
    parser.add_argument("--scripts-only", action="store_true", help="Only audit executable scripts/configs (skip .md)")
    parser.add_argument("--rewrite-file", type=Path, action="append", default=[], help="Normalize hardcoded paths in specific file(s)")
    parser.add_argument("--output-report", type=Path, default=None)
    parser.add_argument("--fail-on-hardcoded", action="store_true")
    parser.add_argument("--audit-encoding", action="store_true", help="Audit target text files for UTF-8 corruption")
    parser.add_argument("--fail-on-encoding-corruption", action="store_true", help="Fail when encoding corruption is found (also enables the audit)")
    args = parser.parse_args()

    rewrites: dict[str, int] = {}
    for rf in args.rewrite_file:
        rp = rf.resolve(strict=True)
        rewrites[str(rp)] = rewrite_file_portable(rp)

    report = scan_portability(args.root.resolve(strict=True), include_docs=not args.scripts_only)
    if args.audit_encoding or args.fail_on_encoding_corruption:
        encoding_corruptions = scan_encoding_corruptions(args.root.resolve(strict=True))
        report["encoding_corruptions_count"] = len(encoding_corruptions)
        report["encoding_corruptions"] = encoding_corruptions
    if rewrites:
        report["rewrites"] = rewrites

    if args.output_report is not None:
        args.output_report.parent.mkdir(parents=True, exist_ok=True)
        args.output_report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps(report["summary"], indent=2, ensure_ascii=False))
    if args.fail_on_hardcoded and not report["summary"]["portable"]:
        return 1
    if args.fail_on_encoding_corruption and report["encoding_corruptions_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
