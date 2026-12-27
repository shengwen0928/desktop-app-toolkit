#!/usr/bin/env python3
"""Generic i18n parity auditor (`i18n-parity-auditor`).

Extends `asset_i18n_sync.audit_ui_keys` (UI macros such as `tl!`/`tr`/`i18n::t`)
with an optional second source category: command/back-end spec `label` fields
found in extra source directories (e.g. an engine crate's command registry).

Without `--extra-source-dirs` the report is identical to
`asset-i18n-sync --audit-ui-dir` (same schema, same keys).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

if __package__:
    from .asset_i18n_sync import (
        _unescape_rust,
        audit_ui_keys,
        collect_ui_keys,
        is_test_path,
        load_tsv_keys,
        strip_cfg_test_blocks,
    )
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from rust_generators.asset_i18n_sync import (
        _unescape_rust,
        audit_ui_keys,
        collect_ui_keys,
        is_test_path,
        load_tsv_keys,
        strip_cfg_test_blocks,
    )

DEFAULT_LABEL_REGEX = r'\blabel:\s*"((?:[^"\\]|\\.)*)"'


def split_dirs(values: list[str] | None) -> list[Path]:
    """Flatten repeated and comma-separated `--extra-source-dirs` values."""
    out: list[Path] = []
    for v in values or []:
        for part in v.split(","):
            part = part.strip()
            if part:
                out.append(Path(part))
    return out


DEFAULT_LABEL_REGEXES = [
    DEFAULT_LABEL_REGEX,
    r'\b[A-Za-z_][A-Za-z0-9_]*Spec::new\s*\(\s*"(?:[^"\\]|\\.)*"\s*,\s*"((?:[^"\\]|\\.)*)"',
]
DEFAULT_MENU_ARRAY_REGEX = r"\.\s*menu\s*\(\s*&\[([^\]]+)\]"
_COMMAND_SPEC_LABEL_RX = re.compile(
    r'\bCommandSpec::new\s*\(\s*"(?:[^"\\]|\\.)*"\s*,\s*"((?:[^"\\]|\\.)*)"'
)
_QUOTED_RX = re.compile(r'"((?:[^"\\]|\\.)*)"')


def collect_command_labels(
    dirs: list[Path],
    label_regex: str | list[str],
    menu_array_regex: str | None = None,
) -> dict[str, set[str]]:
    """Map each command label / menu path segment found in `dirs` to the files declaring it."""
    patterns = [label_regex] if isinstance(label_regex, str) else list(label_regex)
    rxs = [re.compile(p) for p in patterns]
    menu_rx = re.compile(menu_array_regex) if menu_array_regex else None
    labels: dict[str, set[str]] = {}
    for root in dirs:
        root = root.resolve(strict=True)
        for rs in sorted(root.rglob("*.rs")):
            rel = rs.relative_to(root)
            if is_test_path(rel):
                continue
            text = strip_cfg_test_blocks(rs.read_text(encoding="utf-8-sig", errors="replace"))
            where = f"{root.name}/{rel.as_posix()}"
            for rx in rxs:
                for m in rx.finditer(text):
                    label = _unescape_rust(m.group(1))
                    if label.strip():
                        labels.setdefault(label, set()).add(where)
            if menu_rx is not None:
                for m in menu_rx.finditer(text):
                    body = m.group(1) if menu_rx.groups >= 1 else m.group(0)
                    for q in _QUOTED_RX.finditer(body):
                        seg = _unescape_rust(q.group(1))
                        if seg.strip():
                            labels.setdefault(seg, set()).add(where)
    return labels


def audit_cmd_labels(cmd_dir: Path, tsv_path: Path) -> dict[str, Any]:
    """Audit unique CommandSpec display labels and menu path segments."""
    root = cmd_dir.resolve(strict=True)
    labels: set[str] = set()
    for rs in sorted(root.rglob("*.rs")):
        if is_test_path(rs.relative_to(root)):
            continue
        text = strip_cfg_test_blocks(rs.read_text(encoding="utf-8-sig", errors="replace"))
        for match in _COMMAND_SPEC_LABEL_RX.finditer(text):
            label = _unescape_rust(match.group(1))
            if label.strip():
                labels.add(label)
        for match in re.finditer(DEFAULT_MENU_ARRAY_REGEX, text):
            for quoted in _QUOTED_RX.finditer(match.group(1)):
                segment = _unescape_rust(quoted.group(1))
                if segment.strip():
                    labels.add(segment)
    have = load_tsv_keys(tsv_path)
    missing = sorted(label for label in labels if label not in have)
    return {
        "cmd_labels_total": len(labels),
        "cmd_labels_translated": len(labels) - len(missing),
        "cmd_labels_missing_count": len(missing),
        "cmd_labels_missing": missing,
    }


UI_WIDGET_CALLS = ("show_dialog", "group_box", "button", "checkbox", "radio_value", "label", "strong", "hint_text", "on_hover_text")
_WIDGET_CALL_RX = re.compile(r"\b(" + "|".join(UI_WIDGET_CALLS) + r")\s*\(")
_NON_ASCII_RX = re.compile(r"[^\x00-\x7f]")


def _call_args(text: str, start: int) -> tuple[list[tuple[int, str]], int]:
    """Split the balanced call args at `start` (just after `(`) into (offset, text) top-level args."""
    args: list[tuple[int, str]] = []
    depth, i, arg_start, n = 1, start, start, len(text)
    while i < n and depth > 0:
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append((arg_start, text[arg_start:i]))
        elif c == "," and depth == 1:
            args.append((arg_start, text[arg_start:i]))
            arg_start = i + 1
        i += 1
    return args, i


def audit_hardcoded_ui_strings(
    ui_dir: Path, limit: int = 50, file_filter: str | None = None
) -> dict[str, Any]:
    """Find non-ASCII string literals passed directly to UI widget calls (bypassing translation).

    With `file_filter`, also lists every hit whose relative path contains the substring
    (`hardcoded_ui_strings_filtered`); totals stay global.
    """
    root = ui_dir.resolve(strict=True)
    count = 0
    samples: list[dict[str, Any]] = []
    filtered: list[dict[str, Any]] = []
    per_file: dict[str, int] = {}
    direct_rx = re.compile(r'^\s*&?\s*"((?:[^"\\]|\\.)*)"\s*$', re.S)
    for rs in sorted(root.rglob("*.rs")):
        rel = rs.relative_to(root)
        if is_test_path(rel):
            continue
        text = strip_cfg_test_blocks(rs.read_text(encoding="utf-8-sig", errors="replace"))
        for m in _WIDGET_CALL_RX.finditer(text):
            line_start = text.rfind("\n", 0, m.start()) + 1
            if text[line_start:m.start()].lstrip().startswith("//"):
                continue
            args, _ = _call_args(text, m.end())
            for off, arg in args:
                dm = direct_rx.match(arg)
                if not dm:
                    continue
                lit = _unescape_rust(dm.group(1))
                if not _NON_ASCII_RX.search(lit):
                    continue
                # Pure symbols/arrows/ellipsis carry no natural language to translate.
                if not any(ord(ch) > 127 and ch.isalpha() for ch in lit):
                    continue
                count += 1
                key = f"{root.name}/{rel.as_posix()}"
                per_file[key] = per_file.get(key, 0) + 1
                want_filtered = file_filter is not None and file_filter in rel.as_posix()
                if len(samples) < limit or want_filtered:
                    quote = text.index('"', off)
                    entry = {
                        "file": key,
                        "line": text.count("\n", 0, quote) + 1,
                        "text": lit,
                    }
                    if len(samples) < limit:
                        samples.append(entry)
                    if want_filtered:
                        filtered.append({**entry, "widget": m.group(1)})
    result = {
        "hardcoded_ui_strings_count": count,
        "hardcoded_ui_strings_sample": samples,
        "hardcoded_ui_strings_by_file": [
            {"file": f, "count": c} for f, c in sorted(per_file.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "hardcoded_ui_widget_calls": list(UI_WIDGET_CALLS),
    }
    if file_filter is not None:
        result["hardcoded_ui_strings_filtered"] = [
            {k: e[k] for k in ("file", "line", "widget", "text")}
            for e in sorted(filtered, key=lambda e: (e["file"], e["line"]))
        ]
    return result


_T_CALL_RX = re.compile(r'(?<![A-Za-z0-9_])(?:i18n::)?t\(\s*"((?:[^"\\]|\\.)*)"\s*\)')
_TL_MACRO_RX = re.compile(r'(?<![A-Za-z0-9_])tl!\(\s*"((?:[^"\\]|\\.)*)"')
_TF_MACRO_RX = re.compile(r'(?<![A-Za-z0-9_])(?:crate::)?tf!\(\s*"((?:[^"\\]|\\.)*)"')


def audit_t_calls(ui_dir: Path, tsv_path: Path, limit: int = 50) -> dict[str, Any]:
    """Find literal translation calls and translation macro keys absent from the TSV."""
    root = ui_dir.resolve(strict=True)
    have = load_tsv_keys(tsv_path)
    used: set[str] = set()
    for rs in sorted(root.rglob("*.rs")):
        if is_test_path(rs.relative_to(root)):
            continue
        text = strip_cfg_test_blocks(rs.read_text(encoding="utf-8-sig", errors="replace"))
        for rx in (_T_CALL_RX, _TL_MACRO_RX, _TF_MACRO_RX):
            for m in rx.finditer(text):
                line_start = text.rfind("\n", 0, m.start()) + 1
                if text[line_start:m.start()].lstrip().startswith("//"):
                    continue
                key = _unescape_rust(m.group(1))
                if key.strip():
                    used.add(key)
    missing = sorted(k for k in used if k not in have)
    return {
        "t_call_keys_count": len(used),
        "t_call_missing_keys_count": len(missing),
        "t_call_missing_keys": missing[:limit],
    }


def find_duplicate_keys(tsv_path: Path, limit: int = 50) -> tuple[int, list[dict[str, Any]]]:
    """Detect repeated (context, key) entries; returns (total count, first `limit` entries)."""
    seen: dict[tuple[str, str], list[int]] = {}
    text = tsv_path.read_text(encoding="utf-8-sig", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 3:
            ident = (parts[0], parts[1])
        elif len(parts) == 2:
            ident = ("", parts[0])
        else:
            continue
        seen.setdefault(ident, []).append(lineno)
    dups = [
        {"context": c, "key": k, "lines": lines}
        for (c, k), lines in seen.items()
        if len(lines) > 1
    ]
    return len(dups), dups[:limit]


def audit(
    ui_dir: Path,
    tsv_path: Path,
    extra_dirs: list[Path],
    label_regex: str | list[str],
    menu_array_regex: str | None = None,
) -> dict[str, Any]:
    label_regexes = [label_regex] if isinstance(label_regex, str) else list(label_regex)
    report = audit_ui_keys(ui_dir, tsv_path)
    dup_count, dup_list = find_duplicate_keys(tsv_path)
    report["duplicate_keys_count"] = dup_count
    report["duplicate_keys"] = dup_list
    if not extra_dirs:
        return report

    have = load_tsv_keys(tsv_path)
    ui_used = collect_ui_keys(ui_dir)
    labels = collect_command_labels(extra_dirs, label_regexes, menu_array_regex)
    missing_ui = sorted(k for k in ui_used if k not in have)
    # A label already used as a UI key is reported once, under the UI category.
    missing_cmd = sorted(k for k in labels if k not in have and k not in ui_used)
    cmd_by_file: dict[str, list[str]] = {}
    for k in missing_cmd:
        for f in sorted(labels[k]):
            cmd_by_file.setdefault(f, []).append(k)

    union = set(ui_used) | set(labels)
    missing_all = set(missing_ui) | set(missing_cmd)
    total = len(union)
    report.update(
        {
            "schema": "toolkit-i18n-parity-audit-v2",
            "total_ui_keys": len(ui_used),
            "total_command_labels": len(labels),
            "total_keys": total,
            "translated_keys": total - len(missing_all),
            "missing_keys_count": len(missing_all),
            "missing_ui_keys_count": len(missing_ui),
            "missing_command_labels_count": len(missing_cmd),
            "coverage_pct": round(100.0 * (total - len(missing_all)) / total, 2) if total else 100.0,
            "missing_keys_sample": sorted(missing_all)[:50],
            "missing_ui_keys": missing_ui,
            "missing_command_labels": missing_cmd,
            "missing_command_labels_by_file": dict(sorted(cmd_by_file.items())),
            "extra_source_dirs": [p.name for p in extra_dirs],
            "label_regex": label_regexes[0] if label_regexes else "",
            "label_regexes": label_regexes,
            "menu_array_regex": menu_array_regex,
        }
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-ui-dir", type=Path, required=True)
    parser.add_argument("--tsv", type=Path, required=True)
    parser.add_argument("--extra-tsv", type=Path, action="append", default=[],
                        help="Also audit another locale TSV for UI key coverage; repeatable.")
    parser.add_argument("--audit-cmd-labels-dir", type=Path, default=None,
                        help="Recursively audit CommandSpec display labels and .menu path segments in Rust files.")
    parser.add_argument("--fail-on-missing-cmd-labels", action="store_true",
                        help="With --audit-cmd-labels-dir: exit 2 when command/menu labels are missing from the TSV.")
    parser.add_argument("--output-report", "--output-json", dest="output_report", type=Path, required=True)
    parser.add_argument(
        "--extra-source-dirs",
        action="append",
        default=None,
        help="Extra source dirs scanned for command labels; repeatable or comma-separated.",
    )
    parser.add_argument(
        "--label-regex",
        action="append",
        default=None,
        help="Regex with one capture group for the label literal; repeatable "
        f"(default: {DEFAULT_LABEL_REGEXES}).",
    )
    parser.add_argument(
        "--menu-array-regex",
        default=DEFAULT_MENU_ARRAY_REGEX,
        help="Regex whose first group holds a menu path array; every non-empty "
        "double-quoted string inside is collected (default: %(default)s).",
    )
    parser.add_argument(
        "--fail-on-duplicates",
        action="store_true",
        help="Exit 1 when the TSV has duplicate (context, key) entries (default: off).",
    )
    parser.add_argument(
        "--audit-hardcoded-ui-strings",
        action="store_true",
        help="Also report non-ASCII string literals passed directly to UI widget calls "
        f"({', '.join(UI_WIDGET_CALLS)}) instead of the translation helper.",
    )
    parser.add_argument(
        "--ui-src-dir",
        type=Path,
        default=None,
        help="Directory scanned by --audit-hardcoded-ui-strings (default: --audit-ui-dir).",
    )
    parser.add_argument(
        "--max-hardcoded-ui-strings",
        type=int,
        default=None,
        help="With --audit-hardcoded-ui-strings: exit 2 (after writing the report) when the "
        "hardcoded UI string count exceeds this value (default: no gate).",
    )
    parser.add_argument(
        "--hardcoded-file-filter",
        metavar="SUBSTRING",
        default=None,
        help="With --audit-hardcoded-ui-strings: also emit hardcoded_ui_strings_filtered (all hits "
        "whose relative path contains SUBSTRING); global totals are unchanged.",
    )
    parser.add_argument(
        "--audit-t-calls",
        action="store_true",
        help="Also report literal t(\"...\") / i18n::t(\"...\") and tl!(\"...\") / tf!(\"...\") keys missing from the TSV "
        "(scans --ui-src-dir, default --audit-ui-dir).",
    )
    parser.add_argument(
        "--fail-on-missing-t-keys",
        action="store_true",
        help="With --audit-t-calls: exit 2 (after writing the report) when t_call_missing_keys_count > 0.",
    )
    parser.add_argument(
        "--markdown",
        type=Path,
        default=None,
        help="Optional Markdown summary path; lists top files with hardcoded UI strings when present.",
    )
    parser.add_argument(
        "--min-coverage-pct",
        type=float,
        default=None,
        help="Exit 2 (after writing the report) when coverage_pct is below this value (default: no gate).",
    )
    args = parser.parse_args()
    if args.max_hardcoded_ui_strings is not None:
        if args.max_hardcoded_ui_strings < 0:
            parser.error("--max-hardcoded-ui-strings must be >= 0")
        if not args.audit_hardcoded_ui_strings:
            parser.error("--max-hardcoded-ui-strings requires --audit-hardcoded-ui-strings")

    if args.fail_on_missing_t_keys and not args.audit_t_calls:
        parser.error("--fail-on-missing-t-keys requires --audit-t-calls")

    if args.fail_on_missing_cmd_labels and args.audit_cmd_labels_dir is None:
        parser.error("--fail-on-missing-cmd-labels requires --audit-cmd-labels-dir")

    if args.hardcoded_file_filter is not None and not args.audit_hardcoded_ui_strings:
        parser.error("--hardcoded-file-filter requires --audit-hardcoded-ui-strings")

    label_regexes = args.label_regex or list(DEFAULT_LABEL_REGEXES)
    for pattern in label_regexes:
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            parser.error(f"invalid --label-regex: {exc}")
        if rx.groups < 1:
            parser.error("--label-regex needs one capture group")
    menu_regex = args.menu_array_regex or None
    if menu_regex:
        try:
            re.compile(menu_regex)
        except re.error as exc:
            parser.error(f"invalid --menu-array-regex: {exc}")

    extra = split_dirs(args.extra_source_dirs)
    report = audit(
        args.audit_ui_dir.resolve(strict=True),
        args.tsv.resolve(strict=True),
        extra,
        label_regexes,
        menu_regex,
    )
    if args.extra_tsv:
        ui_keys = set(collect_ui_keys(args.audit_ui_dir.resolve(strict=True)))
        extra_reports = []
        total_extra_duplicates = 0
        total_extra_missing_cmd_labels = 0
        for extra_tsv in args.extra_tsv:
            extra_tsv = extra_tsv.resolve(strict=True)
            have = load_tsv_keys(extra_tsv)
            missing = sorted(ui_keys - have)
            duplicate_count, _ = find_duplicate_keys(extra_tsv)
            entry = {
                "tsv": str(extra_tsv),
                "duplicate_keys_count": duplicate_count,
                "missing_keys_count": len(missing),
                "coverage_pct": round(100.0 * (len(ui_keys) - len(missing)) / len(ui_keys), 2)
                if ui_keys else 100.0,
            }
            total_extra_duplicates += duplicate_count
            if args.audit_cmd_labels_dir is not None:
                cmd_report = audit_cmd_labels(args.audit_cmd_labels_dir, extra_tsv)
                entry["cmd_labels_missing_count"] = cmd_report["cmd_labels_missing_count"]
                entry["cmd_labels_missing"] = cmd_report["cmd_labels_missing"]
                total_extra_missing_cmd_labels += cmd_report["cmd_labels_missing_count"]
            extra_reports.append(entry)
        report["extra_tsvs"] = extra_reports
        report["extra_tsvs_total_duplicates"] = total_extra_duplicates
        report["extra_tsvs_total_missing_cmd_labels"] = total_extra_missing_cmd_labels
    if args.audit_hardcoded_ui_strings:
        report.update(
            audit_hardcoded_ui_strings(
                (args.ui_src_dir or args.audit_ui_dir), file_filter=args.hardcoded_file_filter
            )
        )
    if args.audit_t_calls:
        report.update(audit_t_calls(args.ui_src_dir or args.audit_ui_dir, args.tsv.resolve(strict=True)))
    if args.audit_cmd_labels_dir is not None:
        report.update(audit_cmd_labels(args.audit_cmd_labels_dir, args.tsv.resolve(strict=True)))
    args.output_report.parent.mkdir(parents=True, exist_ok=True)
    args.output_report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.markdown is not None:
        md = ["# i18n Parity Audit", ""]
        for k in ("coverage_pct", "missing_keys_count", "duplicate_keys_count", "hardcoded_ui_strings_count"):
            if k in report:
                md.append(f"- {k}: {report[k]}")
        by_file = report.get("hardcoded_ui_strings_by_file") or []
        if by_file:
            md += ["", "## Top Files with Hardcoded UI Strings", "", "| File | Count |", "| --- | ---: |"]
            for e in by_file[:10]:
                cell = e["file"].replace("|", "\\|")
                md.append(f"| {cell} | {e['count']} |")
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text("\n".join(md) + "\n", encoding="utf-8")
    skip = ("missing_keys_sample", "missing_by_file", "missing_ui_keys", "missing_command_labels", "missing_command_labels_by_file", "duplicate_keys", "hardcoded_ui_strings_sample", "hardcoded_ui_strings_by_file", "hardcoded_ui_strings_filtered", "t_call_missing_keys")
    print(json.dumps({k: v for k, v in report.items() if k not in skip}, indent=2, ensure_ascii=False))
    if args.fail_on_duplicates and report.get("duplicate_keys_count", 0) > 0:
        print(f"duplicate keys found: {report['duplicate_keys_count']}", file=sys.stderr)
        return 1
    if args.fail_on_duplicates and report.get("extra_tsvs_total_duplicates", 0) > 0:
        print(f"duplicate keys found in extra TSVs: {report['extra_tsvs_total_duplicates']}", file=sys.stderr)
        return 1
    if args.min_coverage_pct is not None:
        cov = report.get("coverage_pct", 100.0)
        if cov < args.min_coverage_pct:
            print(
                f"i18n coverage {cov}% is below min {args.min_coverage_pct}%",
                file=sys.stderr,
            )
            return 2
    if args.fail_on_missing_t_keys and report.get("t_call_missing_keys_count", 0) > 0:
        print(f"t() call keys missing from TSV: {report['t_call_missing_keys_count']}", file=sys.stderr)
        return 2
    if args.fail_on_missing_cmd_labels and report.get("cmd_labels_missing_count", 0) > 0:
        print(f"engine command/menu labels missing from TSV: {report['cmd_labels_missing_count']}", file=sys.stderr)
        return 2
    if args.fail_on_missing_cmd_labels and report.get("extra_tsvs_total_missing_cmd_labels", 0) > 0:
        print(f"engine command/menu labels missing from extra TSVs: {report['extra_tsvs_total_missing_cmd_labels']}", file=sys.stderr)
        return 2
    limit = args.max_hardcoded_ui_strings
    if args.audit_hardcoded_ui_strings and limit is not None:
        count = report.get("hardcoded_ui_strings_count", 0)
        if count > limit:
            print(
                f"hardcoded UI strings {count} exceed max {limit} (excess {count - limit})",
                file=sys.stderr,
            )
            for s in report.get("hardcoded_ui_strings_sample", [])[:10]:
                print(f"  {s['file']}:{s['line']}: {s['text']!r}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
