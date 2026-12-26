#!/usr/bin/env python3
"""Generic Unimplemented-Stub & Placeholder Closure Auditor.

100% portable (zero hardcoded paths). Scans a target codebase for explicit
stub/placeholder markers (``not available yet``, ``not yet implemented``,
``not supported yet``, ``todo!(``, ``unimplemented!(``, etc.), groups findings
by file and surrounding function/command, and optionally computes a closure
delta against a baseline JSON report.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_PATTERNS = [
    ("not_available_yet", re.compile(r"not\s+available\s+yet", re.IGNORECASE)),
    ("not_yet_implemented", re.compile(r"not\s+yet\s+implemented|not\s+implemented\s+yet", re.IGNORECASE)),
    ("not_supported_yet", re.compile(r"not\s+supported\s+yet", re.IGNORECASE)),
    ("rust_todo_macro", re.compile(r"\btodo!\s*\(")),
    ("rust_unimplemented_macro", re.compile(r"\bunimplemented!\s*\(")),
]

# Honest partial implementations: core logic exists but an honest boundary
# marker says rendering / application / wiring is still missing. Tracked
# separately so hard-stub totals (and their regression gates) stay unchanged.
PARTIAL_PATTERNS = [
    ("unrendered_overlay", re.compile(r"[\"']?\brendered[\"']?\s*:\s*false\b", re.IGNORECASE)),
    (
        "unapplied_geometry_modifier",
        re.compile(
            r"[\"']?\b[A-Za-z]*applied[\"']?\s*:\s*false\b|not\s+yet\s+applied",
            re.IGNORECASE,
        ),
    ),
    ("approximation", re.compile(r"\bapproximation\b|\bapproximated\b", re.IGNORECASE)),
    (
        "not_yet_wired_note",
        re.compile(r"not\s+yet\s+(?:wired|hooked(?:\s+up)?|connected|integrated|implemented)", re.IGNORECASE),
    ),
]

# JSON metadata `"note": "..."` lines explain honest partial boundaries on
# working commands rather than hard unimplemented stubs that refuse execution.
JSON_NOTE_RE = re.compile(r'^\s*["\']note["\']\s*:', re.IGNORECASE)

# Blocker scope: a stub whose message points at an online/cloud/account service
# cannot be closed by local Rust work; everything else is locally implementable.
EXTERNAL_SERVICE_RE = re.compile(
    r"online\s+service|online\s+(?:only|feature)|\bcloud\b|autodesk\s+account|\bsign[\s-]?in\b|\blog[\s-]?in\b",
    re.IGNORECASE,
)


def classify_blocker_scope(text: str) -> str:
    """Return ``external_service`` or ``local_implementable`` for a stub message."""
    return "external_service" if EXTERNAL_SERVICE_RE.search(text) else "local_implementable"


# Functional domains: (domain, path-keywords, message-keywords). Path keywords are
# checked first (first match wins); message keywords are the fallback.
DOMAIN_RULES = [
    ("analysis_geometry", ("analysis",), ("curvature", "draft angle", "zebra")),
    ("render_visual", ("quickview",), ("qvdrawing", "qvlayout", "newshot", "navsmotion", "allplay", "sequenceplay")),
    ("ucs_3d", ("ucs", "walk3d"), ("ucs", "world coordinate")),
    ("exchange_import", ("exchange", "dgn", "pdfimport", "import", "export"), ("import", "export", "dgn", "pdf", "step", "iges", "sat ", "fbx")),
    ("blocks_refedit", ("block", "refedit", "xref", "dynblock", "groups"), ("block", "refedit", "xref", "attribute")),
    ("surface_mesh", ("surface", "mesh", "cvspline", "polysolid"), ("surface", "mesh", "nurbs", "loft")),
    ("3d_modeling", ("modeling3d", "section", "flatshot", "print3d", "solid"), ("solid", "extrude", "revolve", "sweep", "boolean", "3d")),
    ("render_visual", ("render", "lighting", "materials", "viewstyle", "graphics_nav", "view"), ("render", "shade", "light", "material", "visual style", "viewport")),
    ("plotting_layout", ("plot", "layout", "publish", "sheet"), ("plot", "layout", "publish", "sheet set", "paper")),
    ("database_standards", ("dbconnect", "standards", "audit", "dimstyle", "table", "options", "settings"), ("database", "standard", "dbconnect", "sql", "odbc", "audit")),
]


def classify_domain(file: str, text: str) -> str:
    """Map a finding's file path and message to a generic functional domain."""
    low_file = file.lower()
    for domain, path_kw, _ in DOMAIN_RULES:
        if any(k in low_file for k in path_kw):
            return domain
    low_text = text.lower()
    for domain, _, msg_kw in DOMAIN_RULES:
        if any(k in low_text for k in msg_kw):
            return domain
    return "other"


def build_domain_breakdown(
    findings: List[Dict[str, Any]], partials: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Per-domain counts and function lists, sorted by total descending."""
    rows: Dict[str, Dict[str, Any]] = {}

    def row(domain: str) -> Dict[str, Any]:
        return rows.setdefault(
            domain,
            {"local_hard_stubs": 0, "external_service_stubs": 0, "honest_partials": 0, "total": 0, "items": []},
        )

    for it in findings:
        r = row(classify_domain(it["file"], it["snippet"]))
        key = "external_service_stubs" if it.get("blocker_scope") == "external_service" else "local_hard_stubs"
        r[key] += 1
        r["items"].append({"type": "hard_stub", "file": it["file"], "line": it["line"], "function": it["function"]})
    for it in partials:
        r = row(classify_domain(it["file"], it["snippet"]))
        r["honest_partials"] += 1
        r["items"].append({"type": "honest_partial", "file": it["file"], "line": it["line"], "function": it["function"]})
    for r in rows.values():
        r["total"] = r["local_hard_stubs"] + r["external_service_stubs"] + r["honest_partials"]
    ordered = sorted(rows.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    return dict(ordered)


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Stub Closure Report",
        "",
        f"- Total hard stubs: {report['total_stubs']} "
        f"(local {report['local_implementable_stubs_count']}, external {report['external_service_stubs_count']})",
        f"- Honest partials: {report.get('partial_impl_count', 0)}",
        "",
        "## Domain Backlog Summary",
        "",
        "| Domain | Local hard stubs | External-service stubs | Honest partials | Total |",
        "|---|---:|---:|---:|---:|",
    ]
    for dom, r in report["domain_breakdown"].items():
        lines.append(
            f"| {dom} | {r['local_hard_stubs']} | {r['external_service_stubs']} | {r['honest_partials']} | {r['total']} |"
        )
    lines += ["", "## Findings by Domain (file:line fn)", ""]
    for dom, r in report["domain_breakdown"].items():
        lines.append(f"### {dom} ({r['total']})")
        for it in r["items"]:
            lines.append(f"- [{it['type']}] `{it['file']}:{it['line']}` `fn {it['function']}`")
        lines.append("")
    delta = report.get("delta_vs_baseline")
    if delta:
        lines += ["## Closure Delta vs Baseline", ""]
        lines.append(
            f"- Hard stubs: {delta['baseline_hard_stubs']} -> {delta['current_hard_stubs']} "
            f"(delta {delta['delta_hard_stubs']:+d})"
        )
        lines.append(
            f"- Honest partials: {delta['baseline_honest_partials']} -> {delta['current_honest_partials']} "
            f"(delta {delta['delta_honest_partials']:+d})"
        )
        lines.append("")
        for title, key in (
            ("Closed hard stubs", "closed_hard_stubs"),
            ("Closed honest partials", "closed_honest_partials"),
            ("Newly added", "newly_added"),
        ):
            items = delta[key]
            lines.append(f"### {title} ({len(items)})")
            for it in items:
                tag = f"[{it['type']}] " if "type" in it else ""
                lines.append(f"- {tag}`{it['file']}:{it['line']}` `fn {it['function']}`")
            lines.append("")
    return "\n".join(lines) + "\n"


def _key_items(items: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict):
            continue
        fn = it.get("function", it.get("command_or_fn", ""))
        out.append({"file": it.get("file", ""), "function": fn, "line": it.get("line", 0)})
    return out


def _multiset_diff(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (removed_from_old, added_in_new) comparing by (file, function) multiset."""
    pool: Dict[tuple, List[Dict[str, Any]]] = {}
    for it in new:
        pool.setdefault((it["file"], it["function"]), []).append(it)
    removed: List[Dict[str, Any]] = []
    for it in old:
        bucket = pool.get((it["file"], it["function"]))
        if bucket:
            bucket.pop()
        else:
            removed.append(it)
    added = [it for bucket in pool.values() for it in bucket]
    added.sort(key=lambda i: (i["file"], i["line"], i["function"]))
    return removed, added


def build_delta_vs_baseline(
    base: Dict[str, Any], findings: List[Dict[str, Any]], partials: List[Dict[str, Any]]
) -> Dict[str, Any]:
    old_hard = _key_items(base.get("findings"))
    old_part = _key_items(base.get("partial_findings"))
    closed_hard, added_hard = _multiset_diff(old_hard, _key_items(findings))
    closed_part, added_part = _multiset_diff(old_part, _key_items(partials))
    newly = [dict(i, type="hard_stub") for i in added_hard] + [dict(i, type="honest_partial") for i in added_part]
    return {
        "baseline_hard_stubs": len(old_hard),
        "current_hard_stubs": len(findings),
        "baseline_honest_partials": len(old_part),
        "current_honest_partials": len(partials),
        "delta_hard_stubs": len(findings) - len(old_hard),
        "delta_honest_partials": len(partials) - len(old_part),
        "closed_hard_stubs": closed_hard,
        "closed_honest_partials": closed_part,
        "newly_added": newly,
    }


FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
CODE_EXTS = {".rs", ".py", ".ts", ".tsx", ".js", ".cpp", ".cc", ".c", ".h", ".hpp", ".cs"}


def strip_comments(line: str, ext: str, in_block_comment: bool) -> tuple[str, bool]:
    """Strip comments while preserving string literals; returns (code_only, in_block_comment)."""
    is_python = ext == ".py"
    allow_single_quote_str = ext in {".py", ".js", ".ts", ".tsx"}
    out: List[str] = []
    i = 0
    n = len(line)
    in_str: str | None = None
    while i < n:
        ch = line[i]
        if in_block_comment:
            if ch == "*" and i + 1 < n and line[i + 1] == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == '"' or (allow_single_quote_str and ch == "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if is_python and ch == "#":
            break
        if not is_python and ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                break
            if nxt == "*":
                in_block_comment = True
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out), in_block_comment


PARAMS_CALL_RE = re.compile(r"\.params\s*\(")
PARAMS_PROXIMITY_LINES = 5


def _inherit_adjacent_external_scope(file_findings: List[Dict[str, Any]]) -> None:
    """A ``.params(...)`` finding within 5 lines of an ``external_service`` finding
    in the same file and function belongs to the same command declaration, so it
    inherits ``external_service`` instead of ``local_implementable``."""
    anchors = [f for f in file_findings if f.get("blocker_scope") == "external_service"]
    if not anchors:
        return
    for item in file_findings:
        if item.get("blocker_scope") == "external_service":
            continue
        if not PARAMS_CALL_RE.search(str(item.get("snippet", ""))):
            continue
        if any(
            a.get("function") == item.get("function")
            and abs(int(a["line"]) - int(item["line"])) <= PARAMS_PROXIMITY_LINES
            for a in anchors
        ):
            item["blocker_scope"] = "external_service"


def scan_directory(source_dir: Path, include_tests: bool, exclude_dirs: List[str]) -> List[Dict[str, Any]]:
    """Hard-stub findings only (backward-compatible API)."""
    return scan_all(source_dir, include_tests, exclude_dirs)[0]


def scan_all(
    source_dir: Path, include_tests: bool, exclude_dirs: List[str]
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (hard_stub_findings, honest_partial_findings)."""
    findings: List[Dict[str, Any]] = []
    partials: List[Dict[str, Any]] = []
    if not source_dir.exists():
        return findings, partials
    exclude_set = {d.strip().strip("/\\").lower() for d in exclude_dirs if d.strip()}
    files = [source_dir] if source_dir.is_file() else sorted(source_dir.rglob("*"))
    for f in files:
        if not f.is_file() or f.suffix.lower() not in CODE_EXTS:
            continue
        rel = f.relative_to(source_dir).as_posix() if source_dir.is_dir() else f.name
        rel_parts = {p.lower() for p in Path(rel).parts[:-1]}
        if exclude_set and (rel_parts & exclude_set):
            continue
        if not include_tests and ("tests" in rel_parts or f.name == "tests.rs" or f.name.endswith("_test.rs")):
            continue
        try:
            lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        file_start = len(findings)
        ext = f.suffix.lower()
        is_python = ext == ".py"
        current_fn = "<module>"
        in_block_comment = False
        cfg_test_pending = False
        cfg_test_depth = 0
        for idx, line in enumerate(lines, start=1):
            code, in_block_comment = strip_comments(line, ext, in_block_comment)
            stripped = code.strip()
            if not include_tests and not is_python:
                if cfg_test_depth > 0:
                    cfg_test_depth += code.count("{") - code.count("}")
                    if cfg_test_depth < 0:
                        cfg_test_depth = 0
                    continue
                if cfg_test_pending:
                    if not stripped or stripped.startswith("#["):
                        continue
                    opens = code.count("{")
                    closes = code.count("}")
                    if opens > 0:
                        cfg_test_depth = max(0, opens - closes)
                        cfg_test_pending = False
                    elif ";" in code:
                        cfg_test_pending = False
                    continue
                if stripped.startswith("#[cfg(test)]"):
                    rest = stripped[len("#[cfg(test)]"):].strip()
                    if rest:
                        opens = rest.count("{")
                        closes = rest.count("}")
                        if opens > 0:
                            cfg_test_depth = max(0, opens - closes)
                        elif ";" not in rest:
                            cfg_test_pending = True
                    else:
                        cfg_test_pending = True
                    continue
            if not stripped:
                continue
            m_fn = FN_RE.match(code)
            if m_fn:
                current_fn = m_fn.group(1)
            hard_hit = False
            if not JSON_NOTE_RE.match(stripped):
                for kind, pat in DEFAULT_PATTERNS:
                    if pat.search(code):
                        findings.append(
                            {
                                "file": rel,
                                "line": idx,
                                "function": current_fn,
                                "kind": kind,
                                "snippet": stripped[:180],
                                "blocker_scope": classify_blocker_scope(stripped),
                            }
                        )
                        hard_hit = True
                        break
            if hard_hit:
                continue
            # Partial markers are often honest notes in comments, so match the raw line.
            for kind, pat in PARTIAL_PATTERNS:
                if pat.search(line):
                    partials.append(
                        {
                            "file": rel,
                            "line": idx,
                            "function": current_fn,
                            "kind": kind,
                            "snippet": line.strip()[:180],
                        }
                    )
                    break
        _inherit_adjacent_external_scope(findings[file_start:])
    return findings, partials


def build_action_plan(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group stub findings by file/module for targeted closure."""
    buckets: Dict[str, List[Dict[str, Any]]] = {}
    for item in findings:
        f = str(item.get("file", "unknown"))
        buckets.setdefault(f, []).append(item)
    plan: Dict[str, Any] = {}
    for mod in sorted(buckets, key=lambda k: (-len(buckets[k]), k)):
        items = buckets[mod]
        funcs = sorted({str(it.get("function", "<module>")) for it in items})
        plan[mod] = {
            "stub_count": len(items),
            "functions": funcs,
            "lines": [it.get("line") for it in items],
        }
    return plan


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit unimplemented stubs and placeholders across a codebase."
    )
    parser.add_argument("--source-dir", "--cmd-dir", dest="source_dir", required=True, help="Root directory or file to scan.")
    parser.add_argument("--group-by-domain", action="store_true", help="Accepted for clarity; domain_breakdown is always emitted.")
    parser.add_argument("--out-md", default="", help="Optional Markdown report output path (Domain Backlog Summary).")
    parser.add_argument("--include-tests", action="store_true", help="Include test modules/files in scan.")
    parser.add_argument("--exclude-dirs", nargs="*", default=[], help="Directory names to skip (e.g. parity_generated vendor).")
    parser.add_argument("--baseline", "--baseline-report", dest="baseline", default="", help="Optional previous JSON report to compute closure delta.")
    parser.add_argument("--emit-action-plan", action="store_true", help="Include per-file module action plan in the JSON report.")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if total_stubs increases compared to --baseline.")
    parser.add_argument("--output-report", "--out-json", dest="output_report", default="", help="Optional JSON report output path.")
    parser.add_argument("--no-partial", action="store_true", help="Disable honest partial-implementation tracking.")
    args = parser.parse_args(argv)

    if args.fail_on_regression and not args.baseline:
        print("error: --fail-on-regression requires --baseline", file=sys.stderr)
        return 2

    source_dir = Path(args.source_dir)
    findings, partials = scan_all(source_dir, include_tests=args.include_tests, exclude_dirs=args.exclude_dirs)
    by_kind = Counter(item["kind"] for item in findings)
    by_file = Counter(item["file"] for item in findings)

    by_scope = Counter(item["blocker_scope"] for item in findings)
    report: Dict[str, Any] = {
        "total_stubs": len(findings),
        "local_implementable_stubs_count": by_scope.get("local_implementable", 0),
        "external_service_stubs_count": by_scope.get("external_service", 0),
        "by_kind": dict(sorted(by_kind.items())),
        "top_files": [{"file": k, "count": v} for k, v in by_file.most_common(30)],
        "findings": findings,
    }
    # Additive detail sections (always emitted; existing keys unchanged).
    report["stubs_by_file"] = [
        {"file": k, "count": v} for k, v in sorted(by_file.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    report["stubs"] = [
        {
            "file": item["file"],
            "line": item["line"],
            "kind": item["kind"],
            "command_or_fn": item["function"],
            "message": item["snippet"][:120],
            "blocker_scope": item["blocker_scope"],
        }
        for item in findings
    ]
    if not args.no_partial:
        partial_by_kind = Counter(item["kind"] for item in partials)
        partial_by_file = Counter(item["file"] for item in partials)
        report["partial_impl_count"] = len(partials)
        report["partial_by_kind"] = dict(sorted(partial_by_kind.items()))
        report["partial_top_files"] = [{"file": k, "count": v} for k, v in partial_by_file.most_common(10)]
        report["partial_findings"] = partials
    report["domain_breakdown"] = build_domain_breakdown(findings, [] if args.no_partial else partials)
    if args.emit_action_plan:
        report["stubs_by_module"] = build_action_plan(findings)

    regressed = False
    if args.baseline:
        base_path = Path(args.baseline)
        if not base_path.is_file():
            print(f"error: baseline file not found: {base_path}", file=sys.stderr)
            return 2
        try:
            base_data = json.loads(base_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: invalid baseline JSON ({base_path}): {exc}", file=sys.stderr)
            return 2
        total_val = base_data.get("total_stubs") if isinstance(base_data, dict) else None
        if not isinstance(total_val, int) or isinstance(total_val, bool) or total_val < 0:
            print(f"error: baseline JSON must be an object with non-negative integer 'total_stubs': {base_path}", file=sys.stderr)
            return 2
        base_total = int(total_val)
        report["baseline_total_stubs"] = base_total
        report["closed_since_baseline"] = base_total - len(findings)
        if len(findings) > base_total:
            regressed = True
            report["regressions"] = [f"total_stubs increased from {base_total} to {len(findings)}"]
        report["delta_vs_baseline"] = build_delta_vs_baseline(
            base_data, findings, [] if args.no_partial else partials
        )

    if args.out_md:
        md = Path(args.out_md)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(render_markdown(report), encoding="utf-8")

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if args.fail_on_regression and regressed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
