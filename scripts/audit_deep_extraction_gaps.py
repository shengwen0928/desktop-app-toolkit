#!/usr/bin/env python3
"""Audit deep multi-route extraction gaps across a real application inventory.

Unlike a minimum-one-route evidence check, this auditor evaluates every file in
an `extraction-route-coverage-v1` inventory against ALL of its declared
`available_routes` across a set of `toolkit-extraction-run-v1` manifests (or a
pre-verified `extraction-run-evidence` audit JSON + extra manifests), reporting:
  1. Per-route candidate vs complete vs partial vs missing counts.
  2. PE 3-axis depth matrix (pe-static-inventory x pe-resource x code-decompile).
  3. Files still at shallow/preservation-only depth.
  4. Actionable size-sorted missing-target queues per route.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PE_EXTENSIONS = {".exe", ".dll", ".arx", ".crx", ".dbx", ".hdi", ".ocx", ".drv", ".xmx", ".ppi"}
SHALLOW_ROUTES = {
    "pe-static-inventory",
    "exact-source-bytes-preserver",
    "archive-identification-only",
    "asset-bytes-rust",
    "zero-byte-resource-preserver",
}


def load_run_statuses(
    manifests: list[Path],
    audit_json: Path | None,
) -> tuple[dict[str, dict[str, set[str]]], set[str], list[str]]:
    """Return mapping: relpath_lower -> route_id -> set of declared statuses, plus PE-resource-extracted file set."""
    file_routes: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    pe_rsrc_extracted: set[str] = set()
    sources_read: list[str] = []

    if audit_json is not None:
        data = json.loads(audit_json.read_text(encoding="utf-8-sig"))
        sources_read.append(str(audit_json.resolve()))
        for entry in data.get("files", []):
            rel = str(entry.get("relative_path", "")).casefold()
            for ev in entry.get("run_evidence", []):
                if ev.get("verified_run_evidence"):
                    rid = str(ev.get("route_id", ""))
                    st = str(ev.get("status_declared_by_runner", "unknown"))
                    if rid:
                        file_routes[rel][rid].add(st)
                    m_hint = str(ev.get("manifest", "")).lower()
                    if "pe_resource" in m_hint or "pe_rsrc" in m_hint or "resource" in rid or "rsrc" in rid:
                        pe_rsrc_extracted.add(rel)

    for mpath in manifests:
        data = json.loads(mpath.read_text(encoding="utf-8-sig"))
        if data.get("schema") != "toolkit-extraction-run-v1":
            continue
        sources_read.append(str(mpath.resolve()))
        rid = str(data.get("route_id", ""))
        for rec in data.get("records", []):
            rel = str(rec.get("source_relative_path", "")).casefold()
            st = str(rec.get("status", "unknown"))
            if rel and rid:
                file_routes[rel][rid].add(st)
            if rel and (
                "resource_count" in rec
                or "resource" in rid
                or "rsrc" in rid
                or any(str(o.get("path", "")).endswith("pe-resource-report.json") for o in rec.get("outputs", []))
            ):
                pe_rsrc_extracted.add(rel)

    return file_routes, pe_rsrc_extracted, sources_read


def build_report(
    coverage_path: Path,
    file_routes: dict[str, dict[str, set[str]]],
    pe_rsrc_extracted: set[str],
    sources_read: list[str],
) -> dict[str, Any]:
    cov = json.loads(coverage_path.read_text(encoding="utf-8-sig"))
    if cov.get("schema") != "extraction-route-coverage-v1":
        raise ValueError(f"expected extraction-route-coverage-v1, got {cov.get('schema')}")

    files = cov.get("files", [])
    route_stats: dict[str, dict[str, Any]] = {}
    missing_by_route: dict[str, list[dict[str, Any]]] = defaultdict(list)
    partial_by_route: dict[str, list[dict[str, Any]]] = defaultdict(list)
    pe_matrix: Counter[tuple[bool, bool, bool, bool]] = Counter()
    shallow_only_by_ext: Counter[str] = Counter()
    shallow_only_files: list[dict[str, Any]] = []

    for row in files:
        rel = str(row["relative_path"])
        key = rel.casefold()
        ext = str(row.get("extension", "")).lower()
        size = int(row.get("size_bytes", 0))
        cands = list(row.get("available_routes", []))
        done_map = file_routes.get(key, {})

        for r in cands:
            st_set = done_map.get(r, set())
            entry = route_stats.setdefault(
                r,
                {"candidates": 0, "complete": 0, "partial_only": 0, "other_only": 0, "missing": 0, "missing_bytes": 0},
            )
            entry["candidates"] += 1
            if "complete" in st_set:
                entry["complete"] += 1
            elif "partial" in st_set:
                entry["partial_only"] += 1
                partial_by_route[r].append({"relative_path": rel, "size_bytes": size})
            elif st_set:
                entry["other_only"] += 1
            else:
                entry["missing"] += 1
                entry["missing_bytes"] += size
                missing_by_route[r].append({"relative_path": rel, "size_bytes": size})

        done_routes = set(done_map.keys())
        has_rsrc = (key in pe_rsrc_extracted) or any("resource" in r or "rsrc" in r for r in done_routes)
        if ext in PE_EXTENSIONS:
            has_pe = "pe-static-inventory" in done_routes
            has_ghidra = "ghidra-native-static-decompiler" in done_routes
            has_ilspy = "managed-cil-to-csharp-decompiler" in done_routes
            pe_matrix[(has_pe, has_rsrc, has_ghidra, has_ilspy)] += 1

        # A file is shallow-only if it has NO deep route AND is NOT a pure-resource PE whose resources were extracted
        is_pe_rsrc_only = (ext in PE_EXTENSIONS) and has_rsrc and ("ghidra-native-static-decompiler" not in cands) and ("managed-cil-to-csharp-decompiler" not in cands)
        if (not done_routes or done_routes <= SHALLOW_ROUTES) and not is_pe_rsrc_only:
            shallow_only_by_ext[ext] += 1
            if len(shallow_only_files) < 200:
                shallow_only_files.append({
                    "relative_path": rel,
                    "extension": ext,
                    "size_bytes": size,
                    "done_routes": sorted(done_routes),
                    "available_routes": cands,
                })

    for r in missing_by_route:
        missing_by_route[r].sort(key=lambda x: (x["size_bytes"], x["relative_path"].casefold()))
    for r in partial_by_route:
        partial_by_route[r].sort(key=lambda x: (-x["size_bytes"], x["relative_path"].casefold()))

    return {
        "schema": "toolkit-deep-extraction-gap-audit-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": cov.get("source_root"),
        "coverage_report": str(coverage_path.resolve()),
        "evidence_sources_read": sources_read,
        "total_source_files": len(files),
        "route_coverage_matrix": dict(sorted(route_stats.items())),
        "pe_depth_matrix": [
            {
                "pe_static_inventory": k[0],
                "pe_resource_route": k[1],
                "ghidra_native": k[2],
                "ilspy_managed": k[3],
                "count": cnt,
            }
            for k, cnt in pe_matrix.most_common()
        ],
        "shallow_only_total": sum(shallow_only_by_ext.values()),
        "shallow_only_by_extension": dict(shallow_only_by_ext.most_common()),
        "missing_queues_summary": {
            r: {
                "count": len(items),
                "total_bytes": sum(x["size_bytes"] for x in items),
                "smallest_10": items[:10],
                "largest_10": list(reversed(items[-10:])),
            }
            for r, items in sorted(missing_by_route.items())
        },
        "partial_queues_summary": {
            r: {
                "count": len(items),
                "top_20": items[:20],
            }
            for r, items in sorted(partial_by_route.items())
        },
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# 深度解包缺口稽核報告",
        "",
        f"- 產生時間：`{report['generated_utc']}`",
        f"- 來源根目錄：`{report['source_root']}`",
        f"- 來源檔案總數：{report['total_source_files']}",
        f"- 僅淺層／盤點路線檔案數：{report['shallow_only_total']}",
        "",
        "## 各候選路線完成矩陣",
        "",
        "| 路線 ID | 候選數 | Complete | Partial | Missing | Missing MB |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for rid, st in report["route_coverage_matrix"].items():
        mb = st["missing_bytes"] / (1024 * 1024)
        lines.append(
            f"| `{rid}` | {st['candidates']} | {st['complete']} | {st['partial_only']} | {st['missing']} | {mb:.2f} |"
        )
    lines.extend([
        "",
        "## PE 檔案深度三軸矩陣",
        "",
        "| PE Inventory | PE Resource | Ghidra Native | ILSpy Managed | 檔案數 |",
        "|---|---|---|---|---:|",
    ])
    for row in report["pe_depth_matrix"]:
        lines.append(
            f"| {row['pe_static_inventory']} | {row['pe_resource_route']} | {row['ghidra_native']} | {row['ilspy_managed']} | {row['count']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", required=True, type=Path)
    parser.add_argument("--audit-json", type=Path, help="Optional verified extraction-run-evidence JSON")
    parser.add_argument("--route-manifest", type=Path, action="append", default=[], help="Additional toolkit-extraction-run-v1 manifest")
    parser.add_argument("--out-json", required=True, type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args()

    file_routes, pe_rsrc_extracted, sources = load_run_statuses(
        [p.resolve(strict=True) for p in args.route_manifest],
        args.audit_json.resolve(strict=True) if args.audit_json else None,
    )
    report = build_report(args.coverage_report.resolve(strict=True), file_routes, pe_rsrc_extracted, sources)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps({
        "total_source_files": report["total_source_files"],
        "shallow_only_total": report["shallow_only_total"],
        "out_json": str(args.out_json.resolve()),
        "out_md": str(args.out_md.resolve()) if args.out_md else None,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
