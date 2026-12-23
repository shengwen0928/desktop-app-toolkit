#!/usr/bin/env python3
"""Verify real extraction/decompilation run manifests against source and output bytes.

This joins declared route executions to the source inventory and rehashes every
referenced source/tool/output. A verified run proves only that the declared tool
produced the listed files for the listed input; it does not prove semantic or
application completeness.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import subprocess
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any


SCHEMA = "toolkit-extraction-run-v1"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@functools.lru_cache(maxsize=256)
def historical_tool_revision(tool_path_text: str, expected_hash: str) -> str | None:
    """Return a repo commit containing the exact declared tool bytes, if available."""
    tool_path = Path(tool_path_text)
    try:
        resolved_tool = tool_path.resolve(strict=True)
    except OSError:
        return None
    repo_root = next((parent for parent in resolved_tool.parents if (parent / ".git").exists()), None)
    if repo_root is None:
        return None
    try:
        relative = resolved_tool.relative_to(repo_root).as_posix()
        revisions = subprocess.run(
            ["git", "rev-list", "--all", "--", relative], cwd=repo_root,
            capture_output=True, check=True,
        ).stdout.decode("ascii", errors="strict").splitlines()
    except (OSError, ValueError, subprocess.CalledProcessError, UnicodeError):
        return None
    for revision in revisions:
        result = subprocess.run(
            ["git", "show", f"{revision}:{relative}"], cwd=repo_root,
            capture_output=True, check=False,
        )
        if result.returncode == 0 and hashlib.sha256(result.stdout).hexdigest().casefold() == expected_hash.casefold():
            return revision
    return None


def logical_run_fingerprint(manifest: dict[str, Any], tools: list[Any]) -> str:
    """Normalize copied run manifests whose only difference is output root."""
    fields = {
        "route_id": manifest.get("route_id"),
        "source_root": manifest.get("source_root"),
        "tools": tools,
        "records": manifest.get("records"),
        "supporting_files": manifest.get("supporting_files", []),
    }
    return json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def normalized_relative(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError(f"{label} must be a non-empty POSIX-relative path")
    item = PurePosixPath(value)
    if item.is_absolute() or any(part in ("", ".", "..") for part in item.parts):
        raise ValueError(f"{label} escapes or is not relative: {value!r}")
    return item.as_posix()


def load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level JSON value must be an object")
    return data


def audit(coverage_path: Path, manifest_paths: list[Path]) -> dict[str, Any]:
    coverage = load_json(coverage_path)
    if coverage.get("schema") != "extraction-route-coverage-v1":
        raise ValueError("coverage report schema must be extraction-route-coverage-v1")
    source_root = Path(coverage["source_root"]).resolve(strict=True)
    source_rows: dict[str, dict[str, Any]] = {}
    for row in coverage.get("files", []):
        relative = normalized_relative(row.get("relative_path"), "coverage relative_path")
        key = relative.casefold()
        if key in source_rows:
            raise ValueError(f"duplicate source path in coverage report: {relative}")
        source_rows[key] = row

    issues: list[dict[str, str]] = []
    runs: list[dict[str, Any]] = []
    records_by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_run_ids: dict[str, str] = {}
    duplicate_manifests_collapsed = 0

    for manifest_path in manifest_paths:
        manifest = load_json(manifest_path)
        if manifest.get("schema") != SCHEMA:
            issues.append({"manifest": str(manifest_path), "issue": f"schema must be {SCHEMA}"})
            continue
        run_id = manifest.get("run_id")
        route_id = manifest.get("route_id")
        tools = manifest.get("tools")
        if tools is None and isinstance(manifest.get("tool"), dict):
            tools = [manifest["tool"]]
        output_root_value = manifest.get("output_root")
        records = manifest.get("records")
        if not isinstance(run_id, str) or not run_id:
            issues.append({"manifest": str(manifest_path), "issue": "missing run_id"})
            continue
        fingerprint = logical_run_fingerprint(manifest, tools if isinstance(tools, list) else [])
        if run_id in seen_run_ids:
            if seen_run_ids[run_id] == fingerprint:
                duplicate_manifests_collapsed += 1
                continue
            issues.append({"manifest": str(manifest_path), "issue": f"conflicting duplicate run_id: {run_id}"})
            continue
        seen_run_ids[run_id] = fingerprint
        if not isinstance(route_id, str) or not route_id:
            issues.append({"manifest": str(manifest_path), "issue": "missing route_id"})
            continue
        if Path(str(manifest.get("source_root", ""))).resolve() != source_root:
            issues.append({"manifest": str(manifest_path), "issue": "source_root differs from coverage report"})
            continue
        if not isinstance(tools, list) or not tools:
            issues.append({"manifest": str(manifest_path), "issue": "a non-empty tools array is required"})
            continue
        tool_facts: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("path"), str) or not isinstance(tool.get("sha256"), str):
                issues.append({"manifest": str(manifest_path), "issue": "each tools row requires path and sha256"})
                continue
            tool_path = Path(tool["path"])
            try:
                observed_tool_hash = sha256(tool_path.resolve(strict=True))
            except OSError as exc:
                issues.append({"manifest": str(manifest_path), "issue": f"tool cannot be read: {exc}"})
                tool_facts.append({"path": str(tool_path), "verified": False})
                continue
            tool_ok = observed_tool_hash.casefold() == tool["sha256"].casefold()
            historical_revision = None
            if not tool_ok:
                historical_revision = historical_tool_revision(str(tool_path), tool["sha256"])
                tool_ok = historical_revision is not None
            if not tool_ok:
                issues.append({"manifest": str(manifest_path), "issue": f"tool SHA-256 mismatch with current and repository history: {tool_path}"})
            tool_fact = {"path": str(tool_path), "sha256_observed": observed_tool_hash,
                         "sha256_declared": tool["sha256"], "verified": tool_ok}
            if historical_revision is not None:
                tool_fact["verified_by_git_revision"] = historical_revision
            tool_facts.append(tool_fact)
        tool_ok = len(tool_facts) == len(tools) and all(item["verified"] for item in tool_facts)
        if not isinstance(output_root_value, str) or not isinstance(records, list):
            issues.append({"manifest": str(manifest_path), "issue": "output_root and records are required"})
            continue
        output_root = Path(output_root_value).resolve(strict=True)
        supporting_root_value = manifest.get("supporting_root", output_root_value)
        supporting_files = manifest.get("supporting_files", [])
        if not isinstance(supporting_root_value, str) or not isinstance(supporting_files, list):
            issues.append({"manifest": str(manifest_path), "issue": "supporting_root must be a path and supporting_files must be an array"})
            continue
        supporting_root = Path(supporting_root_value).resolve(strict=True)
        supporting_verified = 0
        supporting_ok = True
        supporting_facts: list[dict[str, Any]] = []
        for supporting in supporting_files:
            if not isinstance(supporting, dict):
                supporting_ok = False
                issues.append({"manifest": str(manifest_path), "issue": "supporting_files rows must be objects"})
                continue
            try:
                supporting_relative = normalized_relative(supporting.get("path"), "supporting file path")
                supporting_path = supporting_root.joinpath(*PurePosixPath(supporting_relative).parts).resolve(strict=True)
                supporting_path.relative_to(supporting_root)
                observed_size = supporting_path.stat().st_size
                observed_hash = sha256(supporting_path)
                verified = (
                    supporting.get("size_bytes") == observed_size
                    and str(supporting.get("sha256", "")).casefold() == observed_hash.casefold()
                )
                if verified:
                    supporting_verified += 1
                else:
                    supporting_ok = False
                    issues.append({"manifest": str(manifest_path), "issue": f"supporting file size/hash mismatch: {supporting_relative}"})
                supporting_facts.append({"path": supporting_relative, "size_bytes": observed_size, "sha256_observed": observed_hash, "verified": verified})
            except (OSError, ValueError) as exc:
                supporting_ok = False
                issues.append({"manifest": str(manifest_path), "issue": f"supporting file invalid or unreadable: {exc}"})
        run_verified_records = 0
        for index, record in enumerate(records):
            label = f"{manifest_path} record[{index}]"
            if not isinstance(record, dict):
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: record must be an object"})
                continue
            try:
                relative = normalized_relative(record.get("source_relative_path"), f"{label} source_relative_path")
            except ValueError as exc:
                issues.append({"manifest": str(manifest_path), "issue": str(exc)})
                continue
            source_key = relative.casefold()
            source_row = source_rows.get(source_key)
            if source_row is None:
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: source is absent from coverage inventory: {relative}"})
                continue
            if route_id not in source_row.get("available_routes", []):
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: route {route_id} is not declared for {relative}"})
                continue
            expected_source_hash = str(record.get("source_sha256", ""))
            expected_source_size = record.get("source_size_bytes")
            source_path = source_root.joinpath(*PurePosixPath(relative).parts)
            try:
                actual_source_size = source_path.stat().st_size
                actual_source_hash = sha256(source_path)
            except OSError as exc:
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: source cannot be read: {exc}"})
                continue
            source_ok = (
                expected_source_hash.casefold() == str(source_row.get("source_sha256", "")).casefold()
                and actual_source_hash.casefold() == expected_source_hash.casefold()
                and expected_source_size == actual_source_size
                and expected_source_size == source_row.get("size_bytes")
            )
            declared_status = record.get("status")
            scope = record.get("scope")
            if declared_status not in ("complete", "partial", "failed") or not isinstance(scope, str) or not scope.strip():
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: status or scope is invalid"})
                continue
            outputs = record.get("outputs")
            if not isinstance(outputs, list) or not outputs:
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: at least one output is required"})
                continue
            output_facts: list[dict[str, Any]] = []
            outputs_ok = True
            for output in outputs:
                if not isinstance(output, dict):
                    outputs_ok = False
                    issues.append({"manifest": str(manifest_path), "issue": f"{label}: output row must be an object"})
                    continue
                try:
                    output_relative = normalized_relative(output.get("path"), f"{label} output path")
                    output_path = output_root.joinpath(*PurePosixPath(output_relative).parts).resolve(strict=True)
                    output_path.relative_to(output_root)
                    actual_output_size = output_path.stat().st_size
                    actual_output_hash = sha256(output_path)
                    output_ok = (
                        output.get("size_bytes") == actual_output_size
                        and str(output.get("sha256", "")).casefold() == actual_output_hash.casefold()
                    )
                    if not output_ok:
                        outputs_ok = False
                        issues.append({"manifest": str(manifest_path), "issue": f"{label}: output size/hash mismatch: {output_relative}"})
                    output_facts.append({"path": output_relative, "size_bytes": actual_output_size, "sha256": actual_output_hash, "verified": output_ok})
                except (OSError, ValueError) as exc:
                    outputs_ok = False
                    issues.append({"manifest": str(manifest_path), "issue": f"{label}: output invalid or unreadable: {exc}"})
            if not source_ok:
                issues.append({"manifest": str(manifest_path), "issue": f"{label}: source size/hash mismatch: {relative}"})
            verified = source_ok and tool_ok and outputs_ok and supporting_ok
            if verified:
                run_verified_records += 1
            fact = {
                "run_id": run_id,
                "route_id": route_id,
                "manifest": str(manifest_path.resolve()),
                "source_relative_path": relative,
                "status_declared_by_runner": declared_status,
                "scope_declared_by_runner": scope,
                "source_verified": source_ok,
                "tool_verified": tool_ok,
                "outputs_verified": outputs_ok,
                "supporting_files_verified": supporting_ok,
                "verified_run_evidence": verified,
                "outputs": output_facts,
            }
            records_by_source[source_key].append(fact)
        runs.append({
            "run_id": run_id,
            "route_id": route_id,
            "manifest": str(manifest_path.resolve()),
            "manifest_sha256_observed": sha256(manifest_path),
            "tools": tool_facts,
            "tool_verified": tool_ok,
            "supporting_root": str(supporting_root),
            "supporting_files_declared": len(supporting_files),
            "supporting_files_verified": supporting_verified,
            "supporting_files": supporting_facts,
            "records_declared": len(records),
            "records_with_verified_source_tool_outputs": run_verified_records,
        })

    source_results = []
    for source_key, row in source_rows.items():
        source_runs = records_by_source.get(source_key, [])
        verified = [item for item in source_runs if item["verified_run_evidence"]]
        source_results.append({
            "relative_path": row["relative_path"],
            "source_sha256": row.get("source_sha256"),
            "route_candidates": row.get("available_routes", []),
            "run_evidence_status": "VERIFIED_RUN_OUTPUTS" if verified else "UNVERIFIED_OR_NO_RUN_EVIDENCE",
            "verified_run_count": len(verified),
            "run_evidence": source_runs,
        })
    verified_sources = sum(item["verified_run_count"] > 0 for item in source_results)
    summary = {
        "source_files_in_coverage_inventory": len(source_rows),
        "route_run_manifests_read": len(manifest_paths),
        "declared_run_records": sum(item["records_declared"] for item in runs),
        "verified_run_records": sum(item["records_with_verified_source_tool_outputs"] for item in runs),
        "source_files_with_at_least_one_verified_run": verified_sources,
        "source_files_without_verified_run_evidence": len(source_rows) - verified_sources,
        "manifest_or_integrity_issues": len(issues),
        "identical_duplicate_manifests_collapsed": duplicate_manifests_collapsed,
        "application_extraction_completeness": "NOT_PROVEN",
        "why_not_complete": "已核對的 route run 證明來源／工具／輸出位元組身分相符，並照錄 runner 宣告的處理範圍；但不能證明路線已解出所有語義、所有輸出均已列入、執行期依賴完整，或整個應用已完整解包。",
    }
    return {
        "schema": "toolkit-extraction-run-evidence-audit-v1",
        "coverage_report": {
            "path": str(coverage_path.resolve()),
            "sha256_observed": sha256(coverage_path),
        },
        "audit_tool": {
            "path": str(Path(__file__).resolve()),
            "sha256_observed": sha256(Path(__file__).resolve()),
        },
        "source_root": str(source_root),
        "summary": summary,
        "runs": runs,
        "issues": issues,
        "files": source_results,
    }


def write_markdown(report: dict[str, Any], path: Path) -> None:
    summary = report["summary"]
    lines = [
        "# 解包路線執行證據對帳",
        "",
        f"- 來源根目錄：`{report['source_root']}`",
        f"- 來源清單檔案數：{summary['source_files_in_coverage_inventory']}",
        f"- 路線執行 manifest 數：{summary['route_run_manifests_read']}",
        f"- 相同 run_id 且內容相同的重複 manifest 已合併：{summary['identical_duplicate_manifests_collapsed']}",
        f"- 來源／工具／輸出雜湊驗證通過的 run record：{summary['verified_run_records']}",
        f"- 至少有一筆驗證通過 route run 的來源檔：{summary['source_files_with_at_least_one_verified_run']}",
        f"- 尚無驗證通過 route-run 證據的來源檔：{summary['source_files_without_verified_run_evidence']}",
        f"- manifest／完整性問題：{summary['manifest_or_integrity_issues']}",
        f"- 應用程式解包完整度：**{summary['application_extraction_completeness']}**",
        f"- 原因：{summary['why_not_complete']}",
        "",
        "## 已核對的路線執行",
        "",
    ]
    lines.extend(
        f"- `{run['run_id']}` — `{run['route_id']}`；來源／工具／輸出驗證 {run['records_with_verified_source_tool_outputs']}/{run['records_declared']} 筆；工具檔雜湊通過={run['tool_verified']}。"
        for run in report["runs"]
    )
    lines += ["", "## 完整性問題", ""]
    lines.extend(f"- `{issue['manifest']}`：{issue['issue']}" for issue in report["issues"])
    if not report["issues"]:
        lines.append("- 無。")
    lines += [
        "",
        "## 結果解讀",
        "",
        "`VERIFIED_RUN_OUTPUTS` 只表示 manifest 所列來源、工具和輸出位元組重雜湊通過，且該路線列在來源清單中。runner 宣告的狀態與範圍會照錄，但不提升為語義完整證明。即使本報告沒有完整性錯誤，也不能證明整個應用已完整解包。",
        "",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", type=Path, required=True, help="extraction-route-coverage-v1 JSON report")
    parser.add_argument("--run-manifest", type=Path, action="append", default=[], help=f"real route-run evidence JSON ({SCHEMA}); repeatable")
    parser.add_argument("--json", type=Path, required=True, help="Output JSON path")
    parser.add_argument("--md", type=Path, help="Optional Markdown report path")
    args = parser.parse_args()
    report = audit(args.coverage_report.resolve(strict=True), [path.resolve(strict=True) for path in args.run_manifest])
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.md:
        write_markdown(report, args.md)
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 2 if report["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
