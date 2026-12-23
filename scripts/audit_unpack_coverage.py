#!/usr/bin/env python3
"""Audit an extraction tree against its installed source tree.

This reports relative-path extraction coverage; --sha256 verifies byte-identical
copies. It does not equate a decoded resource with its binary container.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path

PE_SUFFIXES = {".dll", ".exe", ".arx", ".crx", ".dbx"}
DECOMPILED_SOURCE_SUFFIXES = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".cs", ".fs", ".fsi", ".fsx", ".go", ".java", ".js", ".jsx",
    ".kt", ".kts", ".py", ".rs", ".swift", ".ts", ".tsx", ".vb",
}


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inventory(root: Path) -> list[Path]:
    found: list[Path] = []
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            found.append(Path(base, name))
    return sorted(found, key=lambda p: p.relative_to(root).as_posix().casefold())


def inventory_fingerprint(root: Path, paths: list[Path]) -> dict[str, tuple[int, int]]:
    """Capture the path, size, and nanosecond mtime view used for a stable scan."""
    return {
        path.relative_to(root).as_posix().casefold(): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in paths
    }


def resource_references(root: Path) -> list[dict]:
    """Index DLL/module and integer resource IDs mentioned by extraction manifests."""
    refs = []
    for manifest in sorted(root.glob("*.json")):
        try:
            payload = json.loads(manifest.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and payload.get("schema") == "resource-manifest-reconciliation-v1":
            # This is an evidence report about source manifests, not another
            # manifest of unverified resource references. Counting its rows
            # again would duplicate the audited references and erase their
            # verified status in the coverage summary.
            continue

        def visit(value, trail="$"):
            if isinstance(value, dict):
                module = next((v for k, v in value.items() if k.casefold() in {"dll", "module", "source_module", "source_file"} and isinstance(v, str)), None)
                rid = next((v for k, v in value.items() if k.casefold() in {"id", "resource_id", "resourceid"} and isinstance(v, (int, str))), None)
                if module and rid is not None:
                    refs.append({"manifest": manifest.name, "record": trail, "module": module, "resource_id": rid,
                                 "evidence": "manifest_reference_unverified"})
                for key, child in value.items():
                    visit(child, f"{trail}.{key}")
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    visit(child, f"{trail}[{index}]")
        visit(payload)
    return refs


def load_resource_reconciliation(path: Path, source: Path, output: Path) -> tuple[dict, dict]:
    """Load a scoped dialog/menu resource reconciliation and index unique rows."""
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, dict) or payload.get("schema") != "resource-manifest-reconciliation-v1":
        raise ValueError("resource reconciliation report has an unsupported schema")
    if Path(payload.get("source", "")).resolve() != source:
        raise ValueError("resource reconciliation source root does not match --source")
    if Path(payload.get("unpacked", "")).resolve() != output:
        raise ValueError("resource reconciliation output root does not match --output")
    indexed = {}
    rows = payload.get("references")
    if not isinstance(rows, list):
        raise ValueError("resource reconciliation report has no references list")
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("resource reconciliation contains a malformed reference row")
        key = (str(row.get("manifest", "")).casefold(), Path(str(row.get("module", ""))).name.casefold(), str(row.get("resource_id")))
        if key in indexed:
            raise ValueError(f"resource reconciliation has duplicate reference key: {key}")
        indexed[key] = row
    metadata = {
        "path": str(path.resolve()),
        "sha256": digest(path),
        "schema": payload["schema"],
        "scope": payload.get("scope"),
        "reference_rows": len(indexed),
    }
    return indexed, metadata


def module_name_mapping(source_files: list[Path], output: Path, args, dst_by_name) -> dict:
    """Report PE module-name coverage without treating names as proof of extraction."""
    export_path = args.native_exports
    if export_path is None and (output / "native_exports.json").is_file():
        export_path = output / "native_exports.json"
    decompiled_dir = args.decompiled_dir
    if decompiled_dir is None and (output / "decompiled_dotnet").is_dir():
        decompiled_dir = output / "decompiled_dotnet"

    export_names: set[str] = set()
    export_entry_count = 0
    if export_path is not None:
        try:
            payload = json.loads(export_path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            export_error = str(error)
        else:
            export_error = None
            if isinstance(payload, dict):
                export_entry_count = len(payload)
                export_names = {Path(str(name)).stem.casefold() for name in payload}
            else:
                export_error = "native export manifest root is not an object"
    else:
        export_error = None

    decompiled_files = []
    if decompiled_dir is not None and decompiled_dir.is_dir():
        decompiled_files = [
            path for path in inventory(decompiled_dir)
            if path.suffix.casefold() in DECOMPILED_SOURCE_SUFFIXES
        ]
    decompiled_names = {path.stem.casefold() for path in decompiled_files}

    pe_files = [path for path in source_files if path.suffix.casefold() in PE_SUFFIXES]
    by_stem = defaultdict(list)
    for path in pe_files:
        by_stem[path.stem.casefold()].append(path)

    mapped_by_exports = sorted(set(by_stem) & export_names)
    mapped_by_decompiled_source = sorted(set(by_stem) & decompiled_names)
    mapped = set(mapped_by_exports) | set(mapped_by_decompiled_source)
    unmapped = []
    for stem in sorted(set(by_stem) - mapped):
        paths = by_stem[stem]
        candidates = []
        seen = set()
        for path in paths:
            for candidate in dst_by_name.get(path.name.casefold(), []):
                relative = candidate.relative_to(output).as_posix()
                if relative not in seen:
                    seen.add(relative)
                    candidates.append(relative)
        unmapped.append({
            "module_stem": stem,
            "source_file_count": len(paths),
            "source_extensions": sorted({path.suffix.casefold() for path in paths}),
            "source_files": [path.relative_to(args.source.resolve()).as_posix() for path in paths],
            "same_name_output_candidates": candidates,
        })

    return {
        "mapping_semantics": "case-insensitive PE filename stem matched to native_exports.json keys or recognized source-file stems under the decompiled-source directory; name matches do not prove byte, semantic, resource, or runtime equivalence",
        "source_pe_files": len(pe_files),
        "unique_source_module_stems": len(by_stem),
        "native_exports_manifest": str(export_path) if export_path is not None else None,
        "native_exports_manifest_error": export_error,
        "native_exports_manifest_entry_count": export_entry_count,
        "native_exports_manifest_unique_stems": len(export_names),
        "source_stems_with_native_export_entry": len(mapped_by_exports),
        "source_stems_with_native_export_entry_list": mapped_by_exports,
        "decompiled_source_directory": str(decompiled_dir) if decompiled_dir is not None else None,
        "decompiled_source_file_count": len(decompiled_files),
        "decompiled_source_unique_stems": len(decompiled_names),
        "source_stems_with_decompiled_source_name": len(mapped_by_decompiled_source),
        "source_stems_with_decompiled_source_name_list": mapped_by_decompiled_source,
        "source_stems_mapped_by_either_name": len(mapped),
        "source_stems_mapped_by_either_name_list": sorted(mapped),
        "unmapped_unique_module_stems": len(unmapped),
        "source_files_using_unmapped_stems": sum(item["source_file_count"] for item in unmapped),
        "unmapped_modules": unmapped,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--sha256", action="store_true", help="verify byte identity for matching relative paths")
    parser.add_argument("--resource-reconciliation-report", type=Path, help="optional scoped resource-manifest-reconciliation-v1 JSON to join dialog/menu references")
    parser.add_argument("--native-exports", type=Path, help="optional module-key JSON (auto-detects output/native_exports.json)")
    parser.add_argument("--decompiled-dir", type=Path, help="optional source directory (auto-detects output/decompiled_dotnet)")
    args = parser.parse_args()
    source, output = args.source.resolve(), args.output.resolve()
    if not source.is_dir() or not output.is_dir():
        parser.error("source and output must both be existing directories")

    src, dst = inventory(source), inventory(output)
    source_fingerprint = inventory_fingerprint(source, src)
    output_fingerprint = inventory_fingerprint(output, dst)
    source_sizes = {path.stat().st_size for path in src}
    dst_by_rel = defaultdict(list)
    dst_by_name = defaultdict(list)
    dst_by_hash = defaultdict(list)
    hashes = {}
    hashed_output_count = 0
    for path in dst:
        rel = path.relative_to(output).as_posix()
        dst_by_rel[rel.casefold()].append(path)
        dst_by_name[path.name.casefold()].append(path)
        path_size = path.stat().st_size
        hash_candidate = args.sha256 and path_size in source_sizes
        hashes[path] = digest(path) if hash_candidate else None
        if hashes[path]:
            dst_by_hash[hashes[path]].append(path)
            hashed_output_count += 1
    records = []
    extension_totals: Counter[str] = Counter()
    extension_exact_path: Counter[str] = Counter()
    extension_same_name: Counter[str] = Counter()
    extension_same_hash: Counter[str] = Counter()
    for source_path in src:
        key = source_path.relative_to(source).as_posix()
        folded = key.casefold()
        ext = source_path.suffix.casefold() or "[no extension]"
        matches = dst_by_rel.get(folded, [])
        source_sha = digest(source_path) if args.sha256 else None
        identical = [p for p in matches if hashes[p] == source_sha] if args.sha256 else []
        status = "sha256_identical" if identical else ("same_path_changed" if matches else "unmapped")
        same_name = dst_by_name.get(source_path.name.casefold(), [])
        hash_candidates = dst_by_hash.get(source_sha, []) if args.sha256 else []
        record = {"relative_path": key, "extension": ext, "status": status,
                  "source_size": source_path.stat().st_size, "source_sha256": source_sha,
                  "same_path_candidates": [p.relative_to(output).as_posix() for p in matches],
                  "same_name_candidates": [p.relative_to(output).as_posix() for p in same_name[:20]],
                  "same_name_candidate_count": len(same_name),
                  "identical_hash_candidates": [p.relative_to(output).as_posix() for p in hash_candidates[:20]],
                  "identical_hash_candidate_count": len(hash_candidates)}
        if matches:
            extension_exact_path[ext] += 1
        if same_name:
            extension_same_name[ext] += 1
        if hash_candidates:
            extension_same_hash[ext] += 1
        extension_totals[ext] += 1
        records.append(record)

    collisions = {k: [p.relative_to(root).as_posix() for p in paths]
                  for root, groups in ((source, defaultdict(list)), (output, defaultdict(list)))
                  for p in [] for k, paths in groups.items()}  # populated below without collapsing paths
    path_collisions = {}
    for label, root, paths in (("source", source, src), ("output", output, dst)):
        groups = defaultdict(list)
        for path in paths:
            groups[path.relative_to(root).as_posix().casefold()].append(path)
        for key, group in groups.items():
            if len(group) > 1:
                path_collisions[f"{label}:{key}"] = [p.relative_to(root).as_posix() for p in group]
    refs = resource_references(output)
    resource_reconciliation = None
    reconciliation_rows = None
    if args.resource_reconciliation_report is not None:
        reconciliation_rows, resource_reconciliation = load_resource_reconciliation(
            args.resource_reconciliation_report.resolve(strict=True), source, output
        )
    reconciled_count = 0
    reconciled_match_count = 0
    reconciled_unique_match_count = 0
    reconciled_single_candidate_match_count = 0
    reconciled_multiple_candidate_match_count = 0
    reconciled_multiple_candidate_same_payload_count = 0
    reconciled_multiple_candidate_different_payload_count = 0
    candidate_evidence_count = 0
    candidate_evidence_match_count = 0
    candidate_evidence_nonmatch_count = 0
    reconciled_incomplete_count = 0
    reconciled_ambiguous_count = 0
    source_names = {p.name.casefold(): p for p in src}
    for ref in refs:
        candidate = source_names.get(Path(ref["module"]).name.casefold())
        ref["source_candidate"] = candidate.relative_to(source).as_posix() if candidate else None
        ref["source_candidate_verified"] = False
        ref["resource_reconciliation_status"] = "manifest_reference_unverified"
        if reconciliation_rows is None:
            continue
        key = (ref["manifest"].casefold(), Path(ref["module"]).name.casefold(), str(ref["resource_id"]))
        row = reconciliation_rows.get(key)
        if row is None:
            ref["resource_reconciliation_status"] = "no_reconciliation_row"
            reconciled_incomplete_count += 1
            continue
        reconciled_count += 1
        content_match = (
            row.get("manifest_content_matches_source_parser") is True
            and row.get("source_resource_leaf_found") is True
            and row.get("source_parser_entry_found") is True
            and not row.get("mismatch_categories")
        )
        candidate_count = row.get("source_candidate_count")
        candidate_evidence = row.get("source_candidate_evidence")
        if not isinstance(candidate_evidence, list):
            candidate_evidence = []
        candidate_matches = [
            evidence for evidence in candidate_evidence
            if isinstance(evidence, dict)
            and evidence.get("content_matches") is True
            and evidence.get("resource_leaf_found") is True
            and evidence.get("parsed_entry_found") is True
            and not evidence.get("mismatch_categories")
        ]
        candidate_evidence_count += len(candidate_evidence)
        candidate_evidence_match_count += len(candidate_matches)
        candidate_evidence_nonmatch_count += len(candidate_evidence) - len(candidate_matches)
        if content_match and candidate_count == 1 and len(candidate_matches) == 1:
            ref["resource_reconciliation_status"] = "verified_unique_source_resource_match"
        elif content_match and isinstance(candidate_count, int) and candidate_count > 1 and len(candidate_matches) == 1:
            ref["resource_reconciliation_status"] = "content_match_single_candidate_path_ambiguous"
        elif content_match and isinstance(candidate_count, int) and candidate_count > 1 and len(candidate_matches) > 1:
            ref["resource_reconciliation_status"] = "content_match_multiple_candidates_path_ambiguous"
        else:
            ref["resource_reconciliation_status"] = "source_reconciliation_mismatch_or_incomplete"
        ref["resource_reconciliation_source_candidate_count"] = row.get("source_candidate_count")
        ref["resource_reconciliation_source_candidate_paths"] = row.get("source_candidate_paths")
        ref["resource_reconciliation_source_payloads"] = row.get("source_resource_payloads")
        ref["resource_reconciliation_candidate_evidence"] = candidate_evidence
        if ref["resource_reconciliation_status"] == "verified_unique_source_resource_match":
            reconciled_match_count += 1
            reconciled_unique_match_count += 1
        elif ref["resource_reconciliation_status"] in {
            "content_match_single_candidate_path_ambiguous",
            "content_match_multiple_candidates_path_ambiguous",
        }:
            reconciled_match_count += 1
            if ref["resource_reconciliation_status"] == "content_match_single_candidate_path_ambiguous":
                reconciled_single_candidate_match_count += 1
            else:
                reconciled_multiple_candidate_match_count += 1
                payload_hash_sets = [
                    tuple(sorted(str(item.get("sha256", "")) for item in evidence.get("source_resource_payloads", []) if isinstance(item, dict)))
                    for evidence in candidate_matches
                ]
                if payload_hash_sets and len(set(payload_hash_sets)) == 1:
                    reconciled_multiple_candidate_same_payload_count += 1
                else:
                    reconciled_multiple_candidate_different_payload_count += 1
        else:
            reconciled_incomplete_count += 1
        if isinstance(row.get("source_candidate_count"), int) and row["source_candidate_count"] > 1:
            reconciled_ambiguous_count += 1

    module_mapping = module_name_mapping(src, output, args, dst_by_name)

    final_source_paths = inventory(source)
    final_output_paths = inventory(output)
    final_source_fingerprint = inventory_fingerprint(source, final_source_paths)
    final_output_fingerprint = inventory_fingerprint(output, final_output_paths)

    def fingerprint_delta(before: dict[str, tuple[int, int]], after: dict[str, tuple[int, int]]) -> dict[str, Any]:
        before_paths, after_paths = set(before), set(after)
        changed = sorted(path for path in before_paths & after_paths if before[path] != after[path])
        added = sorted(after_paths - before_paths)
        removed = sorted(before_paths - after_paths)
        return {
            "stable": not (added or removed or changed),
            "added_count": len(added), "removed_count": len(removed), "changed_count": len(changed),
            "added_sample": added[:20], "removed_sample": removed[:20], "changed_sample": changed[:20],
        }

    source_delta = fingerprint_delta(source_fingerprint, final_source_fingerprint)
    output_delta = fingerprint_delta(output_fingerprint, final_output_fingerprint)
    scan_stability = {
        "stable": source_delta["stable"] and output_delta["stable"],
        "source": source_delta,
        "output": output_delta,
        "semantics": "Path set, size, and mtime_ns were compared before and after hashing; unstable scans are not complete evidence.",
    }

    exact_path_total = sum(extension_exact_path.values())
    same_name_total = sum(extension_same_name.values())
    same_hash_total = sum(extension_same_hash.values())
    summary = {
        "schema": "unpack-coverage-v3", "source": str(source), "output": str(output),
        "source_files": sum(extension_totals.values()), "output_files": len(dst),
        "exact_relative_path_matches": exact_path_total,
        "same_name_source_files": same_name_total,
        "sha256_identical_anywhere_files": same_hash_total if args.sha256 else None,
        "unmapped_relative_path_source_files": sum(1 for r in records if r["status"] == "unmapped"),
        "sha256_identical_files": sum(1 for r in records if r["status"] == "sha256_identical"),
        "sha256_checked": args.sha256,
        "sha256_hashed_output_files": hashed_output_count if args.sha256 else None,
        "sha256_skipped_output_files_different_size": len(dst) - hashed_output_count if args.sha256 else None,
        "scan_stability": scan_stability,
        "matching_semantics": {
            "exact_relative_path_matches": "case-insensitive relative path exists in output; byte identity is reported separately",
            "unmapped_relative_path_source_files": "source files without a same-relative-path output; may still be extracted under a renamed/restructured path",
            "same_name_source_files": "source file basename occurs anywhere in output; not proof of content identity",
            "sha256_identical_anywhere_files": "source file content SHA-256 occurs in any output file; includes renamed/repositioned copies",
            "sha256_identical_files": "both relative path and SHA-256 match",
        },
        "path_collision_groups": path_collisions,
        "resource_reference_count": len(refs),
        "resource_references": refs,
        "resource_reconciliation": {
            **(resource_reconciliation or {}),
            "joined_reference_count": reconciled_count,
            "verified_source_resource_content_matches": reconciled_match_count,
            "verified_unique_source_resource_matches": reconciled_unique_match_count,
            "content_matches_with_one_passing_candidate_but_ambiguous_path": reconciled_single_candidate_match_count,
            "content_matches_with_multiple_passing_candidates_and_ambiguous_path": reconciled_multiple_candidate_match_count,
            "multiple_passing_candidates_with_equal_payload_hashes": reconciled_multiple_candidate_same_payload_count,
            "multiple_passing_candidates_with_different_payload_hashes": reconciled_multiple_candidate_different_payload_count,
            "candidate_evidence_rows": candidate_evidence_count,
            "candidate_evidence_content_matches": candidate_evidence_match_count,
            "candidate_evidence_nonmatches": candidate_evidence_nonmatch_count,
            "mismatch_or_incomplete_reference_count": reconciled_incomplete_count,
            "references_with_ambiguous_source_candidates": reconciled_ambiguous_count,
            "unjoined_reconciliation_row_count": max(0, (resource_reconciliation or {}).get("reference_rows", 0) - reconciled_count),
        } if resource_reconciliation is not None else None,
        "pe_module_name_mapping": module_mapping,
        "by_extension": {ext: {
            "source": count,
            "exact_relative_path": extension_exact_path[ext],
            "same_name_anywhere": extension_same_name[ext],
            "sha256_identical_anywhere": extension_same_hash[ext] if args.sha256 else None,
        } for ext, count in sorted(extension_totals.items())},
        "files": records,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    console_summary = {
        k: v for k, v in summary.items()
        if k not in {"files", "resource_references", "pe_module_name_mapping"}
    }
    console_summary["pe_module_name_mapping"] = {
        k: v for k, v in module_mapping.items()
        if not k.endswith("_list") and k != "unmapped_modules"
    }
    print(json.dumps(console_summary, ensure_ascii=False, indent=2))
    return 0 if scan_stability["stable"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
