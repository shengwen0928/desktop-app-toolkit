#!/usr/bin/env python3
"""Reconcile extracted dialog/menu manifests with real PE resource IDs and payloads."""

from __future__ import annotations

import argparse
import json
import os
from collections import defaultdict
from pathlib import Path

from deep_pe_rsrc_extractor import dump_all_resources, extract_pe_resources


CLASS_ORDINALS = {
    "#128": "Button",
    "#129": "Edit",
    "#130": "Static",
    "#131": "ListBox",
    "#132": "ScrollBar",
    "#133": "ComboBox",
}


def inventory(root: Path) -> list[Path]:
    files = []
    for base, dirs, names in os.walk(root):
        dirs.sort()
        files.extend(Path(base, name) for name in sorted(names))
    return sorted(files, key=lambda path: path.relative_to(root).as_posix().casefold())


def label(value) -> str:
    text = str(value).strip()
    if text.startswith("#"):
        text = text[1:]
    if text.isdecimal():
        return f"#{int(text)}"
    return text.casefold()


def resource_identity(resource_path: list[str], expected_type: str, expected_id) -> bool:
    return (
        len(resource_path) >= 2
        and label(resource_path[0]) == f"#{expected_type}"
        and label(resource_path[1]) == label(expected_id)
    )


def parsed_identity(resource_id: str, expected_type: str, expected_id) -> bool:
    parts = str(resource_id).split("/")
    return len(parts) >= 2 and label(parts[0]) == f"#{expected_type}" and label(parts[1]) == label(expected_id)


def control_signature(control: dict, source: bool) -> tuple:
    rect = control.get("dlu_xywh") if source else [
        control.get("x"), control.get("y"), control.get("w"), control.get("h")
    ]
    cls = control.get("class", "") if source else control.get("cls", "")
    if source:
        cls = CLASS_ORDINALS.get(str(cls), cls)
    return (
        control.get("id"), str(cls), control.get("style"), str(control.get("text", "")),
        tuple(rect or []),
    )


def compare_dialog(expected: dict, actual: dict) -> list[str]:
    differences = []
    rect = actual.get("dlu_xywh") or []
    if expected.get("title", "") != actual.get("title", ""):
        differences.append("title")
    if len(rect) < 4 or (expected.get("w"), expected.get("h")) != (rect[2], rect[3]):
        differences.append("dialog_size_dlu")
    expected_items = expected.get("items") or []
    actual_items = actual.get("controls") or []
    if len(expected_items) != len(actual_items):
        differences.append("control_count")
    if [control_signature(item, False) for item in expected_items] != [control_signature(item, True) for item in actual_items]:
        differences.append("control_definitions")
    return differences


def flatten_menu(items: list[dict]) -> list[tuple]:
    result = []
    for item in items:
        children = item.get("sub") or []
        result.append((int(item.get("id", 0)), bool(children), str(item.get("text", ""))))
        result.extend(flatten_menu(children))
    return result


def compare_menu(expected: dict, actual: dict) -> list[str]:
    expected_items = flatten_menu(expected.get("items") or [])
    actual_items = [
        (int(item.get("id", 0)), bool(item.get("popup", False)), str(item.get("text", "")))
        for item in (actual.get("items") or [])
    ]
    return [] if expected_items == actual_items else ["menu_items"]


def read_manifest(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(payload, list):
        raise ValueError(f"Expected a JSON array in {path}")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="installed application root")
    parser.add_argument("--unpacked", type=Path, required=True, help="extracted output root")
    parser.add_argument("--out", type=Path, required=True, help="write the full resource reconciliation JSON")
    parser.add_argument("--dialogs", type=Path, help="default: unpacked/dialogs.json")
    parser.add_argument("--menus", type=Path, help="default: unpacked/menus.json")
    args = parser.parse_args()
    source, unpacked = args.source.resolve(), args.unpacked.resolve()
    if not source.is_dir() or not unpacked.is_dir():
        parser.error("source and unpacked must be existing directories")

    dialog_path = args.dialogs.resolve() if args.dialogs else unpacked / "dialogs.json"
    menu_path = args.menus.resolve() if args.menus else unpacked / "menus.json"
    manifests = {
        "dialogs": (dialog_path, "5", read_manifest(dialog_path)),
        "menus": (menu_path, "4", read_manifest(menu_path)),
    }
    source_by_name = defaultdict(list)
    for path in inventory(source):
        source_by_name[path.name.casefold()].append(path)

    grouped = defaultdict(list)
    invalid_records = []
    for kind, (_, resource_type, records) in manifests.items():
        for record_index, record in enumerate(records):
            module = record.get("dll") or record.get("module") or record.get("source_file")
            if not module or record.get("id", record.get("resource_id")) is None:
                invalid_records.append({
                    "manifest": manifests[kind][0].name,
                    "manifest_record": record_index,
                    "reason": "missing_module_or_resource_id",
                })
                continue
            grouped[str(module).casefold()].append({
                "kind": kind,
                "resource_type": resource_type,
                "record_index": record_index,
                "record": record,
            })

    module_results = []
    reference_results = []
    parsed_cache = {}
    for module_key in sorted(grouped):
        references = grouped[module_key]
        module_name = str(references[0]["record"].get("dll") or references[0]["record"].get("module") or references[0]["record"].get("source_file"))
        candidates = source_by_name.get(Path(module_name).name.casefold(), [])
        candidate_data = []
        for path in candidates:
            cache_key = str(path.resolve())
            if cache_key not in parsed_cache:
                try:
                    full_parse = extract_pe_resources(path)
                    parsed = {
                        "dialogs": full_parse.get("dialogs", []),
                        "dialog_count": full_parse.get("dialog_count", 0),
                        "menus": full_parse.get("menus", []),
                        "menu_count": full_parse.get("menu_count", 0),
                        "resource_tree_audit": full_parse.get("resource_tree_audit", {}),
                    }
                    raw_index = dump_all_resources(path, None)
                    parsed_cache[cache_key] = {"parsed": parsed, "raw_index": raw_index}
                except Exception as error:
                    parsed_cache[cache_key] = {"error": f"{type(error).__name__}: {error}"}
            candidate_data.append((path, parsed_cache[cache_key]))

        for ref in references:
            record = ref["record"]
            expected_id = record.get("id", record.get("resource_id"))
            expected_type = ref["resource_type"]
            candidates_with_leaf = []
            candidates_with_parsed = []
            matching_payloads = []
            mismatch_categories = set()
            candidate_evidence = []
            for path, data in candidate_data:
                if "error" in data:
                    candidate_evidence.append({
                        "source_file": path.relative_to(source).as_posix(),
                        "resource_leaf_found": False,
                        "parsed_entry_found": False,
                        "content_matches": False,
                        "error": data["error"],
                    })
                    continue
                raw = data["raw_index"]
                matching_leaves = [
                    leaf for leaf in raw.get("resources", [])
                    if resource_identity(leaf.get("resource_path", []), expected_type, expected_id)
                ]
                if matching_leaves:
                    candidates_with_leaf.append(path)
                    for leaf in matching_leaves:
                        parts = leaf.get("resource_path", [])
                        matching_payloads.append({
                            "source_file": path.relative_to(source).as_posix(),
                            "resource_path": parts,
                            "size": leaf.get("size"),
                            "sha256": leaf.get("sha256"),
                        })

                parsed_entries = data["parsed"].get(ref["kind"], [])
                matches = [
                    entry for entry in parsed_entries
                    if parsed_identity(entry.get("resource_id", ""), expected_type, expected_id)
                ]
                candidate_diffs = set()
                if matches:
                    candidates_with_parsed.append(path)
                    for entry in matches:
                        diffs = compare_dialog(record, entry) if ref["kind"] == "dialogs" else compare_menu(record, entry)
                        if not diffs:
                            candidate_diffs.clear()
                            break
                        candidate_diffs.update(diffs)
                candidate_exact = bool(matches) and not candidate_diffs
                mismatch_categories.update(candidate_diffs)
                candidate_evidence.append({
                    "source_file": path.relative_to(source).as_posix(),
                    "resource_leaf_found": bool(matching_leaves),
                    "parsed_entry_found": bool(matches),
                    "content_matches": candidate_exact,
                    "mismatch_categories": sorted(candidate_diffs),
                    "source_resource_payloads": [
                        {
                            "resource_path": leaf.get("resource_path"),
                            "size": leaf.get("size"),
                            "sha256": leaf.get("sha256"),
                        }
                        for leaf in matching_leaves
                    ],
                })

            exact = any(item.get("content_matches", False) for item in candidate_evidence)

            reference_results.append({
                "manifest": manifests[ref["kind"]][0].name,
                "manifest_record": ref["record_index"],
                "module": module_name,
                "resource_type": f"#{expected_type}",
                "resource_id": expected_id,
                "source_candidate_count": len(candidates),
                "source_candidate_paths": [path.relative_to(source).as_posix() for path in candidates],
                "source_resource_leaf_found": bool(candidates_with_leaf),
                "source_parser_entry_found": bool(candidates_with_parsed),
                "manifest_content_matches_source_parser": exact,
                "mismatch_categories": sorted(mismatch_categories) if not exact else [],
                "source_candidate_evidence": candidate_evidence,
                "source_resource_payloads": matching_payloads,
            })

        module_results.append({
            "module": module_name,
            "reference_count": len(references),
            "source_candidate_count": len(candidates),
            "source_candidates": [path.relative_to(source).as_posix() for path in candidates],
            "candidate_resource_walks": [
                {
                    "source_file": path.relative_to(source).as_posix(),
                    "source_sha256": data.get("raw_index", {}).get("source_sha256"),
                    "resource_status": data.get("raw_index", {}).get("status", "failed"),
                    "resource_count": data.get("raw_index", {}).get("resource_count", 0),
                    "resource_errors": len(data.get("raw_index", {}).get("errors", [])),
                    "parsed_dialogs": data.get("parsed", {}).get("dialog_count", 0),
                    "parsed_menus": data.get("parsed", {}).get("menu_count", 0),
                    "parsed_dialog_resource_errors": data.get("parsed", {}).get("resource_tree_audit", {}).get("data_entries_invalid", 0),
                    "error": data.get("error"),
                }
                for path, data in candidate_data
            ],
        })

    summary = {
        "schema": "resource-manifest-reconciliation-v1",
        "source": str(source),
        "unpacked": str(unpacked),
        "scope": "Only resource IDs referenced in dialogs.json and menus.json are reconciled; this does not certify unreferenced resources or whole-application completeness.",
        "resource_reference_count": len(reference_results),
        "invalid_manifest_records": len(invalid_records),
        "invalid_manifest_record_details": invalid_records,
        "referenced_modules": len(module_results),
        "modules_without_source_candidates": sum(1 for item in module_results if item["source_candidate_count"] == 0),
        "modules_with_ambiguous_source_candidates": sum(1 for item in module_results if item["source_candidate_count"] > 1),
        "source_candidate_parse_failures": sum(
            1 for module in module_results for walk in module["candidate_resource_walks"] if walk["error"]
        ),
        "source_resource_leaves_found": sum(1 for item in reference_results if item["source_resource_leaf_found"]),
        "source_parser_entries_found": sum(1 for item in reference_results if item["source_parser_entry_found"]),
        "manifest_records_matching_source_parser": sum(1 for item in reference_results if item["manifest_content_matches_source_parser"]),
        "manifest_records_with_source_mismatches": sum(1 for item in reference_results if item["mismatch_categories"]),
        "source_references_unmatched": sum(1 for item in reference_results if not item["source_resource_leaf_found"]),
        "resource_walks_partial_or_failed": sum(
            1 for module in module_results for walk in module["candidate_resource_walks"]
            if walk["resource_status"] != "complete" or walk["resource_errors"] > 0
        ),
        "modules": module_results,
        "references": reference_results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    console = {key: value for key, value in summary.items() if key not in {"modules", "references", "invalid_manifest_record_details"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
