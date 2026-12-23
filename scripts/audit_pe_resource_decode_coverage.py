#!/usr/bin/env python3
"""Report which real PE resource types have structured decoders vs raw preservation only.

Consumes the full raw-payload provenance report from audit_pe_resource_coverage.py,
rechecks source PE hashes, then runs the toolkit's actual PE resource parser on each
MZ candidate. It does not treat a recognized resource type or byte-identical dump as
semantic decoding.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
from pathlib import Path

from deep_pe_rsrc_extractor import extract_pe_resources


STRUCTURED_DECODERS = {
    "#4": ("menus", "menu_resources_parsed"),
    "#5": ("dialogs", "dialog_resources_parsed"),
    "#6": ("strings", "string_entries"),
    "#9": ("accels", "accelerator_resources_parsed"),
    "#3": ("exported_icon_records", "icon_image_payloads_linked"),
    "#14": ("exported_icon_records", "group_icon_ico_exports"),
    "#16": ("versions", "version_records"),
    "#241": ("toolbars", "toolbar_resources_parsed"),
    "REGISTRY": ("registry_resources", "registry_text_records"),
}
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def type_counts(coverage: dict) -> collections.Counter[str]:
    return collections.Counter({
        str(key): int(value)
        for key, value in coverage.get("resource_type_counts", {}).items()
    })


def canonical_type(value: str) -> str:
    text = str(value)
    return f"#{int(text)}" if text.isdecimal() else text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Real installed application tree")
    parser.add_argument("--coverage", type=Path, required=True, help="Full audit_pe_resource_coverage.py JSON report")
    parser.add_argument("--out", type=Path, required=True, help="Write the structured decoder coverage report")
    parser.add_argument("--icon-output", type=Path, help="Optional new/empty directory for real PE group-icon .ico exports")
    args = parser.parse_args()
    source = args.source.resolve()
    if not source.is_dir():
        parser.error("--source must be an existing directory")
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a full pe-resource-payload-coverage-v1 report")
    if Path(coverage.get("source_root", "")).resolve() != source:
        parser.error("coverage report source_root does not match --source")

    raw_type_counts = type_counts(coverage)
    icon_output = args.icon_output.resolve() if args.icon_output else None
    if icon_output and icon_output.exists() and any(icon_output.iterdir()):
        parser.error("--icon-output must be new or empty; existing icon files are never overwritten")
    output_counts: collections.Counter[str] = collections.Counter()
    decoder_output_counts: collections.Counter[str] = collections.Counter()
    parse_errors: list[dict] = []
    resource_id_errors: list[dict] = []
    module_results: list[dict] = []
    source_modules = coverage.get("source_modules", {})
    coverage_leaves: dict[str, dict[tuple[str, ...], dict]] = collections.defaultdict(dict)
    duplicate_coverage_paths: list[dict] = []
    for item in coverage.get("matches", []) + coverage.get("unmatched_payloads", []):
        source_file = str(item.get("source_file", ""))
        raw_path = item.get("resource_path")
        if not source_file or not isinstance(raw_path, list) or not raw_path:
            resource_id_errors.append({"kind": "invalid_coverage_leaf", "record": item})
            continue
        normalized_path = (canonical_type(str(raw_path[0])), *(str(part) for part in raw_path[1:]))
        if normalized_path in coverage_leaves[source_file]:
            duplicate_coverage_paths.append({"source_file": source_file, "resource_path": list(normalized_path)})
        coverage_leaves[source_file][normalized_path] = {
            "size": item.get("size"),
            "sha256": item.get("sha256"),
            "dumped_file": item.get("dumped_file"),
        }
    orphan_coverage_modules = sorted(set(coverage_leaves) - set(source_modules), key=str.casefold)
    for source_file in orphan_coverage_modules:
        resource_id_errors.append({
            "kind": "coverage_module_missing_from_source_inventory",
            "source_file": source_file,
            "coverage_leaf_count": len(coverage_leaves[source_file]),
        })
    for relative, source_record in sorted(source_modules.items(), key=lambda item: item[0].casefold()):
        path = source / Path(relative)
        try:
            if not path.resolve().is_relative_to(source):
                raise ValueError("source module path escapes --source")
            actual_sha = sha256_file(path)
            if actual_sha != source_record.get("sha256"):
                raise ValueError("source SHA-256 differs from the paired resource coverage report")
            module_icon_dir = icon_output / Path(relative) if icon_output else None
            if module_icon_dir and not module_icon_dir.resolve().is_relative_to(icon_output):
                raise ValueError("module icon output path escapes --icon-output")
            parsed = extract_pe_resources(path, dump_icons_dir=module_icon_dir)
            tree = parsed.get("resource_tree_audit", {})
            leaves_by_type = {canonical_type(k): int(v) for k, v in tree.get("leaf_entries_by_type", {}).items()}
            actual_leaf_index: dict[tuple[str, ...], dict] = {}
            duplicate_actual_paths = []
            for leaf in tree.get("leaf_entries", []):
                raw_path = leaf.get("resource_path")
                if not isinstance(raw_path, list) or not raw_path:
                    resource_id_errors.append({"kind": "invalid_parser_leaf", "source_file": relative, "leaf": leaf})
                    continue
                normalized_path = (canonical_type(str(raw_path[0])), *(str(part) for part in raw_path[1:]))
                if normalized_path in actual_leaf_index:
                    duplicate_actual_paths.append(list(normalized_path))
                actual_leaf_index[normalized_path] = {"size": leaf.get("size"), "sha256": leaf.get("sha256")}
            expected_leaf_index = coverage_leaves.get(relative, {})
            missing_paths = sorted(set(expected_leaf_index) - set(actual_leaf_index))
            extra_paths = sorted(set(actual_leaf_index) - set(expected_leaf_index))
            payload_mismatches = [
                {"resource_path": list(resource_path), "coverage": expected_leaf_index[resource_path], "parser": actual_leaf_index[resource_path]}
                for resource_path in sorted(set(expected_leaf_index) & set(actual_leaf_index))
                if {key: expected_leaf_index[resource_path][key] for key in ("size", "sha256")}
                != actual_leaf_index[resource_path]
            ]
            typed_leaf_count = sum(leaves_by_type.values())
            if typed_leaf_count != len(actual_leaf_index):
                resource_id_errors.append({
                    "kind": "parser_leaf_type_count_mismatch",
                    "source_file": relative,
                    "typed_leaf_count": typed_leaf_count,
                    "resource_path_leaf_count": len(actual_leaf_index),
                })
            if missing_paths or extra_paths or payload_mismatches or duplicate_actual_paths:
                resource_id_errors.append({
                    "kind": "source_resource_id_reconciliation_mismatch",
                    "source_file": relative,
                    "coverage_leaf_count": len(expected_leaf_index),
                    "parser_leaf_count": len(actual_leaf_index),
                    "missing_paths": [list(item) for item in missing_paths[:20]],
                    "extra_paths": [list(item) for item in extra_paths[:20]],
                    "payload_mismatches": payload_mismatches[:20],
                    "duplicate_parser_paths": duplicate_actual_paths[:20],
                })
            module_types = []
            for resource_type, leaf_count in sorted(leaves_by_type.items()):
                output_counts[resource_type] += leaf_count
                decoder = STRUCTURED_DECODERS.get(resource_type)
                if decoder:
                    result_key, output_key = decoder
                    if resource_type == "#3":
                        parsed_count = sum(
                            len(record.get("image_resource_payloads", []))
                            for record in parsed.get(result_key, [])
                        )
                        status = "icon_payloads_linked_into_group_ico" if icon_output else "optional_icon_linking_not_requested"
                    elif resource_type == "#14":
                        parsed_count = len(parsed.get(result_key, []))
                        status = "group_icon_ico_export_observed" if icon_output else "optional_group_icon_export_not_requested"
                    else:
                        parsed_count = len(parsed.get(result_key, []))
                        status = "structured_decoder_output_observed"
                    decoder_output_counts[resource_type] += parsed_count
                    comparable = resource_type not in {"#6"}
                    unrepresented = max(0, leaf_count - parsed_count) if comparable else None
                else:
                    parsed_count = 0
                    output_key = None
                    status = "raw_payload_only_no_structured_decoder_in_this_tool"
                    comparable = False
                    unrepresented = None
                module_types.append({
                    "resource_type": resource_type,
                    "source_leaf_count": leaf_count,
                    "handling": status,
                    "decoder_output": output_key,
                    "decoder_record_count": parsed_count,
                    "leaf_output_comparable": comparable,
                    "leaves_without_one_to_one_decoder_record": unrepresented,
                })
            icon_exports = []
            for icon_record in parsed.get("exported_icon_records", []):
                export_path = Path(icon_record["file"]).resolve()
                if icon_output is None or not export_path.is_relative_to(icon_output):
                    raise ValueError("exported icon path is outside --icon-output")
                if not export_path.is_file():
                    raise FileNotFoundError(f"exported icon is missing: {export_path}")
                actual_size = export_path.stat().st_size
                actual_sha = sha256_file(export_path)
                if actual_size != icon_record.get("size") or actual_sha != icon_record.get("sha256"):
                    raise ValueError(f"exported icon failed size/SHA-256 readback: {export_path}")
                icon_exports.append({
                    "source_resource_path": icon_record["resource_path"],
                    "language": icon_record["language"],
                    "image_resource_ids": icon_record["image_resource_ids"],
                    "image_resource_payloads": icon_record["image_resource_payloads"],
                    "file": export_path.relative_to(icon_output).as_posix(),
                    "image_count": icon_record["image_count"],
                    "size": actual_size,
                    "sha256": actual_sha,
                })
            module_results.append({
                "source_file": relative,
                "source_sha256": actual_sha,
                "resource_tree_status": source_record.get("resource_status"),
                "resource_tree_errors": (
                    len(tree.get("data_entries_invalid", []))
                    if isinstance(tree.get("data_entries_invalid"), list)
                    else int(tree.get("data_entries_invalid", 0))
                ),
                "unsupported_root_types": tree.get("unsupported_root_types", {}),
                "resource_id_leaf_count": len(actual_leaf_index),
                "resource_id_reconciliation_status": "exact" if not (typed_leaf_count != len(actual_leaf_index) or missing_paths or extra_paths or payload_mismatches or duplicate_actual_paths) else "mismatch",
                "icon_group_resource_count": parsed.get("icon_groups", 0),
                "exported_icon_count": len(icon_exports),
                "icon_exports": icon_exports,
                "unexported_icon_groups": parsed.get("unexported_icon_groups", []),
                "types": module_types,
            })
        except Exception as error:
            parse_errors.append({"source_file": relative, "error": f"{type(error).__name__}: {error}"})

    source_icon_payloads: dict[tuple[str, str, str], dict] = {}
    for item in coverage.get("matches", []) + coverage.get("unmatched_payloads", []):
        resource_path = item.get("resource_path", [])
        if len(resource_path) >= 3 and resource_path[0] == "#3":
            key = (item["source_file"], resource_path[1], resource_path[2])
            source_icon_payloads[key] = {"size": item.get("size"), "sha256": item.get("sha256")}

    icon_reference_counts: collections.Counter[tuple[str, str, str]] = collections.Counter()
    icon_payload_mismatches = []
    icon_reference_extras = []
    if icon_output:
        for module in module_results:
            for icon in module["icon_exports"]:
                for payload in icon["image_resource_payloads"]:
                    key = (module["source_file"], payload["resource_id"], payload["language"])
                    icon_reference_counts[key] += 1
                    expected = source_icon_payloads.get(key)
                    if expected is None:
                        icon_reference_extras.append({"source_file": key[0], "resource_id": key[1], "language": key[2]})
                    elif expected != {"size": payload["size"], "sha256": payload["sha256"]}:
                        icon_payload_mismatches.append({
                            "source_file": key[0], "resource_id": key[1], "language": key[2],
                            "expected": expected,
                            "actual": {"size": payload["size"], "sha256": payload["sha256"]},
                        })
    icon_reference_missing = [
        {"source_file": key[0], "resource_id": key[1], "language": key[2]}
        for key in sorted(set(source_icon_payloads) - set(icon_reference_counts))
    ] if icon_output else []
    icon_reference_duplicates = [
        {"source_file": key[0], "resource_id": key[1], "language": key[2], "reference_count": count}
        for key, count in sorted(icon_reference_counts.items()) if count != 1
    ] if icon_output else []
    icon_linking_exact = bool(icon_output) and not any((
        icon_reference_missing, icon_reference_extras, icon_reference_duplicates, icon_payload_mismatches
    )) and len(source_icon_payloads) == sum(icon_reference_counts.values())

    type_results = []
    for resource_type, leaf_count in sorted(raw_type_counts.items()):
        decoder = STRUCTURED_DECODERS.get(resource_type)
        if decoder:
            handling = "structured_decoder_available"
            decoder_name = decoder[1]
            comparable = resource_type not in {"#6"}
        else:
            handling = "raw_payload_preserved_but_no_structured_decoder_in_this_tool"
            decoder_name = None
            comparable = False
        type_results.append({
            "resource_type": resource_type,
            "source_leaf_count": leaf_count,
            "leaf_count_walked_by_structured_extractor": output_counts[resource_type],
            "leaf_count_not_walked_by_structured_extractor": max(0, leaf_count - output_counts[resource_type]),
            "decoder_handling": handling,
            "decoder": decoder_name,
            "decoder_output_record_count": decoder_output_counts[resource_type],
            "leaf_to_record_comparison_meaningful": comparable,
        })

    summary = {
        "schema": "pe-resource-decoder-coverage-v1",
        "source_root": str(source),
        "paired_raw_payload_coverage": str(args.coverage.resolve()),
        "icon_output_root": str(icon_output) if icon_output else None,
        "scope": "Classifies the resource-type handling in deep_pe_rsrc_extractor.py. Raw payload preservation is not semantic decoding; decoder output counts are not proof of behavioral equivalence.",
        "source_pe_module_count": len(source_modules),
        "source_pe_modules_reparsed": len(module_results),
        "source_parse_error_count": len(parse_errors),
        "paired_raw_payload_dump_leaf_count": coverage.get("raw_payload_dump_leaf_count", 0),
        "paired_raw_payload_dump_validation_error_count": coverage.get("raw_payload_dump_validation_error_count", 0),
        "exported_icon_count": sum(module["exported_icon_count"] for module in module_results),
        "unexported_icon_group_count": sum(len(module["unexported_icon_groups"]) for module in module_results),
        "icon_source_resource_count": len(source_icon_payloads),
        "icon_source_resource_reference_count": sum(icon_reference_counts.values()),
        "icon_source_resource_linking_status": "exact" if icon_linking_exact else "not_requested" if not icon_output else "mismatch",
        "icon_source_resources_missing_from_groups": icon_reference_missing,
        "icon_group_references_without_source_resource": icon_reference_extras,
        "icon_source_resources_referenced_more_or_less_than_once": icon_reference_duplicates,
        "icon_source_payload_hash_or_size_mismatches": icon_payload_mismatches,
        "resource_type_count": len(raw_type_counts),
        "resource_leaf_count": sum(raw_type_counts.values()),
        "resource_leaf_count_enumerated_by_deep_pe_parser": sum(output_counts.values()),
        "resource_leaf_count_not_enumerated_by_deep_pe_parser": max(0, sum(raw_type_counts.values()) - sum(output_counts.values())),
        "resource_id_reconciliation": {
            "expected_coverage_leaf_count": sum(len(rows) for rows in coverage_leaves.values()),
            "parser_leaf_count": sum(module.get("resource_id_leaf_count", 0) for module in module_results),
            "duplicate_coverage_path_count": len(duplicate_coverage_paths),
            "module_or_leaf_mismatch_count": len(resource_id_errors),
            "status": "exact" if not duplicate_coverage_paths and not resource_id_errors else "mismatch",
            "duplicate_coverage_paths": duplicate_coverage_paths[:100],
            "errors": resource_id_errors,
        },
        "resource_type_counts": dict(sorted(raw_type_counts.items())),
        "types_with_structured_decoder": sorted(set(raw_type_counts) & set(STRUCTURED_DECODERS)),
        "raw_payload_only_types": sorted(set(raw_type_counts) - set(STRUCTURED_DECODERS)),
        "type_results": type_results,
        "module_parse_errors": parse_errors,
        "modules": module_results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    console = {key: value for key, value in summary.items() if key not in {"modules", "type_results", "resource_type_counts"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    icon_link_errors = any((icon_reference_missing, icon_reference_extras, icon_reference_duplicates, icon_payload_mismatches))
    return 1 if parse_errors or resource_id_errors or duplicate_coverage_paths or summary["unexported_icon_group_count"] or icon_link_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
