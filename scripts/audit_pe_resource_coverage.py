#!/usr/bin/env python3
"""Inventory every bounded PE resource leaf and find exact payload copies in an extracted tree.

This is a raw-byte provenance audit. Hash misses do not imply that a resource was
not transformed, decoded, decompiled, or represented in another format.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import quote

from deep_pe_rsrc_extractor import dump_all_resources


PE_EXTENSIONS = {".exe", ".dll", ".ocx", ".mui", ".arx", ".crx", ".dbx"}


def walk_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for base, dirs, names in os.walk(root):
        dirs.sort(key=str.casefold)
        files.extend(Path(base, name) for name in sorted(names, key=str.casefold))
    return sorted(files, key=lambda path: path.relative_to(root).as_posix().casefold())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def resource_type(path: list[str]) -> str:
    return path[0] if path else "<root>"


def safe_resource_parts(parts: list[str]) -> Path:
    encoded = []
    for part in parts:
        suffix = hashlib.sha256(part.encode("utf-8")).hexdigest()[:10]
        encoded.append(f"{quote(part, safe='-_.')[:100]}~{suffix}")
    return Path(*encoded)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Installed/source application tree")
    parser.add_argument("--unpacked", type=Path, required=True, help="Extraction/decompilation output tree")
    parser.add_argument("--out", type=Path, required=True, help="Full JSON evidence report")
    parser.add_argument("--dump-dir", type=Path, help="Optional new directory for a provenance-preserving raw payload supplement")
    parser.add_argument("--verify-existing-dump", action="store_true", help="Verify an existing --dump-dir without overwriting or creating payload files")
    args = parser.parse_args()
    source, unpacked = args.source.resolve(), args.unpacked.resolve()
    if not source.is_dir() or not unpacked.is_dir():
        parser.error("--source and --unpacked must both be existing directories")
    dump_dir = args.dump_dir.resolve() if args.dump_dir else None
    if args.verify_existing_dump and (not dump_dir or not dump_dir.is_dir()):
        parser.error("--verify-existing-dump requires an existing --dump-dir")
    if dump_dir and dump_dir.exists() and any(dump_dir.iterdir()) and not args.verify_existing_dump:
        parser.error("--dump-dir must not exist or must be empty; existing files are never overwritten")

    # Snapshot the existing extraction before any optional supplement is written.
    # This keeps the baseline coverage result independent of the payload dump.
    output_hashes: dict[str, list[str]] = collections.defaultdict(list)
    output_hash_errors: list[dict] = []
    output_files = walk_files(unpacked)
    if dump_dir and dump_dir.is_relative_to(unpacked):
        output_files = [path for path in output_files if not path.is_relative_to(dump_dir)]
    for path in output_files:
        try:
            output_hashes[sha256_file(path)].append(path.relative_to(unpacked).as_posix())
        except OSError as exc:
            output_hash_errors.append({"file": path.relative_to(unpacked).as_posix(), "error": str(exc)})

    source_files = walk_files(source)
    candidates = [p for p in source_files if p.suffix.casefold() in PE_EXTENSIONS]
    leaves: list[dict] = []
    parse_errors: list[dict] = []
    non_pe_candidates: list[dict] = []
    no_resource_tree: list[str] = []
    source_modules: dict[str, dict] = {}
    resource_tree_count = 0
    for path in candidates:
        rel = path.relative_to(source).as_posix()
        try:
            with path.open("rb") as stream:
                signature = stream.read(2)
            if signature != b"MZ":
                non_pe_candidates.append({"source_file": rel, "reason": "missing_MZ_signature"})
                continue
            target_dir = dump_dir / Path(rel) if dump_dir and not args.verify_existing_dump else None
            index = dump_all_resources(path, target_dir)
            source_modules[rel] = {
                "sha256": index.get("source_sha256"),
                "resource_status": index.get("status"),
                "resource_leaf_count": index.get("resource_count", 0),
                "resource_errors": index.get("errors", []),
            }
            if index.get("status") == "no_rsrc":
                no_resource_tree.append(rel)
            else:
                resource_tree_count += 1
            if index.get("errors"):
                parse_errors.append({"source_file": rel, "errors": index["errors"]})
            for item in index.get("resources", []):
                if dump_dir and args.verify_existing_dump:
                    rel_dump = Path(rel) / safe_resource_parts(item.get("resource_path", []))
                    dumped_file = rel_dump.as_posix()
                elif dump_dir and item.get("file"):
                    dumped_file = Path(item["file"]).relative_to(dump_dir).as_posix()
                else:
                    dumped_file = None
                leaves.append({
                    "source_file": rel,
                    "resource_path": item.get("resource_path", []),
                    "size": item.get("size", 0),
                    "sha256": item.get("sha256", ""),
                    "dumped_file": dumped_file,
                })
        except Exception as exc:  # preserve per-file failures instead of stopping the inventory
            parse_errors.append({"source_file": rel, "error": f"{type(exc).__name__}: {exc}"})

    matched = [item for item in leaves if item["sha256"] in output_hashes]
    matched_hashes = {item["sha256"] for item in matched}
    unmatched = [item for item in leaves if item["sha256"] not in output_hashes]
    types = collections.Counter(resource_type(item["resource_path"]) for item in leaves)
    matched_types = collections.Counter(resource_type(item["resource_path"]) for item in matched)
    dump_validation_errors: list[dict] = []
    if dump_dir:
        for item in leaves:
            if not item["dumped_file"]:
                dump_validation_errors.append({"source_file": item["source_file"], "resource_path": item["resource_path"], "error": "payload was not written"})
                continue
            dumped = dump_dir / Path(item["dumped_file"])
            try:
                actual_size = dumped.stat().st_size
                actual_hash = sha256_file(dumped)
                if actual_size != item["size"] or actual_hash != item["sha256"]:
                    dump_validation_errors.append({"file": item["dumped_file"], "expected_size": item["size"], "actual_size": actual_size, "expected_sha256": item["sha256"], "actual_sha256": actual_hash})
            except OSError as exc:
                dump_validation_errors.append({"file": item["dumped_file"], "error": str(exc)})
    report = {
        "schema": "pe-resource-payload-coverage-v1",
        "source_root": str(source),
        "unpacked_root": str(unpacked),
        "raw_payload_supplement_root": str(dump_dir) if dump_dir else None,
        "method": "Parse each MZ candidate PE resource tree; SHA-256 every bounded resource payload; search exact payload hashes across every unpacked file.",
        "interpretation_limit": "An exact hash hit proves identical payload bytes exist in the output tree. A miss does not prove absence: transformed, decoded, decompiled, localized, or structurally represented content requires a format-aware provenance audit.",
        "source_file_count": len(source_files),
        "pe_extension_candidate_count": len(candidates),
        "non_pe_candidate_count": len(non_pe_candidates),
        "non_pe_candidates": non_pe_candidates,
        "pe_resource_tree_count": resource_tree_count,
        "pe_without_resource_tree_count": len(no_resource_tree),
        "pe_without_resource_tree": no_resource_tree,
        "source_modules": source_modules,
        "resource_tree_parse_error_count": len(parse_errors),
        "resource_tree_parse_errors": parse_errors,
        "resource_leaf_count": len(leaves),
        "unique_resource_payload_hash_count": len({item["sha256"] for item in leaves}),
        "resource_type_counts": dict(sorted(types.items())),
        "unpacked_file_count": len(output_files),
        "unpacked_file_hash_errors": output_hash_errors,
        "exact_payload_leaf_match_count": len(matched),
        "exact_unique_payload_hash_match_count": len(matched_hashes),
        "unmatched_payload_leaf_count": len(unmatched),
        "exact_payload_match_counts_by_type": dict(sorted(matched_types.items())),
        "raw_payload_dump_leaf_count": sum(1 for item in leaves if item["dumped_file"]),
        "raw_payload_dump_validation_error_count": len(dump_validation_errors),
        "raw_payload_dump_validation_errors": dump_validation_errors,
        "matches": [
            {**item, "unpacked_files": output_hashes[item["sha256"]]}
            for item in matched
        ],
        "unmatched_payloads": unmatched,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary = {key: value for key, value in report.items() if key not in {"matches", "unmatched_payloads", "non_pe_candidates", "pe_without_resource_tree", "resource_tree_parse_errors", "source_modules"}}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not parse_errors and not output_hash_errors and not dump_validation_errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
