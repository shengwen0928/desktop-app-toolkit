#!/usr/bin/env python3
"""Parse XML directly from raw PE resource payloads, independent of file extension."""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
from pathlib import Path

from extract_xml_resource_trees import xml_index


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def xml_candidate(raw: bytes) -> bool:
    def has_xml_markup(text: str) -> bool:
        prefix = text.lstrip(" \t\r\n\ufeff")
        while prefix.startswith("<!--"):
            end = prefix.find("-->", 4)
            if end < 0:
                return True
            prefix = prefix[end + 3:].lstrip(" \t\r\n")
        return prefix.startswith(("<?xml", "<!DOCTYPE")) or (
            len(prefix) > 1 and prefix[0] == "<" and (prefix[1].isalpha() or prefix[1] in "_:")
        )

    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        codec = "utf-16-le" if raw.startswith(b"\xff\xfe") else "utf-16-be"
        text = raw[2:4098].decode(codec, errors="strict")
        return has_xml_markup(text)
    prefix = raw.removeprefix(b"\xef\xbb\xbf").lstrip(b" \t\r\n")
    while prefix.startswith(b"<!--"):
        end = prefix.find(b"-->", 4)
        if end < 0:
            return True
        prefix = prefix[end + 3:].lstrip(b" \t\r\n")
    return prefix.startswith((b"<?xml", b"<!DOCTYPE")) or (
        len(prefix) > 1 and prefix[0:1] == b"<" and (prefix[1:2].isalpha() or prefix[1:2] in (b"_", b":"))
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Full pe-resource-payload-coverage-v1 report")
    parser.add_argument("--resource-types", nargs="+", required=True, help="Resource type labels, such as #10")
    parser.add_argument("--out", type=Path, required=True, help="Write a new provenance-preserving XML decode report")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a pe-resource-payload-coverage-v1 report")
    dump_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    source_root = Path(coverage.get("source_root") or "").resolve()
    if not dump_root.is_dir() or not source_root.is_dir():
        parser.error("coverage report must point to existing source and raw payload directories")
    if coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage report contains raw payload dump validation errors")

    requested_types = set(args.resource_types)
    all_records = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    selected = [
        item for item in all_records
        if item.get("resource_path") and item["resource_path"][0] in requested_types
    ]
    absent_types = requested_types - {item["resource_path"][0] for item in selected}
    if absent_types:
        parser.error(f"requested resource types absent from coverage: {sorted(absent_types)}")

    source_module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    xml_errors: list[dict] = []
    rows: list[dict] = []
    xml_candidates = 0
    non_xml_count = 0
    for item in sorted(selected, key=lambda row: (row["source_file"].casefold(), row["resource_path"])):
        source_file = item["source_file"]
        source_module = (source_root / Path(source_file)).resolve()
        if not source_module.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source module path escapes coverage source root"})
            continue
        if source_file not in source_module_hashes:
            try:
                actual_module_hash = sha256_file(source_module)
                expected_module_hash = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if actual_module_hash != expected_module_hash:
                    raise ValueError("source PE SHA-256 differs from coverage report")
                source_module_hashes[source_file] = actual_module_hash
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue

        payload_relative = item.get("dumped_file")
        if not payload_relative:
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": "coverage report has no raw payload path"})
            continue
        payload_path = (dump_root / Path(payload_relative)).resolve()
        if not payload_path.is_relative_to(dump_root):
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": "payload path escapes raw dump root"})
            continue
        try:
            raw = payload_path.read_bytes()
            actual_hash = hashlib.sha256(raw).hexdigest()
            if len(raw) != item.get("size") or actual_hash != item.get("sha256"):
                raise ValueError("raw payload size or SHA-256 differs from PE resource leaf")
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": f"{type(error).__name__}: {error}"})
            continue

        try:
            is_xml = xml_candidate(raw)
        except UnicodeError as error:
            xml_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": f"XML prolog decode failed: {error}"})
            continue
        if not is_xml:
            non_xml_count += 1
            continue

        xml_candidates += 1
        try:
            index = xml_index(raw)
            rows.append({
                "source_file": source_file,
                "source_module_sha256": source_module_hashes[source_file],
                "resource_path": item["resource_path"],
                "source_payload_size": len(raw),
                "source_payload_sha256": actual_hash,
                "raw_payload_file": payload_relative,
                "xml": index,
            })
        except Exception as error:
            xml_errors.append({
                "source_file": source_file,
                "resource_path": item["resource_path"],
                "source_payload_sha256": actual_hash,
                "error": f"{type(error).__name__}: {error}",
            })

    root_tags = collections.Counter(row["xml"]["root_tag"] for row in rows)
    summary = {
        "schema": "pe-resource-xml-decode-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(dump_root),
        "resource_types": sorted(requested_types),
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(source_module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_error_count": len(payload_errors),
        "xml_candidate_count": xml_candidates,
        "xml_parsed_count": len(rows),
        "non_xml_payload_count": non_xml_count,
        "xml_parse_error_count": len(xml_errors),
        "root_tag_counts": dict(sorted(root_tags.items())),
        "scope": "XML detection and parsing are applied directly to raw PE resource payloads regardless of file extension. The tree records do not prove resource consumer behavior, UI placement, or Rust application equivalence.",
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "xml_errors": xml_errors,
        "resources": rows,
    }
    out = args.out.resolve(strict=False)
    if out.exists() or out.is_relative_to(dump_root) or out.is_relative_to(source_root):
        parser.error("--out must be a new path outside both source and raw payload trees")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("xb") as stream:
        stream.write((json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    console = {key: value for key, value in summary.items() if key not in {"resources", "source_module_errors", "payload_integrity_errors", "xml_errors"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or xml_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
