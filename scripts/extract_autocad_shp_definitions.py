#!/usr/bin/env python3
"""Index real AutoCAD ASCII SHP shape/font definitions without compiling them."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


HEADER = re.compile(r"^\*\s*([^,]+),\s*([0-9]+)\s*,(.*)$")
AUTOCAD_HEADER = re.compile(rb"^\s*\*\s*(?:UNIFONT|[0-9]+)\s*,\s*[0-9]+\s*,")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def split_fields(text: str) -> list[str]:
    fields: list[str] = []
    depth = 0
    start = 0
    for offset, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("closing parenthesis without an opening parenthesis")
        elif char == "," and depth == 0:
            fields.append(text[start:offset].strip())
            start = offset + 1
    if depth:
        raise ValueError("unclosed parenthesized displacement")
    tail = text[start:].strip()
    if tail:
        fields.append(tail)
    return fields


def parse_number(token: str) -> dict[str, Any]:
    raw = token.strip()
    sign = -1 if raw.startswith("-") else 1
    unsigned = raw[1:] if raw[:1] in "+-" else raw
    if re.fullmatch(r"0[0-9A-Fa-f]{2}|0[0-9A-Fa-f]{4}", unsigned):
        value = int(unsigned[1:], 16) * sign
        notation = "hexadecimal_specification_value"
    elif re.fullmatch(r"[0-9]+", unsigned):
        value = int(unsigned, 10) * sign
        notation = "decimal"
    else:
        raise ValueError(f"not a decimal or 0-prefixed hexadecimal specification: {raw!r}")
    return {"raw": raw, "value": value, "notation": notation}


def parse_specification(token: str) -> dict[str, Any]:
    raw = token.strip()
    if raw.startswith("(") and raw.endswith(")"):
        inner = raw[1:-1]
        parts = split_fields(inner)
        if not parts:
            raise ValueError("empty displacement tuple")
        return {"raw": raw, "kind": "tuple", "values": [parse_number(part) for part in parts]}
    if "(" in raw or ")" in raw:
        raise ValueError(f"unbalanced tuple token: {raw!r}")
    return {"raw": raw, "kind": "scalar", **parse_number(raw)}


def encoded_specification_byte_count(values: list[dict[str, Any]], unicode_font: bool) -> tuple[int, int]:
    """Count source specbytes, widening Unicode code-7 references to two bytes."""
    raw_values = [item["value"] for item in values]
    index = 0
    subshape_references = 0

    def take(count: int, context: str) -> None:
        nonlocal index
        if index + count > len(raw_values):
            raise ValueError(f"incomplete {context} command")
        index += count

    while index < len(raw_values):
        opcode = raw_values[index]
        index += 1
        if opcode == 0:
            if index != len(raw_values):
                raise ValueError("specification bytes follow end-of-shape code")
            break
        if opcode in (3, 4):
            take(1, f"opcode {opcode}")
        elif opcode == 7:
            take(1, "opcode 7 subshape reference")
            if unicode_font:
                subshape_references += 1
        elif opcode == 8:
            take(2, "opcode 8 displacement")
        elif opcode == 9:
            while True:
                if index + 2 > len(raw_values):
                    raise ValueError("unterminated opcode 9 displacement sequence")
                x, y = raw_values[index:index + 2]
                index += 2
                if x == 0 and y == 0:
                    break
        elif opcode == 10:
            take(2, "opcode 10 arc")
        elif opcode == 11:
            take(5, "opcode 11 fractional arc")
        elif opcode == 12:
            take(3, "opcode 12 bulge arc")
        elif opcode == 13:
            while True:
                if index + 2 > len(raw_values):
                    raise ValueError("unterminated opcode 13 displacement sequence")
                x, y = raw_values[index:index + 2]
                index += 2
                if x == 0 and y == 0:
                    break
                take(1, "opcode 13 bulge")
    return len(raw_values) + subshape_references, subshape_references


def first_shape_header(data: bytes) -> bool:
    for line in data.splitlines()[:256]:
        stripped = line.strip()
        if not stripped or stripped.startswith(b";"):
            continue
        return AUTOCAD_HEADER.match(stripped) is not None
    return False


def index_file(path: Path, source_root: Path) -> dict[str, Any]:
    data = path.read_bytes()
    relative = path.relative_to(source_root).as_posix()
    base: dict[str, Any] = {
        "relative_path": relative,
        "source_size_bytes": len(data),
        "source_sha256": sha256(data),
    }
    if not first_shape_header(data):
        return {**base, "status": "unrecognized_shp_source", "definitions": [], "comments": [], "parse_errors": []}
    try:
        source = data.decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        return {**base, "status": "recognized_header_non_ascii_source", "parse_error_count": 1,
                "definitions": [], "comments": [],
                "parse_errors": [f"strict ASCII decoding failed at byte {exc.start}"]}

    definitions: list[dict[str, Any]] = []
    comments: list[dict[str, Any]] = []
    errors: list[str] = []
    current: dict[str, Any] | None = None
    byte_offset = 0
    line_lengths: list[dict[str, int]] = []
    unicode_font = False

    def finish() -> None:
        nonlocal current
        if current is None:
            return
        values = [value for field in current["specifications"]
                  for value in (field["values"] if field["kind"] == "tuple" else [field])]
        current["flattened_specification_values"] = values
        current["source_value_count"] = len(values)
        current["declared_count_matches_source_value_count"] = len(values) == current["declared_definition_bytes"]
        current["terminator_zero_is_final_value"] = bool(values and values[-1]["value"] == 0)
        if current["shape_identifier"].casefold() != "unifont":
            try:
                encoded_count, subshape_count = encoded_specification_byte_count(values, unicode_font)
                current["source_encoded_byte_count"] = encoded_count
                current["unicode_opcode_7_reference_count"] = subshape_count
                current["declared_count_matches_source_encoded_byte_count"] = (
                    encoded_count == current["declared_definition_bytes"]
                )
            except ValueError as exc:
                current["source_encoding_count_error"] = str(exc)
                errors.append(f"line {current['header_line']}: byte-count accounting failed for "
                              f"{current['shape_identifier']}: {exc}")
        definitions.append(current)
        current = None

    for line_number, raw_line in enumerate(source.splitlines(keepends=True), 1):
        encoded_length = len(raw_line.encode("ascii"))
        body = raw_line.rstrip("\r\n")
        if len(body.encode("ascii")) > 128:
            line_lengths.append({"line": line_number, "byte_length_without_newline": len(body.encode("ascii"))})
        code, separator, comment = body.partition(";")
        if separator:
            comments.append({"line": line_number, "byte_offset": byte_offset + len(code.encode("ascii")), "text": comment})
        stripped = code.strip()
        if stripped.startswith("*"):
            finish()
            match = HEADER.fullmatch(stripped)
            if not match:
                errors.append(f"line {line_number}: malformed definition header: {stripped}")
                current = None
            else:
                key, count, tail = match.groups()
                if not definitions and key.strip().casefold() == "unifont":
                    unicode_font = True
                current = {
                    "header_line": line_number,
                    "header_byte_offset": byte_offset + len(code) - len(code.lstrip()),
                    "header_raw": stripped,
                    "shape_identifier": key.strip(),
                    "declared_definition_bytes": int(count),
                    "header_tail_raw": tail.strip(),
                    "body_lines": [],
                    "specifications": [],
                }
                identifier = key.strip()
                if unicode_font and re.fullmatch(r"0[0-9A-Fa-f]+", identifier):
                    current["shape_number"] = int(identifier, 16)
                    current["shape_number_notation"] = "hexadecimal"
                elif identifier.isdecimal():
                    current["shape_number"] = int(identifier, 10)
                    current["shape_number_notation"] = "decimal"
        elif stripped:
            if current is None:
                errors.append(f"line {line_number}: content outside a definition: {stripped}")
            else:
                current["body_lines"].append({"line": line_number, "byte_offset": byte_offset, "raw": stripped})
                try:
                    current["specifications"].extend(parse_specification(field) for field in split_fields(stripped))
                except ValueError as exc:
                    errors.append(f"line {line_number}: {exc}")
        byte_offset += encoded_length
    finish()
    mismatches = [d["shape_identifier"] for d in definitions
                  if d.get("declared_count_matches_source_encoded_byte_count") is False]
    raw_count_mismatches = [d["shape_identifier"] for d in definitions
                            if not d["declared_count_matches_source_value_count"]]
    byte_count_errors = [d["shape_identifier"] for d in definitions if "source_encoding_count_error" in d]
    unterminated = [d["shape_identifier"] for d in definitions if not d["terminator_zero_is_final_value"]]
    return {
        **base,
        "status": "indexed_autocad_shp_ascii",
        "encoding": "ASCII (strict)",
        "definition_count": len(definitions),
        "comment_count": len(comments),
        "parse_error_count": len(errors),
        "definition_count_mismatch_count": len(mismatches),
        "definition_count_mismatch_identifiers": mismatches,
        "raw_value_count_mismatch_count": len(raw_count_mismatches),
        "raw_value_count_mismatch_identifiers": raw_count_mismatches,
        "byte_count_accounting_error_count": len(byte_count_errors),
        "byte_count_accounting_error_identifiers": byte_count_errors,
        "unicode_font": unicode_font,
        "missing_final_zero_count": len(unterminated),
        "missing_final_zero_identifiers": unterminated,
        "source_lines_over_128_bytes": line_lengths,
        "definitions": definitions,
        "comments": comments,
        "parse_errors": errors,
        "scope_limit": "Indexes source definition boundaries and literal specification values. Shape-code execution, glyph rendering, and font metrics are not interpreted.",
    }


def index_source(source: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    if not source.is_dir():
        raise ValueError(f"--source is not a directory: {source}")
    files = [index_file(path, source) for path in sorted(source.rglob("*.shp"),
             key=lambda item: item.relative_to(source).as_posix().casefold()) if path.is_file()]
    return {
        "schema": "autocad-shp-source-index-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source),
        "file_count": len(files),
        "recognized_source_count": sum(item["status"] == "indexed_autocad_shp_ascii" for item in files),
        "definition_count": sum(item.get("definition_count", 0) for item in files),
        "files_with_parse_errors": sum(
            item.get("status") == "recognized_header_non_ascii_source" or item.get("parse_error_count", 0) > 0
            for item in files
        ),
        "files": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Root containing real .shp sources")
    parser.add_argument("--output", type=Path, required=True, help="JSON output path outside the source tree")
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve()
    if output.is_relative_to(source):
        parser.error("--output must be outside the source tree")
    result = index_source(source)
    coverage = None
    manifest_path = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if manifest_path is not None:
        if args.coverage is None:
            parser.error("--coverage is required with --run-manifest")
        if output.exists() or manifest_path.exists() or manifest_path.is_relative_to(source):
            parser.error("--output and --run-manifest must be new paths outside the source tree")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        coverage_source = Path(coverage["source_root"]).resolve(strict=True)
        if coverage_source != source:
            parser.error("--source must match the coverage report source_root")
        inventory = {str(row["relative_path"]).casefold(): row for row in coverage.get("files", [])
                     if str(row.get("extension", "")).casefold() == ".shp"
                     and "autocad-shp-source-indexer" in row.get("available_routes", [])}
        indexed = {str(row["relative_path"]).casefold(): row for row in result["files"]}
        if set(inventory) != set(indexed):
            raise ValueError("indexed SHP paths differ from coverage inventory")
        for key, row in indexed.items():
            inventory_row = inventory[key]
            if (row["source_size_bytes"] != inventory_row["size_bytes"]
                    or row["source_sha256"].casefold() != str(inventory_row["source_sha256"]).casefold()):
                raise ValueError(f"source changed since coverage inventory: {row['relative_path']}")
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if manifest_path is None:
        output.write_text(payload, encoding="utf-8")
    else:
        with output.open("xb") as stream:
            stream.write(payload.encode("utf-8"))
    if manifest_path is not None and coverage is not None:
        output_hash = sha256_file(output)
        output_root = output.parent.resolve(strict=True)
        records = []
        for row in result["files"]:
            complete = (row.get("status") == "indexed_autocad_shp_ascii"
                        and row.get("parse_error_count", 0) == 0
                        and row.get("definition_count_mismatch_count", 0) == 0
                        and row.get("byte_count_accounting_error_count", 0) == 0
                        and row.get("missing_final_zero_count", 0) == 0)
            records.append({
                "source_relative_path": row["relative_path"],
                "source_size_bytes": row["source_size_bytes"],
                "source_sha256": row["source_sha256"],
                "status": "complete" if complete else "partial",
                "scope": row.get("scope_limit", "Indexes source definition boundaries and literal specification values; does not render shapes or execute shape codes."),
                "outputs": [{"path": output.name, "size_bytes": output.stat().st_size,
                             "sha256": output_hash}],
            })
        completed = datetime.now(timezone.utc)
        manifest = {
            "schema": "toolkit-extraction-run-v1",
            "run_id": "autocad-shp-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
            "route_id": "autocad-shp-source-indexer",
            "source_root": str(source),
            "output_root": str(output_root),
            "tools": [{"path": str(Path(__file__).resolve(strict=True)),
                       "sha256": sha256_file(Path(__file__).resolve(strict=True))}],
            "records": records,
            "completed_utc": completed.isoformat(),
        }
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
            raise ValueError("run manifest readback mismatch")
    print(f"Indexed {result['file_count']} .shp files; recognized {result['recognized_source_count']}; "
          f"definitions {result['definition_count']}; parse-error files {result['files_with_parse_errors']}")
    if manifest_path is not None:
        print(json.dumps({"run_manifest": str(manifest_path)}, ensure_ascii=False))
    return 0 if result["files_with_parse_errors"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
