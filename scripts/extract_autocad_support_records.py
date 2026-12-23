#!/usr/bin/env python3
"""Preserve and index real AutoCAD MLN, FMP, UNT, and CUS support files."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


NUMBER = re.compile(rb"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[Ee][+-]?[0-9]+)?$")


class SupportParseError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def ascii_or_none(raw: bytes) -> str | None:
    try:
        return raw.decode("ascii", errors="strict")
    except UnicodeDecodeError:
        return None


def physical_lines(raw: bytes) -> list[tuple[bytes, bytes]]:
    result: list[tuple[bytes, bytes]] = []
    start = index = 0
    while index < len(raw):
        value = raw[index]
        if value not in (0x0A, 0x0D):
            index += 1
            continue
        end = index + 1
        if value == 0x0D and end < len(raw) and raw[end] == 0x0A:
            end += 1
        result.append((raw[start:index], raw[start:end]))
        start = index = end
    if start < len(raw):
        result.append((raw[start:], raw[start:]))
    return result


def parse_mln(raw: bytes) -> dict[str, Any]:
    lines = physical_lines(raw)
    if len(lines) < 4 or lines[0][0].strip() != b"MLSTYLE":
        raise SupportParseError("MLN does not begin with the MLSTYLE record marker")
    if lines[-1][0].strip() != b"0":
        raise SupportParseError("MLN is missing its terminal group-code 0 record")
    if (len(lines) - 2) % 2:
        raise SupportParseError("MLN group-code/value lines are not paired")
    pairs: list[dict[str, Any]] = []
    for offset in range(1, len(lines) - 1, 2):
        code_raw = lines[offset][0].strip()
        if not re.fullmatch(rb"[0-9]+", code_raw):
            raise SupportParseError(f"invalid MLN group code on line {offset + 1}")
        value_raw = lines[offset + 1][0]
        pairs.append({"index": len(pairs), "group_code": int(code_raw), "group_code_raw": b64(lines[offset][1]),
                      "value_ascii": ascii_or_none(value_raw), "value_base64": b64(value_raw),
                      "group_code_line": offset + 1, "value_line": offset + 2})
    return {"format": "mln_group_code_records", "line_count": len(lines), "record_count": len(pairs),
            "records": pairs, "terminal_record_base64": b64(lines[-1][1]),
            "limitations": ["Group-code values remain raw source data; no DXF/MLINE semantics or rendering are inferred."]}


def parse_fmp(raw: bytes) -> dict[str, Any]:
    lines = physical_lines(raw)
    records: list[dict[str, Any]] = []
    comments = 0
    for number, (content, raw_line) in enumerate(lines, 1):
        stripped = content.strip(b" \t")
        if not stripped:
            kind = "blank"
        elif stripped.startswith(b";"):
            kind = "comment"
            comments += 1
        else:
            if stripped.count(b";") != 1:
                raise SupportParseError(f"FMP mapping must contain exactly one semicolon at line {number}")
            source, target = (part.strip(b" \t") for part in stripped.split(b";", 1))
            if not source or not target:
                raise SupportParseError(f"empty FMP source or target at line {number}")
            kind = "font_mapping"
            records.append({"index": len(records), "line": number, "source_ascii": ascii_or_none(source),
                            "source_base64": b64(source), "target_ascii": ascii_or_none(target),
                            "target_base64": b64(target), "raw_line_base64": b64(raw_line)})
        if kind != "font_mapping":
            records.append({"kind": kind, "line": number, "raw_line_base64": b64(raw_line)})
    mappings = [record for record in records if "source_base64" in record]
    return {"format": "fmp_semicolon_font_mappings", "line_count": len(lines), "mapping_count": len(mappings),
            "records": records,
            "limitations": ["Preserves source-to-target font-name pairs; resolution order, font loading, and glyph equivalence are not implemented."]}


def parse_cus(raw: bytes) -> dict[str, Any]:
    lines = physical_lines(raw)
    words: list[dict[str, Any]] = []
    for number, (content, raw_line) in enumerate(lines, 1):
        word = content.strip(b" \t")
        if not word:
            continue
        if not re.fullmatch(rb"[A-Za-z0-9_'\-]+", word):
            raise SupportParseError(f"CUS word contains unsupported bytes at line {number}")
        words.append({"index": len(words), "line": number, "word_ascii": word.decode("ascii"),
                      "raw_line_base64": b64(raw_line)})
    if not words:
        raise SupportParseError("CUS word list is empty")
    return {"format": "cus_word_list", "line_count": len(lines), "word_count": len(words), "words": words,
            "limitations": ["Stores the custom vocabulary; spell-check lookup, tokenization, and runtime behavior are not implemented."]}


def parse_unt(raw: bytes) -> dict[str, Any]:
    lines = physical_lines(raw)
    definitions: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    current: dict[str, Any] | None = None
    for number, (content, raw_line) in enumerate(lines, 1):
        stripped = content.strip(b" \t")
        record: dict[str, Any] = {"line": number, "raw_line_base64": b64(raw_line)}
        if not stripped:
            record["kind"] = "blank"
        elif stripped.startswith(b";"):
            record["kind"] = "comment"
        elif stripped.startswith(b"*"):
            if current is not None and current["expression_line"] is None:
                raise SupportParseError(f"unit header at line {current['header_line']} has no expression")
            header = stripped[1:].split(b";", 1)[0].strip(b" \t")
            aliases = [part.strip(b" \t") for part in header.split(b",")]
            if not header or any(not alias for alias in aliases):
                raise SupportParseError(f"invalid unit alias header at line {number}")
            current = {"index": len(definitions), "header_line": number,
                       "aliases": [{"raw_base64": b64(alias), "ascii": ascii_or_none(alias)} for alias in aliases],
                       "header_raw_base64": b64(content), "expression_line": None, "expression_kind": None,
                       "expression_raw_base64": None, "expression": None, "numeric_field_count": None}
            definitions.append(current)
            record.update({"kind": "unit_header", "definition_index": current["index"],
                           "alias_count": len(aliases)})
        else:
            if current is None:
                raise SupportParseError(f"unit expression precedes first header at line {number}")
            if current["expression_line"] is not None:
                raise SupportParseError(f"multiple expressions follow unit header at line {current['header_line']}")
            expression = stripped.split(b";", 1)[0].strip(b" \t")
            if expression.startswith(b"="):
                kind = "unit_reference_expression"
                value: Any = ascii_or_none(expression[1:].strip(b" \t"))
            elif expression.startswith(b"^") and re.fullmatch(rb"\^[+-]?[0-9]+", expression):
                kind = "unit_exponent_expression"
                value = expression[1:].decode("ascii")
            else:
                fields = [field.strip(b" \t") for field in expression.split(b",")]
                if fields and all(NUMBER.fullmatch(field) for field in fields):
                    kind = "unit_numeric_vector"
                    value = [field.decode("ascii") for field in fields]
                    current["numeric_field_count"] = len(fields)
                else:
                    kind = "opaque_unit_expression"
                    value = ascii_or_none(expression)
            current["expression_line"] = number
            current["expression_kind"] = kind
            current["expression_raw_base64"] = b64(content)
            current["expression"] = value
            record.update({"kind": kind, "definition_index": current["index"]})
        counts[record["kind"]] += 1
    if any(item["expression_line"] is None for item in definitions):
        raise SupportParseError("last unit header has no expression")
    return {"format": "unt_unit_definitions", "line_count": len(lines), "definition_count": len(definitions),
            "expression_kind_counts": dict(sorted(Counter(item["expression_kind"] for item in definitions).items())),
            "numeric_vector_field_counts": dict(sorted(Counter(str(item["numeric_field_count"]) for item in definitions
                                                                  if item["numeric_field_count"] is not None).items())),
            "definitions": definitions, "line_kind_counts": dict(sorted(counts.items())),
            "limitations": ["Unit aliases and expressions are preserved as source values; no expression evaluation or unit-conversion runtime is implemented.",
                            "Numeric vectors with non-seven field counts are retained verbatim and not assigned semantics."]}


def parse_file(path: Path, raw: bytes) -> dict[str, Any]:
    ext = path.suffix.lower()
    if ext == ".mln":
        parsed = parse_mln(raw)
    elif ext == ".fmp":
        parsed = parse_fmp(raw)
    elif ext == ".cus":
        parsed = parse_cus(raw)
    elif ext == ".unt":
        parsed = parse_unt(raw)
    else:
        raise SupportParseError(f"unsupported AutoCAD support extension {ext!r}")
    return {"schema": "autocad-support-records-v1", "source_relative_path": None,
            "source_size_bytes": len(raw), "source_sha256": sha256(raw), **parsed}


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise SupportParseError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise SupportParseError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise SupportParseError("output paths must be outside the source tree")
    extensions = {".mln", ".fmp", ".cus", ".unt"}
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() in extensions),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise SupportParseError("no .mln/.fmp/.cus/.unt files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = parse_file(path, raw)
            index["source_relative_path"] = relative.as_posix()
            index_bytes = (json.dumps(index, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            base = out_dir / relative
            source_output = base.with_suffix(base.suffix + ".source")
            index_output = base.with_suffix(base.suffix + ".records.json")
            write_new(source_output, raw)
            write_new(index_output, index_bytes)
            if source_output.read_bytes() != raw or json.loads(index_output.read_text(encoding="utf-8")) != index:
                raise SupportParseError("source/index output readback mismatch")
            format_counts = {key: index[key] for key in ("record_count", "mapping_count", "word_count", "definition_count")
                             if key in index}
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "format": index["format"], "format_counts": format_counts,
                          "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_output), "kind": "support_record_index", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})
    manifest = {"schema": "autocad-support-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "candidate_count": len(candidates),
                "parsed_count": len(files), "output_file_count": sum(len(item["outputs"]) for item in files),
                "format_counts": dict(sorted(Counter(item["format"] for item in files).items())),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise SupportParseError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: report[key] for key in ("candidate_count", "parsed_count", "output_file_count", "format_counts", "error_count")}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
