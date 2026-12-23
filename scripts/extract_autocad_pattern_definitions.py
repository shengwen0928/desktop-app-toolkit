#!/usr/bin/env python3
"""Preserve and index AutoCAD LIN linetype and PAT hatch definitions from real files."""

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


HEADER = re.compile(rb"^\*([^,\r\n]+)(?:,(.*))?$")
NUMBER = re.compile(rb"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[Ee][+-]?[0-9]+)?$")


class PatternParseError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def split_fields(line: bytes, line_number: int) -> list[bytes]:
    fields: list[bytes] = []
    start = 0
    depth = 0
    quoted = False
    for index, value in enumerate(line):
        if value == 0x22:
            quoted = not quoted
        elif not quoted and value == 0x5B:
            depth += 1
        elif not quoted and value == 0x5D:
            depth -= 1
            if depth < 0:
                raise PatternParseError(f"unmatched closing bracket at line {line_number}")
        elif value == 0x2C and not quoted and depth == 0:
            fields.append(line[start:index].strip(b" \t"))
            start = index + 1
    if depth or quoted:
        raise PatternParseError(f"unclosed bracket or quote at line {line_number}")
    fields.append(line[start:].strip(b" \t"))
    return fields


def parse_file(raw: bytes, kind: str) -> dict[str, Any]:
    if kind not in {"lin", "pat"}:
        raise PatternParseError(f"unsupported definition kind: {kind}")
    records: list[dict[str, Any]] = []
    definitions: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    counts: Counter[str] = Counter()
    lines = raw.splitlines()
    for line_number, original in enumerate(lines, 1):
        line = original.strip(b" \t\r\v\f")
        record: dict[str, Any] = {"line": line_number, "raw_line_base64": b64(original)}
        if not line:
            record["kind"] = "blank"
        elif line.startswith(b";"):
            record["kind"] = "comment"
        else:
            match = HEADER.fullmatch(line)
            if match:
                name = match.group(1)
                description = match.group(2) or b""
                if not name:
                    raise PatternParseError(f"empty definition name at line {line_number}")
                current = {"index": len(definitions), "name_ascii": name.decode("ascii", "backslashreplace"),
                           "name_base64": b64(name), "description_base64": b64(description),
                           "header_line": line_number, "data_lines": []}
                definitions.append(current)
                record.update({"kind": "definition_header", "definition_index": current["index"],
                               "name_base64": b64(name), "description_base64": b64(description)})
            else:
                if current is None:
                    raise PatternParseError(f"data precedes first definition at line {line_number}")
                fields = split_fields(line, line_number)
                if any(not field for field in fields):
                    raise PatternParseError(f"empty comma-delimited field at line {line_number}")
                if kind == "lin":
                    if fields[0].upper() != b"A":
                        raise PatternParseError(f"linetype alignment field is not A at line {line_number}")
                    numeric_fields = fields[1:]
                else:
                    numeric_fields = fields
                if kind == "pat" and len(numeric_fields) < 5:
                    raise PatternParseError(f"hatch line has fewer than five numeric fields at line {line_number}")
                parsed_fields: list[dict[str, Any]] = []
                numeric_values: list[str | None] = []
                for value in numeric_fields:
                    if NUMBER.fullmatch(value):
                        decimal_text = value.decode("ascii")
                        parsed_fields.append({"kind": "number", "decimal_text": decimal_text, "raw_base64": b64(value)})
                        numeric_values.append(decimal_text)
                    elif kind == "lin" and value.startswith(b"[") and value.endswith(b"]"):
                        inner_fields = split_fields(value[1:-1], line_number)
                        parsed_fields.append({"kind": "complex_linetype_element", "raw_base64": b64(value),
                                              "inner_fields_base64": [b64(part) for part in inner_fields]})
                        numeric_values.append(None)
                    else:
                        raise PatternParseError(f"unrecognized definition field at line {line_number}: {value!r}")
                data = {"index": len(current["data_lines"]), "line": line_number,
                        "fields_base64": [b64(field) for field in fields],
                        "parsed_fields": parsed_fields, "numeric_values": numeric_values,
                        "raw_line_base64": b64(original)}
                current["data_lines"].append(data)
                record.update({"kind": "definition_data", "definition_index": current["index"],
                               "data_index": data["index"], "field_count": len(fields)})
        counts[record["kind"]] += 1
        records.append(record)
    if not definitions:
        raise PatternParseError("no definition headers found")
    if any(not definition["data_lines"] for definition in definitions):
        empty = [definition["name_ascii"] for definition in definitions if not definition["data_lines"]]
        raise PatternParseError(f"definitions without data records: {empty[:8]}")
    return {"schema": "autocad-pattern-definitions-v1", "kind": kind,
            "source_size_bytes": len(raw), "source_sha256": sha256(raw),
            "line_count": len(lines), "definition_count": len(definitions),
            "data_record_count": sum(len(item["data_lines"]) for item in definitions),
            "line_kind_counts": dict(sorted(counts.items())), "definitions": definitions,
            "line_index": records,
            "limitations": ["Source encoding is intentionally not guessed; names/descriptions and original lines retain exact bytes.",
                            "This parses definition boundaries and numeric fields only; it does not render linetypes/hatch patterns or implement AutoCAD behavior."]}


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise PatternParseError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise PatternParseError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise PatternParseError("output paths must be outside source tree")
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() in {".lin", ".pat"}),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise PatternParseError("no .lin or .pat files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = parse_file(raw, path.suffix.lower()[1:])
            index["source_relative_path"] = relative.as_posix()
            index_bytes = (json.dumps(index, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            base = out_dir / relative
            source_output = base.with_suffix(base.suffix + ".source")
            index_output = base.with_suffix(base.suffix + ".definitions.json")
            write_new(source_output, raw)
            write_new(index_output, index_bytes)
            if source_output.read_bytes() != raw or json.loads(index_output.read_text(encoding="utf-8")) != index:
                raise PatternParseError("source/index output readback mismatch")
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "kind": index["kind"],
                          "definition_count": index["definition_count"], "data_record_count": index["data_record_count"],
                          "line_kind_counts": index["line_kind_counts"],
                          "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_output), "kind": "definition_line_index", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})
    manifest = {"schema": "autocad-pattern-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "candidate_count": len(candidates),
                "parsed_count": len(files), "output_file_count": sum(len(item["outputs"]) for item in files),
                "definition_count": sum(item["definition_count"] for item in files),
                "data_record_count": sum(item["data_record_count"] for item in files),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise PatternParseError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: report[key] for key in ("candidate_count", "parsed_count", "output_file_count",
                                                   "definition_count", "data_record_count", "error_count")}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
