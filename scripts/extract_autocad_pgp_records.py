#!/usr/bin/env python3
"""Preserve and index real AutoCAD PGP command aliases and synonym records."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class PgpParseError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def detect_encoding(raw: bytes) -> tuple[str, bytes]:
    if raw.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", b"\xef\xbb\xbf"
    if raw.startswith(b"\xff\xfe"):
        return "utf-16le", b"\xff\xfe"
    raise PgpParseError("PGP source must have a recognized UTF-8 or UTF-16LE BOM")


def split_fields(line: str, line_number: int) -> list[str]:
    fields: list[str] = []
    current: list[str] = []
    quoted = False
    index = 0
    while index < len(line):
        char = line[index]
        if char == '"':
            if quoted and index + 1 < len(line) and line[index + 1] == '"':
                current.extend(('"', '"'))
                index += 2
                continue
            quoted = not quoted
            current.append(char)
        elif char == "," and not quoted:
            fields.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        index += 1
    if quoted:
        raise PgpParseError(f"unterminated quoted field at line {line_number}")
    fields.append("".join(current).strip())
    return fields


def parse_file(raw: bytes) -> dict[str, Any]:
    encoding, bom = detect_encoding(raw)
    codec = encoding.removesuffix("-sig")
    try:
        text = raw[len(bom):].decode(codec, errors="strict")
    except UnicodeDecodeError as error:
        raise PgpParseError(f"source is not strict {codec}: {error}") from error
    raw_payload = raw[len(bom):]
    if text.encode(codec, errors="strict") != raw_payload:
        raise PgpParseError("decoded text does not round-trip to the original bytes after BOM removal")
    physical_lines = text.splitlines(keepends=True)
    records: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    alias_count = 0
    external_count = 0
    for line_number, raw_line_text in enumerate(physical_lines, 1):
        line = raw_line_text.removesuffix("\r\n").removesuffix("\n").removesuffix("\r")
        raw_line = raw_line_text.encode(codec, errors="strict")
        stripped = line.strip()
        record: dict[str, Any] = {"line": line_number, "raw_line_base64": b64(raw_line)}
        if not stripped:
            record["kind"] = "blank"
        elif stripped.startswith(";"):
            record["kind"] = "comment"
        else:
            fields = split_fields(line, line_number)
            if len(fields) == 2:
                if not fields[0] or not fields[1]:
                    raise PgpParseError(f"empty alias/synonym field at line {line_number}")
                record.update({"kind": "alias_or_synonym", "alias": fields[0], "command": fields[1],
                               "field_count": 2})
                alias_count += 1
            elif len(fields) == 5:
                if not fields[0] or not fields[2].isdigit():
                    raise PgpParseError(f"invalid external command name/flag at line {line_number}")
                record.update({"kind": "external_command", "name": fields[0], "command": fields[1],
                               "flag": int(fields[2]), "prompt": fields[3], "trailing_field": fields[4],
                               "field_count": 5})
                external_count += 1
            else:
                raise PgpParseError(f"unsupported PGP record with {len(fields)} fields at line {line_number}")
            record["fields"] = fields
        counts[record["kind"]] += 1
        records.append(record)
    return {"schema": "autocad-pgp-records-v1", "encoding": encoding, "bom_base64": b64(bom),
            "source_size_bytes": len(raw), "source_sha256": sha256(raw), "line_count": len(physical_lines),
            "alias_or_synonym_count": alias_count, "external_command_count": external_count,
            "comment_only": alias_count == 0 and external_count == 0,
            "line_kind_counts": dict(sorted(counts.items())), "records": records,
            "limitations": ["Alias/synonym rows are structurally indexed; command execution semantics and precedence are not inferred.",
                            "A comment-only PGP file is preserved as a template; its feature behavior is not implemented."]}


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise PgpParseError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise PgpParseError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise PgpParseError("output paths must be outside source tree")
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".pgp"),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise PgpParseError("no .pgp files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = parse_file(raw)
            index["source_relative_path"] = relative.as_posix()
            index_bytes = (json.dumps(index, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            base = out_dir / relative
            source_output = base.with_suffix(base.suffix + ".source")
            index_output = base.with_suffix(base.suffix + ".records.json")
            write_new(source_output, raw)
            write_new(index_output, index_bytes)
            if source_output.read_bytes() != raw or json.loads(index_output.read_text(encoding="utf-8")) != index:
                raise PgpParseError("source/index output readback mismatch")
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "encoding": index["encoding"],
                          "line_count": index["line_count"], "alias_or_synonym_count": index["alias_or_synonym_count"],
                          "external_command_count": index["external_command_count"], "comment_only": index["comment_only"],
                          "line_kind_counts": index["line_kind_counts"],
                          "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_output), "kind": "record_index", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})
    manifest = {"schema": "autocad-pgp-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "candidate_count": len(candidates),
                "parsed_count": len(files), "output_file_count": sum(len(item["outputs"]) for item in files),
                "alias_or_synonym_count": sum(item["alias_or_synonym_count"] for item in files),
                "external_command_count": sum(item["external_command_count"] for item in files),
                "comment_only_file_count": sum(item["comment_only"] for item in files),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise PgpParseError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: report[key] for key in ("candidate_count", "parsed_count", "output_file_count",
                                                   "alias_or_synonym_count", "external_command_count",
                                                   "comment_only_file_count", "error_count")}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
