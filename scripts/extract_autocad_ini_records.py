#!/usr/bin/env python3
"""Preserve and index real AutoCAD INI sections and key/value records without guessing encoding."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class IniParseError(ValueError):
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
    """Return (content_without_terminator, original_line_bytes), splitting CRLF/LF/CR only."""
    result: list[tuple[bytes, bytes]] = []
    start = 0
    index = 0
    while index < len(raw):
        value = raw[index]
        if value not in (0x0A, 0x0D):
            index += 1
            continue
        end = index + 1
        if value == 0x0D and end < len(raw) and raw[end] == 0x0A:
            end += 1
        result.append((raw[start:index], raw[start:end]))
        start = end
        index = end
    if start < len(raw):
        result.append((raw[start:], raw[start:]))
    return result


def parse_file(raw: bytes) -> dict[str, Any]:
    lines = physical_lines(raw)
    records: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    current_section: bytes | None = None
    section_count = 0
    key_value_count = 0
    for line_number, (content, raw_line) in enumerate(lines, 1):
        stripped = content.strip(b" \t\v\f")
        record: dict[str, Any] = {"line": line_number, "raw_line_base64": b64(raw_line),
                                  "section_base64": b64(current_section) if current_section is not None else None,
                                  "section_ascii": ascii_or_none(current_section) if current_section is not None else None}
        if not stripped:
            record["kind"] = "blank"
        elif stripped.startswith((b";", b"#")):
            record["kind"] = "comment"
        elif stripped.startswith(b"[") and stripped.endswith(b"]") and stripped.count(b"[") == 1 and stripped.count(b"]") == 1:
            section = stripped[1:-1].strip(b" \t")
            if not section:
                raise IniParseError(f"empty section header at line {line_number}")
            current_section = section
            section_count += 1
            record.update({"kind": "section", "name_ascii": ascii_or_none(section), "name_base64": b64(section),
                           "section_base64": b64(section), "section_ascii": ascii_or_none(section)})
        elif b"=" in stripped:
            key, value = stripped.split(b"=", 1)
            key = key.strip(b" \t")
            value = value.strip(b" \t")
            if not key:
                raise IniParseError(f"empty key at line {line_number}")
            key_value_count += 1
            record.update({"kind": "key_value", "key_ascii": ascii_or_none(key), "key_base64": b64(key),
                           "value_ascii": ascii_or_none(value), "value_base64": b64(value),
                           "comma_fields_base64": [b64(field.strip(b" \t")) for field in value.split(b",")]})
        else:
            raise IniParseError(f"unrecognized non-comment record at line {line_number}: {stripped[:120]!r}")
        counts[record["kind"]] += 1
        records.append(record)
    return {"schema": "autocad-ini-records-v1", "source_size_bytes": len(raw), "source_sha256": sha256(raw),
            "line_count": len(lines), "section_count": section_count, "key_value_count": key_value_count,
            "comment_only": key_value_count == 0, "line_kind_counts": dict(sorted(counts.items())),
            "records": records,
            "limitations": ["No source encoding is inferred; all original line/key/value bytes are retained.",
                            "Comma fields are indexed as raw text only; setting semantics and application behavior are not inferred."]}


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise IniParseError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise IniParseError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise IniParseError("output paths must be outside the source tree")
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".ini"),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise IniParseError("no .ini files found")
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
                raise IniParseError("source/index output readback mismatch")
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "line_count": index["line_count"],
                          "section_count": index["section_count"], "key_value_count": index["key_value_count"],
                          "comment_only": index["comment_only"], "line_kind_counts": index["line_kind_counts"],
                          "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_output), "kind": "ini_record_index", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})
    manifest = {"schema": "autocad-ini-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "candidate_count": len(candidates),
                "parsed_count": len(files), "output_file_count": sum(len(item["outputs"]) for item in files),
                "section_count": sum(item["section_count"] for item in files),
                "key_value_count": sum(item["key_value_count"] for item in files),
                "comment_only_file_count": sum(item["comment_only"] for item in files),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise IniParseError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: report[key] for key in ("candidate_count", "parsed_count", "output_file_count",
                                                   "section_count", "key_value_count", "comment_only_file_count",
                                                   "error_count")}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
