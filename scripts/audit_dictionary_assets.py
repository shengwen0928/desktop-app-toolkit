#!/usr/bin/env python3
"""Extract recognized AutoCAD text spell dictionaries from real source files."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.stat().st_size == len(data) and sha256_bytes(path.read_bytes()) == sha256_bytes(data):
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def parse_text_dictionary(data: bytes) -> dict[str, Any]:
    if b"\n" in data.replace(b"\r\n", b"") or b"\r" in data.replace(b"\r\n", b""):
        raise ValueError("DCT text records contain a non-CRLF line ending")
    text = data.decode("cp1252", errors="strict")
    raw_lines = data.split(b"\r\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    if not raw_lines or not raw_lines[0].startswith(b"#LID "):
        raise ValueError("missing #LID dictionary header")
    header = raw_lines[0].decode("cp1252", errors="strict")
    header_fields = header.split()
    if len(header_fields) < 2 or header_fields[0] != "#LID":
        raise ValueError("malformed #LID header")
    try:
        locale_id = int(header_fields[1], 10)
    except ValueError as error:
        raise ValueError(f"non-numeric language identifier in #LID header: {header_fields[1]!r}") from error
    header_count_field = None
    if len(header_fields) == 4:
        try:
            header_count_field = int(header_fields[3], 10)
        except ValueError as error:
            raise ValueError(f"non-numeric count-like field in #LID header: {header_fields[3]!r}") from error
    records: list[dict[str, Any]] = []
    for line_number, raw in enumerate(raw_lines[1:], start=2):
        if not raw:
            raise ValueError(f"empty dictionary record at line {line_number}")
        decoded = raw.decode("cp1252", errors="strict")
        if "\t" in decoded:
            fields = decoded.split("\t")
            if len(fields) < 2 or not fields[0]:
                raise ValueError(f"unrecognized tab-delimited record at line {line_number}")
            word = fields[0]
            tab_values = fields[1:]
        else:
            word, tab_values = decoded, []
        records.append({
            "line_number": line_number,
            "word": word,
            "tab_delimited_values": tab_values,
            "raw_record": decoded,
            "raw_bytes_hex": raw.hex(),
        })
    return {
        "status": "parsed_text_dictionary",
        "format": "AutoCAD_DCT_LID_text",
        "encoding": "cp1252",
        "header": header,
        "header_fields": header_fields,
        "locale_id": locale_id,
        "header_type_field": header_fields[2] if len(header_fields) >= 3 else None,
        "header_count_field": header_count_field,
        "entry_count_in_file": len(records),
        "header_count_equals_record_count_candidate": header_count_field == len(records) if header_count_field is not None else None,
        "records": records,
    }


def audit(source: Path, out_dir: Path) -> dict[str, Any]:
    resolved_out = out_dir.resolve(strict=False)
    if resolved_out.is_relative_to(source):
        raise ValueError("output directory must be outside the source tree")
    rows: list[dict[str, Any]] = []
    paths = sorted(
        (path for path in source.rglob("*") if path.is_file() and not path.is_symlink() and path.suffix.casefold() == ".dct"),
        key=lambda path: path.relative_to(source).as_posix().casefold(),
    )
    for path in paths:
        relative = path.relative_to(source)
        data = path.read_bytes()
        row: dict[str, Any] = {
            "source_relative_path": relative.as_posix(),
            "source_size_bytes": len(data),
            "source_sha256": sha256_bytes(data),
        }
        if not data:
            row.update({"status": "empty_placeholder", "parse_note": "Source file is zero bytes."})
        elif data.startswith(b"#LID "):
            try:
                parsed = parse_text_dictionary(data)
                text_output = (out_dir / relative).with_name(relative.name + ".txt")
                json_output = (out_dir / relative).with_name(relative.name + ".json")
                write_exact(text_output, data)
                parsed_bytes = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                write_exact(json_output, parsed_bytes)
                row.update({
                    key: value for key, value in parsed.items() if key != "records"
                })
                row.update({
                    "extracted_text_path": text_output.relative_to(out_dir).as_posix(),
                    "extracted_text_sha256": sha256_bytes(data),
                    "structured_index_path": json_output.relative_to(out_dir).as_posix(),
                    "structured_index_sha256": sha256_bytes(parsed_bytes),
                })
            except Exception as error:
                row.update({"status": "parse_error", "error": f"{type(error).__name__}: {error}"})
        else:
            row.update({
                "status": "unsupported_binary_variant",
                "header_prefix_hex": data[:64].hex(),
                "header_prefix_latin1": data[:64].decode("latin1"),
                "parse_note": "Non-empty DCT does not use the recognized #LID text-dictionary header; bytes remain in the exact-source supplement.",
            })
        rows.append(row)
    statuses = Counter(str(row.get("status")) for row in rows)
    parse_errors = [
        {"source_relative_path": row["source_relative_path"], "error": row["error"]}
        for row in rows if row.get("status") == "parse_error"
    ]
    return {
        "schema": "desktop-app-toolkit.autocad-dct-audit.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "output_root": str(resolved_out),
        "files_scanned": len(rows),
        "by_status": dict(sorted(statuses.items())),
        "text_dictionary_entries_indexed": sum(row.get("entry_count_in_file", 0) for row in rows),
        "header_count_mismatch_candidates": [
            row["source_relative_path"] for row in rows
            if row.get("header_count_equals_record_count_candidate") is False
        ],
        "parse_errors": parse_errors,
        "scope_note": "The #LID text-dictionary variant is parsed record-by-record using strict Windows-1252 and exact CRLF boundaries; raw text bytes and a structured record index are preserved. Empty placeholders and unsupported binary morphology variants are identified but not decoded. This does not implement spell-check or morphology runtime behavior.",
        "files": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application installation/source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New extraction directory outside the source")
    parser.add_argument("--manifest", required=True, type=Path, help="New JSON manifest outside the source")
    parser.add_argument("--coverage-report", type=Path,
                        help="Limit route evidence to sources explicitly assigned dct-text-dictionary-parser")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if not source.is_dir():
        parser.error("--source must be a directory")
    manifest = args.manifest.resolve(strict=False)
    if manifest.exists() or manifest.is_relative_to(source):
        parser.error("--manifest must be a new path outside the source tree")
    out_dir = args.out_dir.resolve(strict=False)
    if out_dir.exists() or out_dir.is_relative_to(source):
        parser.error("--out-dir must be a new directory outside the source tree")
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest is not None and (run_manifest.exists() or run_manifest.is_relative_to(source)
                                     or run_manifest == manifest):
        parser.error("--run-manifest must be a distinct new path outside the source tree")
    selected_paths: set[str] | None = None
    coverage_rows: dict[str, dict[str, Any]] = {}
    if args.coverage_report:
        coverage_path = args.coverage_report.resolve(strict=True)
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1" or Path(coverage.get("source_root", "")).resolve() != source:
            parser.error("coverage report schema or source_root does not match --source")
        coverage_rows = {row["relative_path"]: row for row in coverage.get("files", [])
                         if "dct-text-dictionary-parser" in row.get("available_routes", [])}
        selected_paths = set(coverage_rows)
        if not selected_paths:
            parser.error("coverage report has no dct-text-dictionary-parser sources")
    out_dir.mkdir(parents=True, exist_ok=False)
    report = audit(source, out_dir)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with manifest.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if run_manifest is not None:
        report_path = manifest
        out_dir = Path(report["output_root"]).resolve(strict=True)
        report_by_path = {row["source_relative_path"]: row for row in report["files"]}
        selected = selected_paths or set(report_by_path)
        records = []
        for relative in sorted(selected, key=str.casefold):
            row = report_by_path.get(relative)
            if row is None:
                raise ValueError(f"selected DCT source was not scanned: {relative}")
            if coverage_rows and (row["source_size_bytes"] != coverage_rows[relative]["size_bytes"]
                                  or row["source_sha256"].casefold() != coverage_rows[relative]["source_sha256"].casefold()):
                raise ValueError(f"coverage source identity mismatch: {relative}")
            outputs = []
            for key in ("extracted_text_path", "structured_index_path"):
                value = row.get(key)
                if not value:
                    continue
                output_path = out_dir.joinpath(*Path(value).parts).resolve(strict=True)
                output_path.relative_to(out_dir)
                outputs.append({"path": output_path.relative_to(out_dir).as_posix(),
                                "size_bytes": output_path.stat().st_size,
                                "sha256": sha256_file(output_path)})
            if not outputs:
                row_relative = Path(relative)
                row_output = out_dir / "route-records" / row_relative.with_suffix(row_relative.suffix + ".json")
                row_output.parent.mkdir(parents=True, exist_ok=True)
                row_bytes = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                with row_output.open("xb") as stream:
                    stream.write(row_bytes)
                outputs.append({"path": row_output.relative_to(out_dir).as_posix(),
                                "size_bytes": row_output.stat().st_size,
                                "sha256": sha256_file(row_output)})
            records.append({"source_relative_path": relative, "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"],
                            "status": "complete" if row.get("status") == "parsed_text_dictionary" else "partial",
                            "scope": report["scope_note"], "outputs": outputs})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"dct-text-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "dct-text-dictionary-parser", "source_root": str(source),
                     "output_root": str(out_dir), "supporting_root": str(report_path.parent),
                     "supporting_files": [{"path": report_path.name, "size_bytes": report_path.stat().st_size,
                                           "sha256": sha256_file(report_path)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({key: report[key] for key in (
        "files_scanned", "by_status", "text_dictionary_entries_indexed",
        "header_count_mismatch_candidates", "parse_errors",
    )}, ensure_ascii=False, indent=2))
    return 0 if not report["parse_errors"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
