#!/usr/bin/env python3
"""Index Adobe Unicode/encoding mapping text resources from real applications."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


HEADER = b"##Adobe File Version:"
HEX_VALUE = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]+)$")


class MappingError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def has_mapping_record(raw: bytes) -> bool:
    if not raw.startswith(HEADER):
        return False
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    for line in text.splitlines():
        body = line.split("#", 1)[0].strip()
        if not body:
            continue
        fields = body.split()
        if len(fields) not in (1, 2):
            return False
        try:
            for field in fields:
                parse_hex_sequence(field, 0)
            return True
        except MappingError:
            return False
    return False


def parse_hex_sequence(token: str, line_number: int) -> list[dict[str, Any]]:
    values: list[dict[str, Any]] = []
    for component in token.split("+"):
        match = HEX_VALUE.fullmatch(component)
        if not match:
            raise MappingError(f"invalid hexadecimal mapping value {component!r} at line {line_number}")
        digits = match.group(1)
        values.append({"hex": digits.upper(), "integer": int(digits, 16), "digit_width": len(digits)})
    return values


def parse_mapping(path: Path, source_root: Path) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    if not raw.startswith(HEADER):
        raise MappingError("Adobe mapping version header is absent")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise MappingError(f"source is not strict UTF-8: {error}") from error
    if text.startswith("\ufeff"):
        text_body = text[1:]
        bom = True
    else:
        text_body = text
        bom = False
    lines = text_body.splitlines(keepends=True)
    header_lines: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    header_open = True
    for line_number, line in enumerate(lines, 1):
        body = line.rstrip("\r\n")
        stripped = body.strip()
        if not stripped or stripped.startswith("#"):
            if header_open:
                header_lines.append({"line": line_number, "raw": body})
            continue
        header_open = False
        fields_and_comment = body.split("#", 1)
        fields = fields_and_comment[0].split()
        comment = fields_and_comment[1] if len(fields_and_comment) == 2 else None
        if not fields:
            continue
        if len(fields) not in (1, 2):
            raise MappingError(f"expected 1 or 2 mapping columns at line {line_number}, got {len(fields)}")
        source = parse_hex_sequence(fields[0], line_number)
        destination = parse_hex_sequence(fields[1], line_number) if len(fields) == 2 else None
        records.append({
            "line": line_number,
            "source": source,
            "destination": destination,
            "comment": comment,
            "raw": body,
        })
    if not records:
        raise MappingError("Adobe version header is present but no mapping records were parsed")
    if text_body.encode("utf-8") != (raw[3:] if bom else raw):
        raise MappingError("UTF-8 decode/re-encode did not preserve source payload")
    source_counts = Counter(record["source"][0]["integer"] for record in records)
    duplicate_sources = sorted(value for value, count in source_counts.items() if count > 1)
    index = {
        "schema": "adobe-unicode-mapping-index-v1",
        "source_relative_path": path.relative_to(source_root).as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": sha256(raw),
        "text_encoding": "UTF-8",
        "utf8_bom_present": bom,
        "line_count": len(text_body.splitlines()),
        "header_lines": header_lines,
        "record_count": len(records),
        "mapped_record_count": sum(record["destination"] is not None for record in records),
        "source_only_record_count": sum(record["destination"] is None for record in records),
        "duplicate_source_value_count": len(duplicate_sources),
        "duplicate_source_values_hex": [format(value, "X") for value in duplicate_sources],
        "records": records,
        "source_text": text,
        "limitations": [
            "The index preserves declarations and source order; it does not decide precedence for duplicate source codes.",
            "The parser does not apply these mappings to fonts or prove Adobe/AutoCAD runtime encoding behavior.",
        ],
    }
    return index, raw


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise MappingError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise MappingError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise MappingError("output paths must be outside the source tree")
    candidates = sorted(
        (path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".txt"),
        key=lambda path: path.relative_to(source).as_posix().casefold(),
    )
    out_dir.mkdir(parents=True, exist_ok=False)
    indexed: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        try:
            raw = path.read_bytes()
            if not has_mapping_record(raw):
                continue
            index, raw = parse_mapping(path, source)
            relative = path.relative_to(source).with_suffix(path.suffix + ".mapping.json")
            output = out_dir / relative
            payload = (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(output, payload)
            readback = json.loads(output.read_text(encoding="utf-8"))
            if readback != index:
                raise MappingError("structured mapping index readback mismatch")
            if index["source_text"].encode("utf-8") != raw:
                raise MappingError("indexed source text does not round-trip to source bytes")
            indexed.append({
                "source_relative_path": index["source_relative_path"],
                "source_sha256": index["source_sha256"],
                "source_size_bytes": index["source_size_bytes"],
                "record_count": index["record_count"],
                "mapped_record_count": index["mapped_record_count"],
                "source_only_record_count": index["source_only_record_count"],
                "duplicate_source_value_count": index["duplicate_source_value_count"],
                "index_output": {"path": str(output), "size_bytes": len(payload), "sha256": sha256(payload)},
            })
        except Exception as error:
            error_row = {"source_relative_path": path.relative_to(source).as_posix(),
                         "error": f"{type(error).__name__}: {error}"}
            try:
                error_bytes = path.read_bytes()
                error_row.update({"source_size_bytes": len(error_bytes), "source_sha256": sha256(error_bytes)})
                error_relative = path.relative_to(source).with_suffix(path.suffix + ".mapping-error.json")
                error_output = out_dir / error_relative
                error_payload = (json.dumps({"source_relative_path": error_row["source_relative_path"],
                                             "source_size_bytes": len(error_bytes),
                                             "source_sha256": error_row["source_sha256"],
                                             "error": error_row["error"]}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                write_new(error_output, error_payload)
                error_row["error_output"] = {"path": str(error_output), "size_bytes": len(error_payload),
                                              "sha256": sha256(error_payload)}
            except OSError:
                pass
            errors.append(error_row)
    if not indexed:
        raise MappingError("no Adobe Unicode mapping files were recognized")
    manifest = {
        "schema": "adobe-unicode-mapping-extraction-manifest-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source),
        "output_root": str(out_dir),
        "candidate_text_files": len(candidates),
        "parsed_source_files": len(indexed),
        "index_output_files": len(indexed),
        "record_count": sum(record["record_count"] for record in indexed),
        "mapped_record_count": sum(record["mapped_record_count"] for record in indexed),
        "source_only_record_count": sum(record["source_only_record_count"] for record in indexed),
        "error_count": len(errors),
        "errors": errors,
        "files": indexed,
    }
    data = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, data)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise MappingError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory for mapping indexes")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest)
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest is not None:
        source = args.source.resolve(strict=True)
        out_dir = args.out_dir.resolve(strict=True)
        report_path = args.manifest.resolve(strict=True)
        if run_manifest.exists() or run_manifest.is_relative_to(source) or run_manifest == report_path:
            parser.error("--run-manifest must be a distinct new path outside the source tree")
        scope = "Strict UTF-8 Adobe Unicode/encoding mapping records, source line/order/comments, duplicate source values, and per-source structured JSON index; does not apply mappings to fonts or prove application runtime behavior."
        records = []
        for row in report["files"]:
            output = row["index_output"]
            output_path = Path(output["path"]).resolve(strict=True)
            output_path.relative_to(out_dir)
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "complete",
                            "scope": scope,
                            "outputs": [{"path": output_path.relative_to(out_dir).as_posix(),
                                         "size_bytes": output_path.stat().st_size,
                                         "sha256": sha256_file(output_path)}]})
        for row in report["errors"]:
            output = row.get("error_output")
            if "source_size_bytes" not in row or "source_sha256" not in row or not output:
                continue
            output_path = Path(output["path"]).resolve(strict=True)
            output_path.relative_to(out_dir)
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "partial",
                            "scope": scope + " Parsing failed: " + row["error"],
                            "outputs": [{"path": output_path.relative_to(out_dir).as_posix(),
                                         "size_bytes": output_path.stat().st_size,
                                         "sha256": sha256_file(output_path)}]})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"adobe-unicode-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "adobe-unicode-mapping-parser",
                     "source_root": str(source), "output_root": str(out_dir),
                     "supporting_root": str(report_path.parent),
                     "supporting_files": [{"path": report_path.name, "size_bytes": report_path.stat().st_size,
                                           "sha256": sha256_file(report_path)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({key: report[key] for key in ("parsed_source_files", "record_count", "mapped_record_count", "source_only_record_count", "error_count")}, ensure_ascii=False))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
