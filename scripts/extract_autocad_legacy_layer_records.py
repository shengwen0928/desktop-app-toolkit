#!/usr/bin/env python3
"""Preserve and index legacy AutoCAD layer records from real .lay files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LAYER_NAME = re.compile(r'^"((?:[^"\\]|\\.)*)"$')
PAIR = re.compile(r'^\((\d+)\s+\.\s+(?:"((?:[^"\\]|\\.)*)"|([-+]?\d+))\)$')


class LayerRecordError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_file(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("ascii", errors="strict")
    except UnicodeDecodeError as error:
        raise LayerRecordError(f"source is not strict ASCII: {error}") from error
    records: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    group_counts: Counter[str] = Counter()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        name_match = LAYER_NAME.fullmatch(line)
        if name_match:
            current = {"index": len(records), "name": name_match.group(1), "line": line_number,
                       "raw_name_line": raw_line, "data": []}
            records.append(current)
            continue
        pair_match = PAIR.fullmatch(line)
        if not pair_match:
            raise LayerRecordError(f"unrecognized record at line {line_number}: {raw_line!r}")
        if current is None:
            raise LayerRecordError(f"typed value precedes first layer name at line {line_number}")
        group_code = pair_match.group(1)
        if pair_match.group(2) is not None:
            value: Any = pair_match.group(2)
            value_kind = "string"
        else:
            value = int(pair_match.group(3))
            value_kind = "integer"
        item = {"index": len(current["data"]), "group_code": int(group_code), "value_kind": value_kind,
                "value": value, "line": line_number, "raw_line": raw_line}
        current["data"].append(item)
        group_counts[group_code] += 1
    if not records:
        raise LayerRecordError("no quoted layer-name records found")
    return {"schema": "autocad-legacy-layer-records-v1", "source_size_bytes": len(raw),
            "source_sha256": sha256(raw), "layer_record_count": len(records),
            "typed_value_count": sum(len(record["data"]) for record in records),
            "group_code_counts": dict(sorted(group_counts.items(), key=lambda item: int(item[0]))),
            "records": records,
            "limitations": ["This index preserves layer-name records and typed group-code values as source data.",
                            "It does not assign undocumented field semantics or implement Layer Manager behavior."]}


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise LayerRecordError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise LayerRecordError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise LayerRecordError("output paths must be outside source tree")
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".lay"),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise LayerRecordError("no .lay files found")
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
                raise LayerRecordError("source/index output readback mismatch")
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "layer_record_count": index["layer_record_count"],
                          "typed_value_count": index["typed_value_count"], "group_code_counts": index["group_code_counts"],
                          "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_output), "kind": "typed_record_index", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            error_row = {"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"}
            try:
                raw = path.read_bytes()
                error_row.update({"source_size_bytes": len(raw), "source_sha256": sha256(raw)})
                error_relative = relative.with_suffix(relative.suffix + ".error.json")
                error_path = out_dir / "route-errors" / error_relative
                error_bytes = (json.dumps(error_row, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
                write_new(error_path, error_bytes)
                error_row["error_output_path"] = error_path.relative_to(out_dir).as_posix()
            except OSError:
                pass
            errors.append(error_row)
    manifest = {"schema": "autocad-legacy-layer-extraction-manifest-v1",
                "generated_at_utc": datetime.now(timezone.utc).isoformat(), "source_root": str(source),
                "output_root": str(out_dir), "candidate_count": len(candidates), "parsed_count": len(files),
                "output_file_count": sum(len(item["outputs"]) for item in files),
                "layer_record_count": sum(item["layer_record_count"] for item in files),
                "typed_value_count": sum(item["typed_value_count"] for item in files),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise LayerRecordError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    source_root = args.source.resolve(strict=True)
    out_root = args.out_dir.resolve(strict=False)
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest is not None and (run_manifest.exists() or run_manifest.is_relative_to(source_root)
                                     or run_manifest.is_relative_to(out_root)
                                     or run_manifest == args.manifest.resolve(strict=False)):
        parser.error("--run-manifest must be a distinct new path outside source/output trees")
    report = extract(args.source, args.out_dir, args.manifest)
    if run_manifest is not None:
        source = Path(report["source_root"]).resolve(strict=True)
        out_dir = Path(report["output_root"]).resolve(strict=True)
        report_path = args.manifest.resolve(strict=True)
        evidence_root = out_dir.parent
        records = []
        for row in report["files"]:
            outputs = []
            for item in row["outputs"]:
                output_path = Path(item["path"]).resolve(strict=True)
                output_path.relative_to(evidence_root)
                outputs.append({"path": output_path.relative_to(evidence_root).as_posix(),
                                "size_bytes": output_path.stat().st_size,
                                "sha256": sha256_file(output_path)})
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "complete",
                            "scope": "Byte-exact legacy .lay preservation and typed layer-record index with observed group codes/source lines; undocumented group-code semantics and Layer Manager import behavior are not inferred.",
                            "outputs": outputs})
        for row in report["errors"]:
            error_path = row.get("error_output_path")
            if "source_size_bytes" not in row or "source_sha256" not in row or not error_path:
                continue
            output_path = (out_dir / Path(*Path(error_path).parts)).resolve(strict=True)
            output_path.relative_to(evidence_root)
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "partial",
                            "scope": f"Legacy .lay parse failed: {row['error']}",
                            "outputs": [{"path": output_path.relative_to(evidence_root).as_posix(),
                                         "size_bytes": output_path.stat().st_size,
                                         "sha256": sha256_file(output_path)}]})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"autocad-layer-records-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "autocad-layer-record-parser", "source_root": str(source),
                     "output_root": str(evidence_root), "supporting_root": str(report_path.parent),
                     "supporting_files": [{"path": report_path.name, "size_bytes": report_path.stat().st_size,
                                           "sha256": sha256_file(report_path)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        report["run_manifest"] = str(run_manifest)
    print(json.dumps({key: report[key] for key in ("candidate_count", "parsed_count", "output_file_count",
                                                       "layer_record_count", "typed_value_count", "error_count")}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
