#!/usr/bin/env python3
"""Preserve and structurally index real XML/JSON application configuration files."""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from extract_xml_resource_trees import XmlResourceError, xml_index


class ConfigParseError(ValueError):
    pass


@dataclass(frozen=True)
class JsonNumber:
    source_text: str


class JsonObject(list):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def json_tree(value: Any) -> Any:
    if isinstance(value, JsonObject):
        return {"kind": "object", "entries": [{"key": key, "value": json_tree(item)} for key, item in value]}
    if isinstance(value, list):
        return {"kind": "array", "items": [json_tree(item) for item in value]}
    if isinstance(value, JsonNumber):
        return {"kind": "number", "source_text": value.source_text}
    if value is None:
        return {"kind": "null"}
    if isinstance(value, bool):
        return {"kind": "boolean", "value": value}
    if isinstance(value, str):
        return {"kind": "string", "value": value}
    raise ConfigParseError(f"unsupported JSON node type {type(value).__name__}")


def reject_constant(value: str) -> None:
    raise ConfigParseError(f"non-standard JSON numeric constant {value!r}")


def parse_config(raw: bytes) -> dict[str, Any]:
    payload = raw.removeprefix(b"\xef\xbb\xbf")
    prefix = payload.lstrip(b" \t\r\n")
    if prefix.startswith(b"<"):
        try:
            index = xml_index(raw)
        except XmlResourceError as error:
            raise ConfigParseError(f"XML configuration parse failed: {error}") from error
        local_root = index["root_tag"].split("}")[-1]
        if local_root.casefold() != "configuration":
            raise ConfigParseError(f"XML root is {index['root_tag']!r}, expected configuration")
        return {"format": "xml", "root_tag": index["root_tag"], "structure": index}
    if prefix.startswith((b"{", b"[")):
        try:
            text = payload.decode("utf-8", errors="strict")
            value = json.loads(text, object_pairs_hook=JsonObject, parse_int=JsonNumber,
                               parse_float=JsonNumber, parse_constant=reject_constant)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ConfigParseError(f"strict UTF-8 JSON parse failed: {error}") from error
        if not isinstance(value, JsonObject):
            raise ConfigParseError("JSON configuration root must be an object")
        return {"format": "json", "root_kind": "object", "tree": json_tree(value)}
    raise ConfigParseError("configuration is neither XML nor JSON by content signature")


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise ConfigParseError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise ConfigParseError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise ConfigParseError("output paths must be outside the source tree")
    candidates = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".config"),
                        key=lambda path: path.relative_to(source).as_posix().casefold())
    if not candidates:
        raise ConfigParseError("no .config files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            parsed = parse_config(raw)
            index = {"schema": "autocad-application-config-v1", "source_relative_path": relative.as_posix(),
                     "source_size_bytes": len(raw), "source_sha256": sha256(raw), **parsed,
                     "limitations": ["The index preserves XML/JSON data; it does not interpret .NET/SDK settings or prove that a consumer loads them."]}
            index_bytes = (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            base = out_dir / relative
            source_output = base.with_suffix(base.suffix + ".source")
            index_output = base.with_suffix(base.suffix + ".parsed.json")
            write_new(source_output, raw)
            write_new(index_output, index_bytes)
            if source_output.read_bytes() != raw or json.loads(index_output.read_text(encoding="utf-8")) != index:
                raise ConfigParseError("source/index output readback mismatch")
            records.append({"source_relative_path": relative.as_posix(), "format": parsed["format"],
                            "source_size_bytes": len(raw), "source_sha256": sha256(raw),
                            "outputs": [{"path": str(source_output), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                        {"path": str(index_output), "kind": "configuration_tree", "sha256": sha256(index_bytes)}]})
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})
    manifest = {"schema": "autocad-config-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "candidate_count": len(candidates),
                "parsed_count": len(records), "output_file_count": sum(len(record["outputs"]) for record in records),
                "format_counts": {kind: sum(record["format"] == kind for record in records) for kind in ("json", "xml")},
                "error_count": len(errors), "errors": errors, "files": records}
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise ConfigParseError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    parser.add_argument("--coverage-report", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    report = extract(args.source, args.out_dir, args.manifest)
    if args.run_manifest:
        source_root = args.source.resolve(strict=True)
        if args.coverage_report is None:
            parser.error("--run-manifest requires --coverage-report")
        coverage = json.loads(args.coverage_report.resolve(strict=True).read_text(encoding="utf-8"))
        if (coverage.get("schema") != "extraction-route-coverage-v1"
                or Path(coverage.get("source_root", "")).resolve(strict=True) != source_root):
            parser.error("coverage schema/source_root does not match --source")
        route_id = "application-config-parser"
        route_rows = {str(row["relative_path"]).casefold(): row
                      for row in coverage.get("files", [])
                      if route_id in row.get("available_routes", [])}
        parsed_rows = {str(row["source_relative_path"]).casefold(): row for row in report["files"]}
        if set(parsed_rows) != set(route_rows):
            raise ConfigParseError("parsed .config paths differ from application-config coverage candidates")
        output_root = Path(report["output_root"]).resolve(strict=True)
        run_path = args.run_manifest.resolve(strict=False)
        if (run_path.exists() or run_path.is_relative_to(source_root)
                or run_path.is_relative_to(output_root)):
            parser.error("--run-manifest must be new and outside source/output trees")
        records = []
        for key, parsed in parsed_rows.items():
            row = route_rows[key]
            if (parsed["source_size_bytes"] != row["size_bytes"]
                    or parsed["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
                raise ConfigParseError(f"source differs from coverage inventory: {row['relative_path']}")
            outputs = []
            for item in parsed["outputs"]:
                output_path = Path(item["path"]).resolve(strict=True)
                output_path.relative_to(output_root)
                raw = output_path.read_bytes()
                outputs.append({"path": output_path.relative_to(output_root).as_posix(),
                                "size_bytes": len(raw), "sha256": sha256(raw)})
            records.append({"source_relative_path": row["relative_path"],
                            "source_size_bytes": row["size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "complete",
                            "scope": "Preserves and structurally indexes application configuration XML/JSON; does not interpret consuming application settings or prove runtime loading.",
                            "outputs": outputs})
        completed = datetime.now(timezone.utc)
        tool_path = Path(__file__).resolve(strict=True)
        route = {"schema": "toolkit-extraction-run-v1",
                 "run_id": "application-config-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                 "route_id": route_id, "source_root": str(source_root),
                 "output_root": str(output_root),
                 "supporting_root": str(args.manifest.resolve(strict=True).parent),
                 "supporting_files": [{"path": args.manifest.resolve(strict=True).name,
                                       "size_bytes": args.manifest.resolve(strict=True).stat().st_size,
                                       "sha256": sha256(args.manifest.resolve(strict=True).read_bytes())}],
                 "tools": [{"path": str(tool_path), "sha256": sha256(tool_path.read_bytes())}],
                 "records": records, "completed_utc": completed.isoformat()}
        run_path.parent.mkdir(parents=True, exist_ok=True)
        with run_path.open("xb") as stream:
            stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_path.read_text(encoding="utf-8")) != route:
            raise ConfigParseError("route-run manifest readback mismatch")
    print(json.dumps({key: report[key] for key in ("candidate_count", "parsed_count", "output_file_count",
                                                   "format_counts", "error_count")}))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
