#!/usr/bin/env python3
"""Index and byte-preserve standalone ICU DataHeader objects."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class IcuDataObjectError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse_data_object(raw: bytes, expected_format: str | None = None) -> dict[str, Any]:
    if len(raw) < 24 or raw[2:4] != b"\xda\x27":
        raise IcuDataObjectError("ICU DataHeader magic DA 27 is absent")
    endian_flag = raw[8]
    if endian_flag not in (0, 1):
        raise IcuDataObjectError(f"unsupported ICU endianness flag {endian_flag}")
    endian = ">" if endian_flag else "<"
    header_size = struct.unpack_from(endian + "H", raw, 0)[0]
    info_size = struct.unpack_from(endian + "H", raw, 4)[0]
    if info_size < 20 or header_size < 4 + info_size or header_size > len(raw):
        raise IcuDataObjectError("ICU DataHeader sizes are inconsistent with source bounds")
    if raw[9] != 0:
        raise IcuDataObjectError(f"unsupported ICU charset family {raw[9]}; only ASCII data format tags are decoded")
    try:
        data_format = raw[12:16].decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise IcuDataObjectError("ICU data format tag is not ASCII") from exc
    if expected_format and data_format != expected_format:
        raise IcuDataObjectError(f"expected ICU format {expected_format!r}, found {data_format!r}")
    return {
        "format": data_format,
        "format_version": list(raw[16:20]),
        "data_version": list(raw[20:24]),
        "endianness": "big" if endian_flag else "little",
        "charset_family": raw[9],
        "sizeof_uchar": raw[10],
        "reserved_header_byte": raw[11],
        "header_size_bytes": header_size,
        "info_size_bytes": info_size,
        "payload_offset_bytes": header_size,
        "payload_size_bytes": len(raw) - header_size,
        "source_size_bytes": len(raw),
        "source_sha256": sha256(raw),
    }


def audit(source: Path, out_dir: Path, manifest_path: Path, expected_format: str | None) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir, manifest_path = out_dir.resolve(), manifest_path.resolve()
    source_root = source if source.is_dir() else source.parent
    if out_dir.exists() or manifest_path.exists():
        raise IcuDataObjectError("--out-dir and --manifest must be new paths")
    if manifest_path == out_dir or out_dir in manifest_path.parents:
        raise IcuDataObjectError("--manifest must be outside --out-dir")
    if out_dir == source_root or source_root in out_dir.parents or manifest_path == source_root or source_root in manifest_path.parents:
        raise IcuDataObjectError("output paths must be outside the source tree")
    candidates = ([source] if source.is_file() and source.suffix.lower() == ".cnv" else
                  sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".cnv"),
                         key=lambda path: path.relative_to(source).as_posix().casefold()) if source.is_dir() else [])
    if not candidates:
        raise IcuDataObjectError("no .cnv candidate files found")

    records = []
    skipped = []
    for path in candidates:
        raw = path.read_bytes()
        try:
            header = parse_data_object(raw, expected_format)
        except IcuDataObjectError as exc:
            skipped.append({"source_path": str(path), "source_size_bytes": len(raw),
                            "source_sha256": sha256(raw), "reason": str(exc)})
            continue
        relative = Path(path.name) if source.is_file() else path.relative_to(source)
        output_path = out_dir / relative
        records.append((path, relative, raw, header, output_path))
    if not records:
        raise IcuDataObjectError("no standalone ICU DataHeader objects recognized")
    keys = [relative.as_posix().casefold() for _, relative, _, _, _ in records]
    if len(set(keys)) != len(keys):
        raise IcuDataObjectError("source files collide on a case-insensitive output filesystem")

    out_dir.mkdir(parents=True, exist_ok=False)
    objects = []
    for path, relative, raw, header, output_path in records:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("xb") as stream:
            stream.write(raw)
        copied = output_path.read_bytes()
        if copied != raw or sha256(copied) != header["source_sha256"]:
            raise IcuDataObjectError(f"exact-byte copy verification failed: {path}")
        if sha256(path.read_bytes()) != header["source_sha256"]:
            raise IcuDataObjectError(f"source changed during audit: {path}")
        objects.append({"source_relative_path": relative.as_posix(),
                        "output_relative_path": relative.as_posix(),
                        "output_sha256": sha256(copied), "source_stable_during_audit": True,
                        "header": header})

    manifest = {
        "schema": "icu-data-object-audit-manifest-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source_root), "output_root": str(out_dir),
        "candidate_count": len(candidates), "recognized_count": len(objects),
        "skipped_count": len(skipped), "skipped": skipped,
        "expected_data_format": expected_format,
        "objects": objects,
        "limitations": ["Preserves complete standalone ICU DataHeader object bytes and indexes common header fields only.",
                        "Does not parse converter mapping tables, implement ICU conversion behavior, or prove runtime loading."]}
    manifest_raw = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    with manifest_path.open("xb") as stream:
        stream.write(manifest_raw)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise IcuDataObjectError("manifest JSON readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--expected-format", help="Require this four-byte ICU DataHeader format tag, for example cnvt")
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    manifest = audit(args.source, args.out_dir, args.manifest, args.expected_format)
    if args.run_manifest:
        source_root = args.source.resolve(strict=True)
        if args.coverage is None or not source_root.is_dir():
            parser.error("--run-manifest requires --coverage and a source directory")
        coverage_path = args.coverage.resolve(strict=True)
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        if Path(coverage["source_root"]).resolve(strict=True) != source_root:
            parser.error("--source must match coverage report source_root")
        route_id = "icu-data-object-header-auditor"
        inventory = {str(row["relative_path"]).casefold(): row
                     for row in coverage.get("files", [])
                     if route_id in row.get("available_routes", [])}
        if not inventory:
            parser.error("coverage contains no ICU DataHeader object candidates")
        output_root = args.out_dir.resolve(strict=True)
        route_path = args.run_manifest.resolve(strict=False)
        if (route_path.exists() or route_path.is_relative_to(source_root)
                or route_path.is_relative_to(output_root)
                or route_path == args.manifest.resolve(strict=False)):
            parser.error("--run-manifest must be new and outside source/output trees")
        records = []
        for item in manifest["objects"]:
            relative = str(item["source_relative_path"])
            row = inventory.get(relative.casefold())
            if row is None:
                raise IcuDataObjectError(f"recognized object is not a route candidate: {relative}")
            if (item["header"]["source_size_bytes"] != row["size_bytes"]
                    or item["header"]["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
                raise IcuDataObjectError(f"source differs from route inventory: {relative}")
            output_path = output_root.joinpath(*Path(item["output_relative_path"]).parts).resolve(strict=True)
            output_path.relative_to(output_root)
            output_raw = output_path.read_bytes()
            output_hash = sha256(output_raw)
            if len(output_raw) != row["size_bytes"] or output_hash.casefold() != str(row["source_sha256"]).casefold():
                raise IcuDataObjectError(f"output differs from source inventory: {relative}")
            records.append({"source_relative_path": relative,
                            "source_size_bytes": row["size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "complete",
                            "scope": "Indexes common ICU DataHeader fields and preserves the complete standalone object byte-for-byte; converter mapping semantics/runtime are not implemented.",
                            "outputs": [{"path": item["output_relative_path"],
                                         "size_bytes": len(output_raw), "sha256": output_hash}]})
        if {record["source_relative_path"].casefold() for record in records} != set(inventory):
            raise IcuDataObjectError("recognized object paths differ from coverage route candidates")
        completed = datetime.now(timezone.utc)
        route_manifest = {"schema": "toolkit-extraction-run-v1",
                          "run_id": "icu-data-object-audit-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                          "route_id": route_id, "source_root": str(source_root),
                          "output_root": str(output_root),
                          "tools": [{"path": str(Path(__file__).resolve(strict=True)),
                                     "sha256": sha256(Path(__file__).read_bytes())}],
                          "supporting_root": str(args.manifest.resolve(strict=True).parent),
                          "supporting_files": [{"path": args.manifest.resolve(strict=True).name,
                                                "size_bytes": args.manifest.resolve(strict=True).stat().st_size,
                                                "sha256": sha256(args.manifest.resolve(strict=True).read_bytes())}],
                          "records": records, "completed_utc": completed.isoformat()}
        route_path.parent.mkdir(parents=True, exist_ok=True)
        with route_path.open("xb") as stream:
            stream.write((json.dumps(route_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(route_path.read_text(encoding="utf-8")) != route_manifest:
            raise IcuDataObjectError("route-run manifest readback mismatch")
    print(json.dumps({key: manifest[key] for key in ("candidate_count", "recognized_count", "skipped_count")}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except IcuDataObjectError as exc:
        raise SystemExit(f"ICU Data Object audit failed: {exc}")
