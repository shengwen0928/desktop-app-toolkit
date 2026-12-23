#!/usr/bin/env python3
"""Extract and inventory real AutoCAD plotter configuration and driver resources."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.stat().st_size == len(data) and sha256_file(path) == hashlib.sha256(data).hexdigest():
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def parse_drc(data: bytes) -> tuple[dict[str, Any], bytes, str]:
    value = json.loads(data.decode("utf-8-sig"))
    if not isinstance(value, dict) or not isinstance(value.get("data"), dict):
        raise ValueError("DRC JSON root does not contain an object-valued data field")
    models = value["data"].get("models")
    if not isinstance(models, dict):
        raise ValueError("DRC data does not contain an object-valued models field")
    device_types: set[str] = set()
    model_count = 0
    for model in models.values():
        if not isinstance(model, dict):
            raise ValueError("DRC model entry is not an object")
        model_count += 1
        device_types.update(str(name) for name in model)
    meta = {
        "status": "parsed_json",
        "format": "AutoCAD_DRC_JSON",
        "version": value.get("version"),
        "subversion": value.get("subver"),
        "model_count": model_count,
        "device_type_names": sorted(device_types),
        "root_keys": sorted(value),
    }
    return meta, data, ".json"


def parse_pia_asset(data: bytes, extension: str) -> tuple[dict[str, Any], bytes, str]:
    marker3 = b"PIAFILEVERSION_3.0,json\r\n"
    if extension == ".pc3" and data.startswith(marker3):
        payload = data[len(marker3):]
        value = json.loads(payload.decode("utf-8-sig"))
        if not isinstance(value, dict):
            raise ValueError("PC3 v3 payload is not a JSON object")
        return {
            "status": "parsed_json",
            "format": "AutoCAD_PC3_v3_JSON",
            "root_keys": sorted(value),
            "data_root_keys": sorted(value.get("data", {})) if isinstance(value.get("data"), dict) else [],
        }, payload, ".json"
    if not data.startswith(b"PIAFILEVERSION_2.0,"):
        raise ValueError(f"unknown {extension} header; expected PIAFILEVERSION_2.0 compressed payload")
    line_end = data.find(b"\r\n")
    if line_end < 0 or line_end > 128:
        raise ValueError("PIA v2 header line is missing or exceeds the 128-byte bound")
    version_header = data[:line_end].decode("ascii", errors="strict")
    allowed_headers = {
        ".pc3": "PIAFILEVERSION_2.0,PC3VER1,compress",
        ".pmp": "PIAFILEVERSION_2.0,PC3VER1,compress",
        ".ctb": "PIAFILEVERSION_2.0,CTBVER1,compress",
        ".stb": "PIAFILEVERSION_2.0,STBVER1,compress",
        ".pss": "PIAFILEVERSION_2.0,plotstampcompress",
    }
    if version_header != allowed_headers.get(extension):
        raise ValueError(f"unexpected PIA header for {extension}: {version_header!r}")
    codec_marker = b"pmzlibcodec"
    codec_offset = line_end + 2
    if not data.startswith(codec_marker, codec_offset):
        raise ValueError("PIA v2 marker is missing pmzlibcodec")
    prefix = codec_offset + len(codec_marker)
    metadata_end = prefix + 12
    if len(data) < metadata_end:
        raise ValueError("truncated PIA compression metadata")
    opaque_word, expected_raw_size, expected_zlib_size = struct.unpack_from("<III", data, prefix)
    compressed = data[metadata_end:]
    if expected_raw_size > 256 * 1024 * 1024:
        raise ValueError(f"PIA decoded-size declaration exceeds the 256 MiB parser bound: {expected_raw_size}")
    if expected_zlib_size != len(compressed):
        raise ValueError(f"PIA compressed-size mismatch: header={expected_zlib_size}, actual={len(compressed)}")
    decoder = zlib.decompressobj()
    raw = decoder.decompress(compressed, expected_raw_size + 1)
    if len(raw) > expected_raw_size or decoder.unconsumed_tail:
        raise ValueError("PIA decoded payload exceeds its declared size")
    raw += decoder.flush()
    if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError("PIA zlib stream is incomplete or has trailing/unused data")
    if len(raw) != expected_raw_size:
        raise ValueError(f"PIA decoded-size mismatch: header={expected_raw_size}, actual={len(raw)}")
    try:
        text = raw.decode("utf-8-sig")
        encoding = "utf-8-sig"
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="strict")
        encoding = "cp1252"
    return {
        "status": "decoded_text",
        "format": f"AutoCAD_{extension[1:].upper()}_v2_zlib_text",
        "version_header": version_header,
        "opaque_header_word": opaque_word,
        "declared_decoded_size": expected_raw_size,
        "declared_compressed_size": expected_zlib_size,
        "decoded_encoding": encoding,
        "decoded_payload_sha256": hashlib.sha256(raw).hexdigest(),
        "semantic_note": "Decompressed text payload is preserved verbatim; the internal format grammar is not fully parsed.",
    }, raw, ".txt"


def audit(source: Path, out_dir: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    paths = sorted(
        (p for p in source.rglob("*") if p.is_file() and not p.is_symlink() and p.suffix.casefold() in {".drc", ".pc3", ".ctb", ".stb", ".pmp", ".pss"}),
        key=lambda p: p.relative_to(source).as_posix().casefold(),
    )
    resolved_out = out_dir.resolve(strict=False)
    if resolved_out.is_relative_to(source):
        raise ValueError("output directory must be outside the source tree")
    resolved_out.mkdir(parents=True, exist_ok=True)
    for path in paths:
        relative = path.relative_to(source)
        data = path.read_bytes()
        row: dict[str, Any] = {
            "source_relative_path": relative.as_posix(),
            "source_size_bytes": len(data),
            "source_sha256": hashlib.sha256(data).hexdigest(),
        }
        try:
            if path.suffix.casefold() == ".drc":
                details, extracted, out_ext = parse_drc(data)
            else:
                details, extracted, out_ext = parse_pia_asset(data, path.suffix.casefold())
            target = (out_dir / relative).with_name(relative.name + out_ext)
            write_exact(target, extracted)
            row.update(details)
            row.update({
                "extracted_relative_path": target.relative_to(out_dir).as_posix(),
                "extracted_size_bytes": len(extracted),
                "extracted_sha256": hashlib.sha256(extracted).hexdigest(),
            })
        except Exception as error:
            detail = f"{type(error).__name__}: {error}"
            row.update({"status": "parse_error", "error": detail})
            errors.append({"source_relative_path": relative.as_posix(), "error": detail})
        rows.append(row)
    return {
        "schema": "desktop-app-toolkit.cad-driver-assets.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "output_root": str(resolved_out),
        "files_scanned": len(rows),
        "files_extracted": sum("extracted_relative_path" in row for row in rows),
        "parse_errors": len(errors),
        "by_status": {
            name: sum(row.get("status") == name for row in rows)
            for name in sorted({str(row.get("status")) for row in rows})
        },
        "errors": errors,
        "scope_note": "DRC JSON is fully parsed and preserved byte-for-byte under a .json suffix. PC3/CTB/STB/PMP and PSS PIA v2 zlib payloads are decoded with both declared lengths checked and preserved as text; their inner grammars are not fully parsed. PC3 v3 JSON payloads are parsed and preserved as JSON bytes.",
        "files": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application installation/source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New extraction directory outside the source")
    parser.add_argument("--manifest", required=True, type=Path, help="New JSON manifest path outside the source")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest for this real-source run")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if not source.is_dir():
        parser.error("--source must be a directory")
    manifest = args.manifest.resolve(strict=False)
    if manifest.exists() or manifest.is_relative_to(source):
        parser.error("--manifest must be a new path outside the source tree")
    run_manifest_path = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest_path is not None and (run_manifest_path.exists() or run_manifest_path.is_relative_to(source)):
        parser.error("--run-manifest must be a new path outside the source tree")
    if run_manifest_path is not None and (run_manifest_path == manifest or run_manifest_path.is_relative_to(args.out_dir.resolve(strict=False))):
        parser.error("--run-manifest must be separate from the route report and extraction output directory")
    report = audit(source, args.out_dir)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with manifest.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if run_manifest_path is not None:
        output_root = Path(report["output_root"]).resolve(strict=True)
        tool_path = Path(__file__).resolve(strict=True)
        run_time = datetime.now(timezone.utc)
        completed_utc = run_time.isoformat()
        records = []
        for row in report["files"]:
            outputs = []
            if "extracted_relative_path" in row:
                outputs.append({
                    "path": row["extracted_relative_path"],
                    "size_bytes": row["extracted_size_bytes"],
                    "sha256": row["extracted_sha256"],
                })
            records.append({
                "source_relative_path": row["source_relative_path"],
                "source_size_bytes": row["source_size_bytes"],
                "source_sha256": row["source_sha256"],
                "status": "complete" if outputs else "failed",
                "scope": report["scope_note"],
                "outputs": outputs,
            })
        run_manifest = {
            "schema": "toolkit-extraction-run-v1",
            "run_id": "autocad-cad-driver-" + run_time.strftime("%Y%m%dT%H%M%S%fZ"),
            "route_id": "cad-driver-asset-parser",
            "source_root": str(source),
            "output_root": str(output_root),
            "tools": [{"path": str(tool_path), "sha256": sha256_file(tool_path)}],
            "records": records,
            "completed_utc": completed_utc,
        }
        run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest_path.open("xb") as stream:
            stream.write((json.dumps(run_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_manifest_path.read_text(encoding="utf-8")) != run_manifest:
            raise ValueError("toolkit extraction run manifest readback mismatch")
    print(json.dumps({k: report[k] for k in ("files_scanned", "files_extracted", "parse_errors", "by_status")}, ensure_ascii=False, indent=2))
    if run_manifest_path is not None:
        print(json.dumps({"run_manifest": str(run_manifest_path)}, ensure_ascii=False))
    return 0 if not report["parse_errors"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
