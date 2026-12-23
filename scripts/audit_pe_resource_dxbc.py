#!/usr/bin/env python3
"""Extract and validate DXBC PE resource containers; Rust bindings are opt-in."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rust_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{escaped}"'


def parse_dxbc(blob: bytes) -> dict:
    if len(blob) < 32 or blob[:4] != b"DXBC":
        raise ValueError("payload is not a complete DXBC container")
    declared_size = struct.unpack_from("<I", blob, 24)[0]
    chunk_count = struct.unpack_from("<I", blob, 28)[0]
    directory_end = 32 + chunk_count * 4
    if declared_size != len(blob):
        raise ValueError(f"declared DXBC size {declared_size} differs from payload size {len(blob)}")
    if chunk_count == 0 or chunk_count > 4096 or directory_end > len(blob):
        raise ValueError(f"invalid DXBC chunk count or directory span: {chunk_count}")
    chunks = []
    for index in range(chunk_count):
        offset = struct.unpack_from("<I", blob, 32 + index * 4)[0]
        if offset < directory_end or offset + 8 > len(blob):
            raise ValueError(f"chunk {index} header is outside the bounded container")
        tag_bytes = blob[offset:offset + 4]
        size = struct.unpack_from("<I", blob, offset + 4)[0]
        end = offset + 8 + size
        if end > len(blob):
            raise ValueError(f"chunk {index} payload extends beyond the bounded container")
        chunks.append({
            "index": index,
            "tag": tag_bytes.decode("ascii", errors="replace"),
            "tag_bytes_hex": tag_bytes.hex(),
            "offset": offset,
            "declared_size": size,
            "end_offset_exclusive": end,
            "payload_sha256": sha256(blob[offset + 8:end]),
            "chunk_span_sha256": sha256(blob[offset:end]),
        })
    sorted_chunks = sorted(chunks, key=lambda row: (row["offset"], row["end_offset_exclusive"]))
    if len({row["offset"] for row in chunks}) != chunk_count:
        raise ValueError("DXBC chunk offsets are duplicated")
    gaps = []
    cursor = directory_end
    for chunk in sorted_chunks:
        if chunk["offset"] < cursor:
            raise ValueError("DXBC chunk spans overlap")
        if chunk["offset"] > cursor:
            gap = blob[cursor:chunk["offset"]]
            gaps.append({"offset": cursor, "size": len(gap), "sha256": sha256(gap)})
        cursor = chunk["end_offset_exclusive"]
    if cursor < len(blob):
        gap = blob[cursor:]
        gaps.append({"offset": cursor, "size": len(gap), "sha256": sha256(gap)})
    return {
        "container_size": len(blob),
        "header_checksum_bytes_hex": blob[4:20].hex(),
        "header_word_20": struct.unpack_from("<I", blob, 20)[0],
        "declared_size": declared_size,
        "chunk_count": chunk_count,
        "directory_end_offset": directory_end,
        "chunks": chunks,
        "opaque_gap_regions": gaps,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Verified pe-resource-payload-coverage-v1 JSON")
    parser.add_argument("--resource-types", nargs="+", default=["SHADER"], help="Named PE resource types; default SHADER")
    parser.add_argument("--export-dir", type=Path, required=True, help="New output root for exact DXBC containers, chunks, spans, and gaps")
    parser.add_argument("--out", type=Path, required=True, help="New JSON structural/provenance report")
    parser.add_argument("--emit-rust", action="store_true", help="explicitly emit a Rust include_bytes module (use only after extraction review)")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1" or coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage must be a verified pe-resource-payload-coverage-v1 report")
    source_root = Path(coverage.get("source_root") or "").resolve()
    raw_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    if not source_root.is_dir() or not raw_root.is_dir():
        parser.error("coverage must reference existing source and raw-payload directories")
    export_root = args.export_dir.resolve(strict=False)
    out_path = args.out.resolve(strict=False)
    if export_root.exists() and (not export_root.is_dir() or any(export_root.iterdir())):
        parser.error("--export-dir must be a new or empty directory")
    if export_root.is_relative_to(source_root) or export_root.is_relative_to(raw_root):
        parser.error("--export-dir must be outside source and raw-payload trees")
    if out_path.exists() or out_path.is_relative_to(source_root) or out_path.is_relative_to(raw_root) or out_path.is_relative_to(export_root):
        parser.error("--out must be new and outside source, raw-payload, and export trees")

    requested = set(args.resource_types)
    all_rows = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    selected = [row for row in all_rows if row.get("resource_path") and row["resource_path"][0] in requested]
    absent = requested - {row["resource_path"][0] for row in selected}
    if absent:
        parser.error(f"requested resource types absent from coverage: {sorted(absent)}")
    module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    decode_errors: list[dict] = []
    records: list[dict] = []
    unique_payloads: dict[str, bytes] = {}
    unique_parsed: dict[str, dict] = {}

    for row in sorted(selected, key=lambda item: (item["source_file"].casefold(), item["resource_path"])):
        source_file = row["source_file"]
        module_path = (source_root / Path(source_file)).resolve()
        if not module_path.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source path escapes source root"})
            continue
        if source_file not in module_hashes:
            try:
                digest = sha256(module_path.read_bytes())
                expected = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if digest != expected:
                    raise ValueError("source PE SHA-256 differs from coverage inventory")
                module_hashes[source_file] = digest
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue
        relative = row.get("dumped_file")
        if not relative:
            payload_errors.append({"source_file": source_file, "resource_path": row["resource_path"], "error": "raw payload path absent"})
            continue
        payload_path = (raw_root / Path(relative)).resolve()
        if not payload_path.is_relative_to(raw_root):
            payload_errors.append({"source_file": source_file, "resource_path": row["resource_path"], "error": "payload path escapes raw-payload root"})
            continue
        try:
            blob = payload_path.read_bytes()
            digest = sha256(blob)
            if len(blob) != row.get("size") or digest != row.get("sha256"):
                raise ValueError("source payload size or SHA-256 differs from coverage manifest")
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": row["resource_path"], "error": f"{type(error).__name__}: {error}"})
            continue
        try:
            parsed = parse_dxbc(blob)
        except Exception as error:
            decode_errors.append({"source_file": source_file, "resource_path": row["resource_path"], "source_payload_sha256": digest, "error": f"{type(error).__name__}: {error}"})
            continue
        previous = unique_payloads.get(digest)
        if previous is not None and previous != blob:
            decode_errors.append({"source_file": source_file, "resource_path": row["resource_path"], "source_payload_sha256": digest, "error": "same SHA-256 key has different bytes"})
            continue
        unique_payloads[digest] = blob
        unique_parsed[digest] = parsed
        record = {
            "source_file": source_file,
            "source_module_sha256": module_hashes[source_file],
            "resource_path": row["resource_path"],
            "source_payload_size": len(blob),
            "source_payload_sha256": digest,
            **parsed,
        }
        if args.emit_rust:
            record["rust_symbol"] = "DXBC_" + digest.upper()
        records.append(record)

    export_root.mkdir(parents=True, exist_ok=True)
    stored: dict[tuple[str, str], tuple[bytes, str]] = {}
    output_files: dict[str, dict] = {}

    def write_exact(category: str, relative: str, blob: bytes) -> str:
        digest = sha256(blob)
        key = (category, digest)
        previous = stored.get(key)
        if previous is not None:
            if previous[0] != blob:
                raise ValueError(f"SHA-256 collision while writing {category} output")
            return previous[1]
        path = export_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(blob)
        readback = path.read_bytes()
        readback_hash = sha256(readback)
        if len(readback) != len(blob) or readback_hash != digest:
            raise ValueError(f"exact output readback mismatch: {relative}")
        output_files[relative] = {"file": relative, "size": len(readback), "sha256": readback_hash, "readback_exact": True}
        stored[key] = (blob, relative)
        return relative

    for digest, blob in sorted(unique_payloads.items()):
        write_exact("dxbc-container", f"payloads/{digest}.dxbc", blob)
    for row in records:
        blob = unique_payloads[row["source_payload_sha256"]]
        for chunk in row["chunks"]:
            start = chunk["offset"]
            end = chunk["end_offset_exclusive"]
            chunk_payload = blob[start + 8:end]
            chunk_span = blob[start:end]
            chunk["payload_export_file"] = write_exact("chunk-payload", f"chunks/{chunk['payload_sha256']}.bin", chunk_payload)
            chunk["span_export_file"] = write_exact("chunk-span", f"chunk-spans/{chunk['chunk_span_sha256']}.bin", chunk_span)
        for gap in row["opaque_gap_regions"]:
            start = gap["offset"]
            end = start + gap["size"]
            gap["export_file"] = write_exact("opaque-gap", f"opaque-gaps/{gap['sha256']}.bin", blob[start:end])

    rust_output = None
    if args.emit_rust:
        rust_lines = [
            "// Exact DXBC PE resource byte bindings; shader execution/translation is not implemented.",
            "#[derive(Clone, Copy, Debug)]",
            "pub struct DxbcChunkSpec { pub tag: &'static str, pub offset: u32, pub size: u32, pub payload_sha256: &'static str }",
            "#[derive(Clone, Copy, Debug)]",
            "pub struct DxbcResourceSpec { pub source_file: &'static str, pub resource_path: &'static str, pub source_module_sha256: &'static str, pub payload_sha256: &'static str, pub bytes: &'static [u8], pub chunks: &'static [DxbcChunkSpec] }",
        ]
        for digest, parsed in sorted(unique_parsed.items()):
            symbol = "DXBC_" + digest.upper()
            rust_lines.append(f'pub static {symbol}_BYTES: &[u8] = include_bytes!("payloads/{digest}.dxbc");')
            rust_lines.append(f'pub static {symbol}_CHUNKS: &[DxbcChunkSpec] = &[')
            for chunk in parsed["chunks"]:
                rust_lines.append(
                    "    DxbcChunkSpec { tag: " + rust_string(chunk["tag"]) +
                    f", offset: {chunk['offset']}, size: {chunk['declared_size']}, payload_sha256: " + rust_string(chunk["payload_sha256"]) + " },"
                )
            rust_lines.append("]; ")
        rust_lines.append("pub static DXBC_RESOURCES: &[DxbcResourceSpec] = &[")
        for row in records:
            symbol = row["rust_symbol"]
            rust_lines.append(
                "    DxbcResourceSpec { source_file: " + rust_string(row["source_file"]) +
                ", resource_path: " + rust_string("/".join(row["resource_path"])) +
                ", source_module_sha256: " + rust_string(row["source_module_sha256"]) +
                ", payload_sha256: " + rust_string(row["source_payload_sha256"]) +
                f", bytes: {symbol}_BYTES, chunks: {symbol}_CHUNKS }},"
            )
        rust_lines.append("]; ")
        rust_path = export_root / "dxbc_resources.rs"
        rust_data = ("\n".join(rust_lines) + "\n").encode("utf-8")
        with rust_path.open("xb") as stream:
            stream.write(rust_data)
        rust_readback = rust_path.read_bytes()
        rust_output = {"file": rust_path.relative_to(export_root).as_posix(), "size": len(rust_readback), "sha256": sha256(rust_readback), "readback_exact": rust_readback == rust_data}

    chunk_tag_counts: dict[str, int] = {}
    for row in records:
        for chunk in row["chunks"]:
            chunk_tag_counts[chunk["tag"]] = chunk_tag_counts.get(chunk["tag"], 0) + 1
    summary = {
        "schema": "pe-resource-dxbc-rust-data-v1" if args.emit_rust else "pe-resource-dxbc-extraction-v1",
        "phase": "rust_data_binding" if args.emit_rust else "extraction_only",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(raw_root),
        "export_root": str(export_root),
        "resource_types": sorted(requested),
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_error_count": len(payload_errors),
        "dxbc_parsed_count": len(records),
        "dxbc_decode_error_count": len(decode_errors),
        "unique_payload_count": len(unique_payloads),
        "total_source_payload_bytes": sum(row["source_payload_size"] for row in records),
        "unique_payload_bytes": sum(len(blob) for blob in unique_payloads.values()),
        "total_chunk_count": sum(row["chunk_count"] for row in records),
        "chunk_tag_counts": dict(sorted(chunk_tag_counts.items())),
        "opaque_gap_region_count": sum(len(row["opaque_gap_regions"]) for row in records),
        "exact_output_file_count": len(output_files),
        "exact_container_file_count": sum(1 for path in output_files if path.startswith("payloads/")),
        "exact_chunk_payload_file_count": sum(1 for path in output_files if path.startswith("chunks/")),
        "exact_chunk_span_file_count": sum(1 for path in output_files if path.startswith("chunk-spans/")),
        "exact_opaque_gap_file_count": sum(1 for path in output_files if path.startswith("opaque-gaps/")),
        "rust_output": rust_output,
        "scope": "The default route validates DXBC container/chunk bounds and preserves each unique full container, each chunk payload/span, and opaque gaps as exact bytes with provenance. Rust include_bytes bindings are emitted only with --emit-rust. This route does not disassemble shader instructions, translate HLSL/DXBC to WGSL, or prove GPU execution/rendering equivalence.",
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "decode_errors": decode_errors,
        "output_files": list(output_files.values()),
        "resources": records,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("xb") as stream:
        stream.write((json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    console = {key: value for key, value in summary.items() if key not in {"source_module_errors", "payload_integrity_errors", "decode_errors", "output_payloads", "resources"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or decode_errors or (rust_output is not None and not rust_output["readback_exact"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
