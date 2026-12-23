#!/usr/bin/env python3
"""Decode actual PE resource payloads as raster images with source provenance."""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
from pathlib import Path

from audit_raster_image_metadata import parse_image


def export_frames(payload_path: Path, export_root: Path, source_file: str, resource_path: list[str]) -> list[dict]:
    from PIL import Image

    identity = hashlib.sha256((source_file + "\0" + json.dumps(resource_path, ensure_ascii=False)).encode("utf-8")).hexdigest()
    exports: list[dict] = []
    with Image.open(payload_path) as source:
        frame_count = getattr(source, "n_frames", 1)
        for index in range(frame_count):
            source.seek(index)
            source.load()
            pixels = source.convert("RGBA")
            pixel_hash = hashlib.sha256(pixels.tobytes()).hexdigest()
            relative = Path(identity[:2]) / identity / f"frame_{index:04d}.png"
            destination = export_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            pixels.save(destination, format="PNG")
            size = destination.stat().st_size
            file_hash = sha256_file(destination)
            with Image.open(destination) as readback:
                readback.load()
                readback_pixels = readback.convert("RGBA")
                readback_hash = hashlib.sha256(readback_pixels.tobytes()).hexdigest()
                width, height, mode = readback.width, readback.height, readback.mode
            if (width, height, mode, readback_hash) != (pixels.width, pixels.height, "RGBA", pixel_hash):
                raise ValueError(f"PNG frame readback differs from decoded source pixels at frame {index}")
            exports.append({
                "frame_index": index,
                "relative_path": relative.as_posix(),
                "width": width,
                "height": height,
                "pixel_mode": mode,
                "decoded_rgba_pixel_sha256": pixel_hash,
                "png_size_bytes": size,
                "png_sha256": file_hash,
                "readback_rgba_pixel_sha256": readback_hash,
                "readback_match": True,
            })
    return exports


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Full pe-resource-payload-coverage-v1 report")
    parser.add_argument("--resource-types", nargs="+", required=True, help="Resource type labels, such as #10 #3")
    parser.add_argument("--out", type=Path, required=True, help="Write a new provenance-preserving decode report")
    parser.add_argument("--export-dir", type=Path, help="Optional new directory for decoded raster frames as lossless RGBA PNG")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a pe-resource-payload-coverage-v1 report")
    dump_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    source_root = Path(coverage.get("source_root") or "").resolve()
    if not dump_root.is_dir() or not source_root.is_dir():
        parser.error("coverage report must point to existing source and raw payload directories")
    if coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage report contains raw payload dump validation errors")
    out = args.out.resolve(strict=False)
    export_root = args.export_dir.resolve(strict=False) if args.export_dir else None
    if out.exists() or out.is_relative_to(dump_root) or out.is_relative_to(source_root):
        parser.error("--out must be a new path outside both source and raw payload trees")
    if export_root and (export_root.exists() or export_root.is_relative_to(dump_root) or export_root.is_relative_to(source_root)
                        or export_root == out or export_root.is_relative_to(out) or out.is_relative_to(export_root)):
        parser.error("--export-dir must be a new path outside both source trees and separate from --out")
    requested_types = set(args.resource_types)
    all_records = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    selected = [
        item for item in all_records
        if item.get("resource_path") and item["resource_path"][0] in requested_types
    ]
    absent_types = requested_types - {item["resource_path"][0] for item in selected}
    if absent_types:
        parser.error(f"requested resource types absent from coverage: {sorted(absent_types)}")

    source_module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    decode_errors: list[dict] = []
    rows: list[dict] = []
    for item in sorted(selected, key=lambda row: (row["source_file"].casefold(), row["resource_path"])):
        source_file = item["source_file"]
        source_module = (source_root / Path(source_file)).resolve()
        if not source_module.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source module path escapes coverage source root"})
            continue
        if source_file not in source_module_hashes:
            try:
                actual_module_hash = sha256_file(source_module)
                expected_module_hash = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if actual_module_hash != expected_module_hash:
                    raise ValueError("source PE SHA-256 differs from coverage report")
                source_module_hashes[source_file] = actual_module_hash
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue

        payload_relative = item.get("dumped_file")
        if not payload_relative:
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": "coverage report has no raw payload path"})
            continue
        payload_path = (dump_root / Path(payload_relative)).resolve()
        if not payload_path.is_relative_to(dump_root):
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": "payload path escapes raw dump root"})
            continue
        try:
            actual_size = payload_path.stat().st_size
            actual_hash = sha256_file(payload_path)
            if actual_size != item.get("size") or actual_hash != item.get("sha256"):
                raise ValueError("raw payload size or SHA-256 differs from PE resource leaf")
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": f"{type(error).__name__}: {error}"})
            continue

        try:
            parsed = parse_image(payload_path)
            frame_exports = []
            if args.export_dir and parsed.get("status") == "decoded" and parsed.get("format") not in {"DDS", "RADIANCE_HDR"}:
                frame_exports = export_frames(payload_path, args.export_dir.resolve(), source_file, item["resource_path"])
                if len(frame_exports) != parsed.get("frame_count"):
                    raise ValueError("exported frame count differs from metadata parser frame count")
            rows.append({
                "source_file": source_file,
                "source_module_sha256": source_module_hashes[source_file],
                "resource_path": item["resource_path"],
                "source_payload_size": actual_size,
                "source_payload_sha256": actual_hash,
                "raw_payload_file": payload_relative,
                "decode": parsed,
                "frame_exports": frame_exports,
            })
            if parsed.get("status") != "decoded":
                decode_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "status": parsed.get("status")})
        except Exception as error:
            detail = f"{type(error).__name__}: {error}"
            decode_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": detail})
            rows.append({
                "source_file": source_file,
                "source_module_sha256": source_module_hashes[source_file],
                "resource_path": item["resource_path"],
                "source_payload_size": actual_size,
                "source_payload_sha256": actual_hash,
                "raw_payload_file": payload_relative,
                "decode": {"status": "decode_error", "error": detail},
                "frame_exports": [],
            })

    formats = collections.Counter(row.get("decode", {}).get("format", "unknown") for row in rows)
    summary = {
        "schema": "pe-resource-image-decode-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(dump_root),
        "resource_types": sorted(requested_types),
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(source_module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_error_count": len(payload_errors),
        "raster_decode_error_count": len(decode_errors),
        "decoded_resource_count": sum(row.get("decode", {}).get("status") == "decoded" for row in rows),
        "format_counts": dict(sorted(formats.items())),
        "export_root": str(export_root) if export_root else None,
        "exported_frame_count": sum(len(row.get("frame_exports", [])) for row in rows),
        "exported_png_readback_mismatch_count": sum(
            not frame.get("readback_match", False) for row in rows for frame in row.get("frame_exports", [])
        ),
        "scope": "The toolkit raster decoder was applied directly to raw PE resource payloads regardless of file extension. Successful pixel decoding and metadata extraction do not establish the resource's UI role, original display mapping, or Rust application equivalence.",
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "decode_errors": decode_errors,
        "resources": rows,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("xb") as stream:
        stream.write((json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    console = {key: value for key, value in summary.items() if key not in {"resources", "source_module_errors", "payload_integrity_errors", "decode_errors"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or decode_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
