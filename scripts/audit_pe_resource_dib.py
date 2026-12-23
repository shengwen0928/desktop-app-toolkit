#!/usr/bin/env python3
"""Decode real PE RT_BITMAP DIB payloads and export provenance-linked PNG frames."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
from pathlib import Path, PurePosixPath
from urllib.parse import quote


class DibDecodeError(ValueError):
    pass


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def dib_to_bmp(raw: bytes) -> dict:
    if len(raw) < 40:
        raise DibDecodeError("DIB payload is shorter than a BITMAPINFOHEADER")
    (header_size, width, height, planes, bit_count, compression, image_size,
     x_pixels_per_meter, y_pixels_per_meter, colors_used, colors_important) = struct.unpack_from("<IiiHHIIiiII", raw)
    if header_size != 40:
        raise DibDecodeError(f"unsupported DIB header size {header_size}; expected BITMAPINFOHEADER size 40")
    if width <= 0 or height == 0 or abs(height) > 32768 or width > 32768:
        raise DibDecodeError(f"invalid or unsupported DIB dimensions {width}x{height}")
    if width * abs(height) > 100_000_000:
        raise DibDecodeError("DIB pixel count exceeds the 100-million-pixel safety bound")
    if planes != 1:
        raise DibDecodeError(f"DIB plane count is {planes}, expected 1")
    if bit_count not in {1, 4, 8, 16, 24, 32}:
        raise DibDecodeError(f"unsupported DIB bit depth {bit_count}")
    if compression not in {0, 1, 2, 3, 6}:
        raise DibDecodeError(f"unsupported DIB compression code {compression}")
    if compression == 1 and bit_count != 8 or compression == 2 and bit_count != 4:
        raise DibDecodeError("RLE compression does not match the DIB bit depth")
    if compression in {1, 2} and height < 0:
        raise DibDecodeError("top-down DIB cannot use RLE compression")
    mask_bytes = 16 if compression == 6 else 12 if compression == 3 else 0
    palette_count = colors_used or (1 << bit_count if bit_count <= 8 else 0)
    palette_bytes = palette_count * 4
    pixel_offset = 14 + header_size + mask_bytes + palette_bytes
    if pixel_offset > 14 + len(raw):
        raise DibDecodeError("declared masks and palette extend beyond the DIB payload")
    dib_pixel_offset = pixel_offset - 14
    if compression in {0, 3, 6}:
        minimum_image_size = ((width * bit_count + 31) // 32) * 4 * abs(height)
        if len(raw) < dib_pixel_offset + minimum_image_size:
            raise DibDecodeError("uncompressed DIB pixel rows extend beyond the payload")
        if image_size and image_size > len(raw) - dib_pixel_offset:
            raise DibDecodeError("declared DIB image size extends beyond the payload")
    elif image_size and image_size > len(raw) - dib_pixel_offset:
        raise DibDecodeError("declared compressed DIB image size extends beyond the payload")

    file_size = 14 + len(raw)
    bmp_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, pixel_offset)
    bmp = bmp_header + raw
    return {
        "bmp_bytes": bmp,
        "dib_header_size": header_size,
        "width": width,
        "height": height,
        "planes": planes,
        "bits_per_pixel": bit_count,
        "compression_code": compression,
        "declared_image_size": image_size,
        "colors_used": colors_used,
        "colors_important": colors_important,
        "x_pixels_per_meter": x_pixels_per_meter,
        "y_pixels_per_meter": y_pixels_per_meter,
        "palette_entries": palette_count,
        "bitfield_mask_bytes": mask_bytes,
        "bmp_pixel_offset": pixel_offset,
        "dib_bytes_after_header": len(raw) - header_size,
    }


def output_relative_path(source_file: str, resource_path: list[str], frame_index: int) -> Path:
    components = [quote(part, safe="") for part in PurePosixPath(source_file).parts]
    components.extend(quote(part, safe="") for part in resource_path)
    components[-1] += f".frame-{frame_index:04d}.png"
    return Path(*components)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Full pe-resource-payload-coverage-v1 report")
    parser.add_argument("--out-dir", type=Path, required=True, help="Write decoded PNG assets into a new directory")
    parser.add_argument("--manifest", type=Path, required=True, help="Write a new provenance and decode report")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a pe-resource-payload-coverage-v1 report")
    source_root = Path(coverage.get("source_root") or "").resolve()
    dump_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    if not source_root.is_dir() or not dump_root.is_dir():
        parser.error("coverage report must point to existing source and raw payload directories")
    if coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage report contains raw payload dump validation errors")

    selected = [item for item in coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
                if item.get("resource_path") and item["resource_path"][0] == "#2"]
    if not selected:
        parser.error("coverage report contains no #2 RT_BITMAP payloads")
    out_dir = args.out_dir.resolve(strict=False)
    manifest_path = args.manifest.resolve(strict=False)
    protected = (source_root, dump_root)
    for target in (out_dir, manifest_path):
        if target.exists() or any(target.is_relative_to(root) or root.is_relative_to(target) for root in protected):
            parser.error("output paths must be new and outside both source and raw payload trees")
    if manifest_path == out_dir or out_dir in manifest_path.parents or manifest_path in out_dir.parents:
        parser.error("manifest and PNG output directory must not overlap")
    out_dir.mkdir(parents=True, exist_ok=False)

    source_module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    decode_errors: list[dict] = []
    rows: list[dict] = []
    image_count = 0
    for item in sorted(selected, key=lambda row: (row["source_file"].casefold(), row["resource_path"])):
        source_file = item["source_file"]
        source_module = (source_root / Path(source_file)).resolve()
        if not source_module.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source module path escapes source root"})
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

        resource_path = item["resource_path"]
        payload_relative = item.get("dumped_file")
        if not payload_relative:
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": "coverage report has no raw payload path"})
            continue
        payload_path = (dump_root / Path(payload_relative)).resolve()
        if not payload_path.is_relative_to(dump_root):
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": "payload path escapes raw dump root"})
            continue
        try:
            source_bytes = payload_path.read_bytes()
            source_hash = sha256_bytes(source_bytes)
            if len(source_bytes) != item.get("size") or source_hash != item.get("sha256"):
                raise ValueError("raw payload size or SHA-256 differs from PE resource leaf")
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": resource_path,
                                   "error": f"{type(error).__name__}: {error}"})
            continue

        row = {"source_file": source_file, "source_module_sha256": source_module_hashes[source_file],
               "resource_path": resource_path, "source_payload_size": len(source_bytes),
               "source_payload_sha256": source_hash, "raw_payload_file": payload_relative}
        try:
            parsed = dib_to_bmp(source_bytes)
            from PIL import Image

            frame_records = []
            with Image.open(io.BytesIO(parsed.pop("bmp_bytes"))) as image:
                frame_count = getattr(image, "n_frames", 1)
                for frame_index in range(frame_count):
                    image.seek(frame_index)
                    image.load()
                    output_path = (out_dir / output_relative_path(source_file, resource_path, frame_index)).resolve()
                    if not output_path.is_relative_to(out_dir):
                        raise DibDecodeError("derived PNG path escapes output directory")
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    with output_path.open("xb") as stream:
                        image.save(stream, format="PNG", optimize=False)
                    output_hash = sha256_file(output_path)
                    image_count += 1
                    frame_records.append({"index": frame_index, "path": output_path.relative_to(out_dir).as_posix(),
                                          "size_bytes": output_path.stat().st_size, "sha256": output_hash,
                                          "width": image.width, "height": image.height, "mode": image.mode,
                                          "has_alpha": "A" in image.getbands() or "transparency" in image.info})
            row["decode"] = {"status": "decoded", "format": "PE_DIB_TO_PNG", **parsed,
                              "frame_count": len(frame_records), "frames": frame_records}
        except Exception as error:
            detail = f"{type(error).__name__}: {error}"
            decode_errors.append({"source_file": source_file, "resource_path": resource_path, "error": detail})
            row["decode"] = {"status": "decode_error", "error": detail}
        rows.append(row)

    report = {
        "schema": "pe-resource-dib-decode-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(dump_root),
        "decoded_png_root": str(out_dir),
        "resource_type": "#2",
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(source_module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_error_count": len(payload_errors),
        "decode_error_count": len(decode_errors),
        "decoded_resource_count": sum(row.get("decode", {}).get("status") == "decoded" for row in rows),
        "decoded_png_frame_count": image_count,
        "scope": "Real PE RT_BITMAP leaves are interpreted as BITMAPINFOHEADER DIB payloads, wrapped as BMP bytes only in memory, decoded to PNG, and linked to the exact source module/resource/payload hashes. Pixel decoding does not establish original UI placement, role, or Rust application equivalence.",
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "decode_errors": decode_errors,
        "resources": rows,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({key: value for key, value in report.items() if key not in {
        "source_module_errors", "payload_integrity_errors", "decode_errors", "resources"}},
        ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or decode_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
