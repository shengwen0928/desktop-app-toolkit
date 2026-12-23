#!/usr/bin/env python3
"""Decode metadata and frame structure for real raster image assets."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SUPPORTED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".dds", ".hdr"}


def json_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [json_value(item) for item in value]
    if hasattr(value, "numerator") and hasattr(value, "denominator"):
        numerator = int(value.numerator)
        denominator = int(value.denominator)
        return {
            "numerator": numerator,
            "denominator": denominator,
            "value": numerator / denominator if denominator else None,
        }
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return str(value)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


D3DFMT_FLOAT_SPECS: dict[int, tuple[str, str, int, int]] = {
    111: ("D3DFMT_R16F", "e", 1, 2),
    112: ("D3DFMT_G16R16F", "e", 2, 4),
    113: ("D3DFMT_A16B16G16R16F", "e", 4, 8),
    114: ("D3DFMT_R32F", "f", 1, 4),
    115: ("D3DFMT_G32R32F", "f", 2, 8),
    116: ("D3DFMT_A32B32G32R32F", "f", 4, 16),
}


def parse_dds_header(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if len(raw) < 128 or raw[:4] != b"DDS ":
        raise ValueError("truncated or invalid DDS header")
    values = struct.unpack_from("<31I", raw, 4)
    if values[0] != 124 or values[18] != 32:
        raise ValueError("invalid DDS header or pixel-format structure size")
    height, width = values[2], values[3]
    if width == 0 or height == 0:
        raise ValueError("DDS dimensions must be nonzero")
    depth = max(1, values[5])
    mip_count = max(1, values[6])
    pf_flags = values[19]
    fourcc_int = values[20]
    fourcc_bytes = raw[84:88]
    caps2 = values[27]
    is_volume = bool(caps2 & 0x200000) and values[5] > 0
    slice_count = depth if is_volume else 1

    header_size = 128
    dx10_info: dict[str, Any] | None = None
    if (pf_flags & 0x4) and fourcc_bytes == b"DX10" and len(raw) >= 148:
        dx10 = struct.unpack_from("<5I", raw, 128)
        header_size = 148
        dx10_info = {
            "dxgi_format": dx10[0],
            "resource_dimension": dx10[1],
            "misc_flag": dx10[2],
            "array_size": dx10[3],
            "misc_flags2": dx10[4],
        }

    payload = raw[header_size:]
    base: dict[str, Any] = {
        "status": "header_only_payload_format_unsupported",
        "format": "DDS",
        "width": width,
        "height": height,
        "mode": None,
        "frame_count": slice_count,
        "is_animated": False,
        "has_alpha": bool(values[25]),
        "dds_flags": values[1],
        "pitch_or_linear_size": values[4],
        "depth": values[5],
        "mipmap_count": mip_count,
        "pixel_format_flags": pf_flags,
        "pixel_format_code_or_fourcc": fourcc_int,
        "rgb_bit_count": values[21],
        "channel_masks_rgba": list(values[22:26]),
        "caps": values[26],
        "caps2": caps2,
        "is_volume_texture": is_volume,
        "dx10_header": dx10_info,
        "payload_size_bytes": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "frames": [],
    }

    if (pf_flags & 0x4) and fourcc_int in D3DFMT_FLOAT_SPECS:
        fmt_name, elem_code, channels, bpp = D3DFMT_FLOAT_SPECS[fourcc_int]
        expected_bytes = 0
        w_cur, h_cur, d_cur = width, height, slice_count
        level_specs: list[tuple[int, int, int, int]] = []
        for level in range(mip_count):
            lvl_bytes = w_cur * h_cur * d_cur * bpp
            level_specs.append((level, w_cur, h_cur, d_cur))
            expected_bytes += lvl_bytes
            w_cur = max(1, w_cur // 2)
            h_cur = max(1, h_cur // 2)
            d_cur = max(1, d_cur // 2) if is_volume else 1
        if len(payload) == expected_bytes:
            frames: list[dict[str, Any]] = []
            offset = 0
            for level, lw, lh, ld in level_specs:
                slice_bytes = lw * lh * bpp
                for sidx in range(ld):
                    chunk = payload[offset : offset + slice_bytes]
                    offset += slice_bytes
                    floats = struct.unpack(f"<{lw * lh * channels}{elem_code}", chunk)
                    finite = [v for v in floats if v == v and abs(v) != float("inf")]
                    frames.append({
                        "index": len(frames),
                        "mip_level": level,
                        "slice": sidx,
                        "width": lw,
                        "height": lh,
                        "mode": fmt_name,
                        "decoded_bytes_sha256": hashlib.sha256(chunk).hexdigest(),
                        "finite_value_count": len(finite),
                        "min_value": min(finite) if finite else None,
                        "max_value": max(finite) if finite else None,
                    })
            base["status"] = "decoded"
            base["mode"] = fmt_name
            base["has_alpha"] = channels == 4
            base["frame_count"] = len(frames)
            base["frames"] = frames
            base["payload_decode_note"] = f"Decoded complete {fmt_name} IEEE-754 floating-point payload ({len(frames)} slice/mip frames, {len(payload)} bytes)."
            return base

    base["payload_decode_note"] = "Pillow does not decode this DDS pixel format; only the bounded DDS/DX10 header and raw payload hash were parsed."
    return base


def read_exact(stream: Any, count: int, context: str) -> bytes:
    data = stream.read(count)
    if len(data) != count:
        raise ValueError(f"truncated Radiance HDR data while reading {context}")
    return data


def decode_radiance_hdr(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        header_lines: list[str] = []
        header_bytes = 0
        while True:
            raw = stream.readline(8193)
            if not raw:
                raise ValueError("Radiance HDR has no blank line before resolution")
            header_bytes += len(raw)
            if header_bytes > 65536 or len(raw) > 8192:
                raise ValueError("Radiance HDR header exceeds the 64 KiB bound")
            line = raw.decode("ascii", errors="strict").rstrip("\r\n")
            if not line:
                break
            header_lines.append(line)
        if not header_lines or header_lines[0] not in ("#?RADIANCE", "#?RGBE"):
            raise ValueError("invalid Radiance HDR signature")
        format_lines = [line for line in header_lines if line.startswith("FORMAT=")]
        if format_lines != ["FORMAT=32-bit_rle_rgbe"]:
            raise ValueError(f"unsupported Radiance HDR pixel encoding: {format_lines}")
        resolution_line = stream.readline(256)
        if not resolution_line:
            raise ValueError("Radiance HDR resolution line is missing")
        text = resolution_line.decode("ascii", errors="strict").strip()
        tokens = re.findall(r"([+-])([XY])\s+(\d+)", text)
        dimensions = {axis: (sign, int(size)) for sign, axis, size in tokens}
        if set(dimensions) != {"X", "Y"}:
            raise ValueError(f"unrecognized Radiance HDR resolution line: {text!r}")
        width = dimensions["X"][1]
        height = dimensions["Y"][1]
        if not (1 <= width <= 32767 and height > 0):
            raise ValueError(f"Radiance HDR dimensions are outside supported scanline bounds: {width}x{height}")

        pixel_digest = hashlib.sha256()
        for row in range(height):
            marker = read_exact(stream, 4, f"scanline {row} header")
            if marker[0:2] != b"\x02\x02" or marker[2] & 0x80 or ((marker[2] << 8) | marker[3]) != width:
                raise ValueError(f"legacy or invalid Radiance RLE scanline encoding at row {row}")
            channels: list[bytearray] = []
            for channel in range(4):
                values = bytearray()
                while len(values) < width:
                    count = read_exact(stream, 1, f"scanline {row} channel {channel} packet length")[0]
                    remaining = width - len(values)
                    if count == 0:
                        raise ValueError(f"zero-length Radiance RLE packet at row {row}, channel {channel}")
                    if count > 128:
                        run = count - 128
                        if run > remaining:
                            raise ValueError(f"Radiance RLE run exceeds scanline width at row {row}, channel {channel}")
                        sample = read_exact(stream, 1, f"scanline {row} channel {channel} run value")
                        values.extend(sample * run)
                    else:
                        if count > remaining:
                            raise ValueError(f"Radiance literal exceeds scanline width at row {row}, channel {channel}")
                        values.extend(read_exact(stream, count, f"scanline {row} channel {channel} literal"))
                channels.append(values)
            for x in range(width):
                pixel_digest.update(bytes((channels[0][x], channels[1][x], channels[2][x], channels[3][x])))
        trailing_bytes = path.stat().st_size - stream.tell()
        return {
            "status": "decoded",
            "format": "RADIANCE_HDR",
            "width": width,
            "height": height,
            "mode": "RGBE",
            "frame_count": 1,
            "is_animated": False,
            "has_alpha": False,
            "resolution_orientation": {axis: dimensions[axis][0] for axis in ("X", "Y")},
            "encoding": format_lines[0],
            "header_properties": [line for line in header_lines if "=" in line and not line.startswith("FORMAT=")],
            "decoded_rgbe_sha256": pixel_digest.hexdigest(),
            "decoded_scanlines": height,
            "trailing_bytes": trailing_bytes,
            "frames": [{"index": 0, "width": width, "height": height, "mode": "RGBE"}],
        }


def parse_image(path: Path) -> dict[str, Any]:
    if path.suffix.casefold() == ".dds":
        return parse_dds_header(path)
    if path.suffix.casefold() == ".hdr":
        return decode_radiance_hdr(path)
    from PIL import Image

    with Image.open(path) as image:
        file_format = image.format
        image.verify()
    frames: list[dict[str, Any]] = []
    with Image.open(path) as image:
        frame_count = getattr(image, "n_frames", 1)
        for index in range(frame_count):
            image.seek(index)
            image.load()
            info = image.info
            frame: dict[str, Any] = {
                "index": index,
                "width": image.width,
                "height": image.height,
                "mode": image.mode,
            }
            if "duration" in info:
                frame["duration_ms"] = info["duration"]
            if "disposal_method" in info:
                frame["disposal_method"] = info["disposal_method"]
            if "blend_op" in info:
                frame["blend_op"] = info["blend_op"]
            frames.append(frame)
        info = image.info
        exif = image.getexif()
        return {
            "status": "decoded",
            "format": file_format,
            "width": image.width,
            "height": image.height,
            "mode": image.mode,
            "frame_count": frame_count,
            "is_animated": bool(getattr(image, "is_animated", False)),
            "has_alpha": "A" in image.getbands() or "transparency" in info,
            "dpi": json_value(info.get("dpi")),
            "icc_profile_bytes": len(info["icc_profile"]) if isinstance(info.get("icc_profile"), bytes) else None,
            "icc_profile_sha256": hashlib.sha256(info["icc_profile"]).hexdigest() if isinstance(info.get("icc_profile"), bytes) else None,
            "exif_field_ids": sorted(int(key) for key in exif.keys()),
            "frames": frames,
        }


def audit(source: Path, extensions: set[str]) -> dict[str, Any]:
    from PIL import Image  # Fail before scanning if Pillow is unavailable.

    del Image
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in sorted(
        (p for p in source.rglob("*") if p.is_file() and not p.is_symlink() and p.suffix.casefold() in extensions),
        key=lambda p: p.relative_to(source).as_posix().casefold(),
    ):
        relative = path.relative_to(source).as_posix()
        base = {
            "source_relative_path": relative,
            "source_size_bytes": path.stat().st_size,
            "source_sha256": sha256_file(path),
        }
        try:
            rows.append({**base, **parse_image(path)})
        except Exception as error:
            detail = f"{type(error).__name__}: {error}"
            errors.append({"source_relative_path": relative, "error": detail})
            rows.append({**base, "status": "decode_error", "error": detail})
    by_extension = Counter(Path(row["source_relative_path"]).suffix.casefold() for row in rows)
    return {
        "schema": "desktop-app-toolkit.raster-image-metadata.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "extensions": sorted(extensions),
        "image_files_scanned": len(rows),
        "image_files_decoded": sum(row.get("status") == "decoded" for row in rows),
        "image_files_header_only": sum(row.get("status") == "header_only_payload_format_unsupported" for row in rows),
        "image_files_failed": len(errors),
        "by_extension": dict(sorted(by_extension.items())),
        "errors": errors,
        "scope_note": "This decodes raster frames and records image metadata. It does not extract vector/SVG content, establish original UI placement or asset references, or prove application rendering equivalence.",
        "files": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source/install tree")
    parser.add_argument("--extensions", nargs="+", default=sorted(SUPPORTED_EXTENSIONS), help="Pillow-supported raster suffixes")
    parser.add_argument("--out", required=True, type=Path, help="New JSON manifest path outside the source tree")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if not source.is_dir():
        parser.error("--source must be a directory")
    extensions = {value.casefold() if value.startswith(".") else f".{value.casefold()}" for value in args.extensions}
    if not extensions or not extensions.issubset(SUPPORTED_EXTENSIONS):
        parser.error(f"--extensions must be drawn from {sorted(SUPPORTED_EXTENSIONS)}")
    out = args.out.resolve(strict=False)
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if out.is_relative_to(source) or out.exists():
        parser.error("--out must be a new path outside the source tree")
    if run_manifest is not None and (run_manifest.is_relative_to(source) or run_manifest.exists() or run_manifest == out):
        parser.error("--run-manifest must be a distinct new path outside the source tree")
    report = audit(source, extensions)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if run_manifest is not None:
        record_root = out.parent / f"{out.stem}_image_records"
        record_root.mkdir(parents=False, exist_ok=False)
        records = []
        for row in report["files"]:
            relative = Path(row["source_relative_path"])
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError(f"unsafe raster image source path: {row['source_relative_path']}")
            record_path = record_root / relative.with_suffix(relative.suffix + ".image.json")
            record_path.parent.mkdir(parents=True, exist_ok=True)
            record_bytes = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            with record_path.open("xb") as stream:
                stream.write(record_bytes)
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"],
                            "status": "complete" if row.get("status") == "decoded" else "partial",
                            "scope": report["scope_note"],
                            "outputs": [{"path": record_path.relative_to(record_root).as_posix(),
                                         "size_bytes": record_path.stat().st_size,
                                         "sha256": sha256_file(record_path)}]})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"image-metadata-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "image-metadata-parser", "source_root": str(source),
                     "output_root": str(record_root), "supporting_root": str(out.parent),
                     "supporting_files": [{"path": out.name, "size_bytes": out.stat().st_size,
                                           "sha256": sha256_file(out)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({key: report[key] for key in ("image_files_scanned", "image_files_decoded", "image_files_failed", "by_extension")}, ensure_ascii=False, indent=2))
    return 0 if report["image_files_failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
