#!/usr/bin/env python3
"""Decode AutoCAD .mnr (MFC CBitmapIndicies) binary toolbar icon caches into PNG sprites.

Parses the uint32 tail-offset header, decodes the MFC CArchive UTF-16LE
CBitmapIndicies table (mapping toolbar names to small/large sprite-strip
offsets), and exports every icon strip and individual icon frame as lossless
PNG images with exact SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_mfc_cstring(buf: bytes, pos: int) -> tuple[str, int]:
    if pos + 3 <= len(buf) and buf[pos : pos + 3] == b"\xff\xfe\xff":
        pos += 3
        length = buf[pos]
        pos += 1
        if length == 0xFF:
            length = struct.unpack_from("<H", buf, pos)[0]
            pos += 2
        text = buf[pos : pos + length * 2].decode("utf-16-le", errors="replace")
        return text, pos + length * 2
    length = buf[pos]
    pos += 1
    if length == 0xFF:
        length = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
    text = buf[pos : pos + length].decode("latin-1", errors="replace")
    return text, pos + length


def parse_mnr_index(raw: bytes) -> list[dict[str, Any]]:
    if len(raw) < 6:
        return []
    tail_off = struct.unpack_from("<I", raw, 0)[0]
    if tail_off < 4 or tail_off + 2 > len(raw):
        return []
    count = struct.unpack_from("<H", raw, tail_off)[0]
    pos = tail_off + 2
    entries: list[dict[str, Any]] = []
    for _ in range(count):
        if pos >= len(raw):
            break
        name, pos = read_mfc_cstring(raw, pos)
        if pos + 2 > len(raw):
            break
        tag = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        if tag == 0xFFFF:
            # New MFC CRuntimeClass header: schema(u16), name_len(u16), ascii_name
            _schema, cls_len = struct.unpack_from("<HH", raw, pos)
            pos += 4 + cls_len
        elif tag & 0x8000:
            # Existing class tag reference (e.g., 0x8001)
            pass
        else:
            break
        if pos + 8 > len(raw):
            break
        small_off, large_off = struct.unpack_from("<II", raw, pos)
        pos += 8
        entries.append({
            "toolbar_name": name,
            "small_offset": small_off,
            "large_offset": large_off,
        })
    return entries


def export_strip(raw: bytes, offset: int, out_dir: Path, prefix: str) -> dict[str, Any] | None:
    if offset < 4 or offset + 12 > len(raw):
        return None
    count, width, height = struct.unpack_from("<III", raw, offset)
    if count == 0 or width == 0 or height == 0 or width > 512 or height > 512 or count > 2000:
        return None
    pixel_bytes = count * width * height * 4
    start = offset + 12
    if start + pixel_bytes > len(raw):
        return None
    blob = raw[start : start + pixel_bytes]

    # Export combined horizontal strip as RGBA (converting BGRA -> RGBA)
    strip_img = Image.new("RGBA", (width * count, height))
    frame_size = width * height * 4
    for i in range(count):
        frame_raw = blob[i * frame_size : (i + 1) * frame_size]
        icon = Image.frombytes("RGBA", (width, height), frame_raw, "raw", "BGRA")
        strip_img.paste(icon, (i * width, 0))

    out_dir.mkdir(parents=True, exist_ok=True)
    strip_path = out_dir / f"{prefix}_{width}x{height}_x{count}.png"
    strip_img.save(strip_path, format="PNG")
    png_bytes = strip_path.read_bytes()
    return {
        "offset": offset,
        "icon_count": count,
        "width": width,
        "height": height,
        "png_path": strip_path.name,
        "png_size_bytes": len(png_bytes),
        "png_sha256": sha256_bytes(png_bytes),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True, type=Path, help="Directory containing .mnr files")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()

    in_dir = args.input_dir.resolve(strict=True)
    out_root = args.output_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    records = []
    total_strips = 0
    total_icons = 0

    for mnr in sorted(in_dir.rglob("*.mnr")):
        raw = mnr.read_bytes()
        src_sha = sha256_bytes(raw)
        entries = parse_mnr_index(raw)
        mnr_out = out_root / mnr.stem
        decoded_entries = []
        for idx, ent in enumerate(entries):
            safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", ent["toolbar_name"])[:64] or f"tb_{idx:03d}"
            small = export_strip(raw, ent["small_offset"], mnr_out, f"{idx:03d}_{safe}_small")
            large = export_strip(raw, ent["large_offset"], mnr_out, f"{idx:03d}_{safe}_large")
            for s in (small, large):
                if s:
                    total_strips += 1
                    total_icons += s["icon_count"]
            decoded_entries.append({
                "toolbar_name": ent["toolbar_name"],
                "small": small,
                "large": large,
            })
        records.append({
            "source_mnr": mnr.relative_to(in_dir).as_posix(),
            "source_size_bytes": len(raw),
            "source_sha256": src_sha,
            "toolbar_count": len(decoded_entries),
            "toolbars": decoded_entries,
        })

    manifest = {
        "schema": "toolkit-autocad-mnr-icons-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "input_dir": str(in_dir),
        "output_dir": str(out_root),
        "mnr_files_processed": len(records),
        "total_png_strips": total_strips,
        "total_icons_decoded": total_icons,
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "mnr_files_processed": len(records),
        "total_png_strips": total_strips,
        "total_icons_decoded": total_icons,
        "manifest": str(mpath),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
