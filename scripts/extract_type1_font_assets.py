#!/usr/bin/env python3
"""Preserve and structurally index real PFB, PFM, and AFM Type 1 font assets."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class FontAssetError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def decode_ascii(raw: bytes) -> str | None:
    try:
        return raw.decode("ascii", errors="strict")
    except UnicodeDecodeError:
        return None


def parse_pfb(raw: bytes) -> dict[str, Any]:
    segments: list[dict[str, Any]] = []
    index = 0
    text_chunks: list[bytes] = []
    saw_eof = False
    while index < len(raw):
        marker_offset = index
        if index + 2 > len(raw) or raw[index] != 0x80:
            raise FontAssetError(f"PFB segment marker missing at byte offset {index}")
        segment_type = raw[index + 1]
        index += 2
        if segment_type == 3:
            segments.append({"index": len(segments), "type": "eof", "type_code": 3,
                             "offset": marker_offset, "payload_offset": index, "length": 0,
                             "payload_sha256": sha256(b"")})
            saw_eof = True
            break
        if segment_type not in (1, 2):
            raise FontAssetError(f"unsupported PFB segment type {segment_type} at byte offset {marker_offset}")
        if index + 4 > len(raw):
            raise FontAssetError(f"truncated PFB segment length at byte offset {index}")
        length = int.from_bytes(raw[index:index + 4], "little")
        index += 4
        payload_offset = index
        end = index + length
        if end > len(raw):
            raise FontAssetError(f"PFB segment at byte offset {marker_offset} exceeds source bounds")
        payload = raw[index:end]
        segments.append({"index": len(segments), "type": "ascii" if segment_type == 1 else "binary",
                         "type_code": segment_type, "offset": marker_offset,
                         "payload_offset": payload_offset, "length": length,
                         "payload_sha256": sha256(payload), "payload_base64": b64(payload)})
        if segment_type == 1:
            text_chunks.append(payload)
        index = end
    if not saw_eof:
        raise FontAssetError("PFB has no EOF segment")
    if index != len(raw):
        raise FontAssetError(f"trailing bytes after PFB EOF segment: {len(raw) - index}")
    text = b"".join(text_chunks)
    font_names = {}
    for key in (b"FontName", b"FullName", b"FamilyName", b"Weight", b"version"):
        match = re.search(rb"(?m)^/" + key + rb"\s+([^\s]+)", text)
        if match:
            font_names[key.decode("ascii")] = decode_ascii(match.group(1))
    return {"format": "pfb_segmented_type1_font", "segment_count": len(segments),
            "segment_type_counts": dict(sorted(Counter(item["type"] for item in segments).items())),
            "segments": segments, "postscript_name_tokens": font_names,
            "limitations": ["Records PFB framing and ASCII name tokens only; does not decrypt or interpret Type 1 outlines, charstrings, subroutines, or hinting."]}


def parse_pfm(raw: bytes) -> dict[str, Any]:
    # Windows PFMHEADER occupies 117 bytes; the fixed PFMEXTENSION begins there.
    if len(raw) < 147:
        raise FontAssetError("PFM is shorter than the 117-byte header plus 30-byte extension")
    version, declared_size = struct.unpack_from("<HH", raw, 0)
    if version != 0x0100:
        raise FontAssetError(f"unsupported PFM version 0x{version:04x}")
    if declared_size != len(raw):
        raise FontAssetError(f"PFM declared size {declared_size} differs from source size {len(raw)}")
    copyright_raw = raw[6:66]
    fields = {
        "type": struct.unpack_from("<H", raw, 66)[0], "points": struct.unpack_from("<H", raw, 68)[0],
        "vertical_resolution": struct.unpack_from("<H", raw, 70)[0], "horizontal_resolution": struct.unpack_from("<H", raw, 72)[0],
        "ascent": struct.unpack_from("<H", raw, 74)[0], "internal_leading": struct.unpack_from("<H", raw, 76)[0],
        "external_leading": struct.unpack_from("<H", raw, 78)[0], "italic": raw[80], "underline": raw[81],
        "strikeout": raw[82], "weight": struct.unpack_from("<H", raw, 83)[0], "charset": raw[85],
        "pixel_width": struct.unpack_from("<H", raw, 86)[0], "pixel_height": struct.unpack_from("<H", raw, 88)[0],
        "pitch_and_family": raw[90], "average_width": struct.unpack_from("<H", raw, 91)[0],
        "maximum_width": struct.unpack_from("<H", raw, 93)[0], "first_character": raw[95],
        "last_character": raw[96], "default_character": raw[97], "break_character": raw[98],
        "width_bytes": struct.unpack_from("<H", raw, 99)[0],
        "device_offset": struct.unpack_from("<I", raw, 101)[0], "face_offset": struct.unpack_from("<I", raw, 105)[0],
        "bits_pointer": struct.unpack_from("<I", raw, 109)[0], "bits_offset": struct.unpack_from("<I", raw, 113)[0],
    }
    ext_size = struct.unpack_from("<H", raw, 117)[0]
    if ext_size < 30 or 117 + ext_size > len(raw):
        raise FontAssetError(f"invalid PFM extension size {ext_size}")
    extension_names = ("extended_metrics_offset", "extent_table_offset", "origin_table_offset",
                       "pair_kern_table_offset", "track_kern_table_offset", "driver_info_offset", "reserved")
    extension = {name: value for name, value in zip(extension_names, struct.unpack_from("<7I", raw, 119))}
    if extension["reserved"] != 0:
        raise FontAssetError("PFM extension reserved field is nonzero")

    def c_string(offset: int, name: str) -> dict[str, Any] | None:
        if offset == 0:
            return None
        if offset >= len(raw):
            raise FontAssetError(f"PFM {name} offset {offset} is out of bounds")
        end = raw.find(b"\0", offset)
        if end < 0:
            raise FontAssetError(f"PFM {name} string at {offset} is not NUL-terminated")
        value = raw[offset:end]
        return {"offset": offset, "raw_base64": b64(value), "ascii": decode_ascii(value)}

    face = c_string(fields["face_offset"], "face")
    device = c_string(fields["device_offset"], "device")
    driver = c_string(extension["driver_info_offset"], "driver_info")
    first, last = fields["first_character"], fields["last_character"]
    if last < first:
        raise FontAssetError("PFM last-character value precedes first-character value")
    extent_offset = extension["extent_table_offset"]
    extent_count = last - first + 1
    extents = None
    if extent_offset:
        end = extent_offset + extent_count * 2
        if end > len(raw):
            raise FontAssetError("PFM extent table exceeds source bounds")
        extents = list(struct.unpack_from("<" + "H" * extent_count, raw, extent_offset))
    kern_offset = extension["pair_kern_table_offset"]
    kern_pairs = None
    if kern_offset:
        # The pair count is recorded in EXTTEXTMETRIC at byte 48 of its structure.
        metrics_offset = extension["extended_metrics_offset"]
        if not metrics_offset or metrics_offset + 52 > len(raw):
            raise FontAssetError("PFM kerning table has no bounded EXTTEXTMETRIC count")
        kern_count = struct.unpack_from("<H", raw, metrics_offset + 48)[0]
        kern_end = kern_offset + kern_count * 4
        if kern_end > len(raw):
            raise FontAssetError("PFM pair-kerning table exceeds source bounds")
        kern_pairs = [{"left_code": raw[kern_offset + i * 4], "right_code": raw[kern_offset + i * 4 + 1],
                       "amount": struct.unpack_from("<h", raw, kern_offset + i * 4 + 2)[0]}
                      for i in range(kern_count)]
    return {"format": "pfm_windows_type1_metrics", "version": version, "declared_size": declared_size,
            "copyright_raw_base64": b64(copyright_raw), "copyright_ascii": decode_ascii(copyright_raw.rstrip(b"\0")),
            "header": fields, "extension_size": ext_size, "extension": extension,
            "device_name": device, "windows_face_name": face, "postscript_name": driver,
            "extent_character_range": [first, last], "extent_count": extent_count, "extents_1000_em": extents,
            "pair_kerning_count": len(kern_pairs) if kern_pairs is not None else None,
            "pair_kerning": kern_pairs,
            "limitations": ["Indices only fields documented by the Windows PFM layout and Adobe PostScript PFM profile; unparsed blocks remain present in the exact source copy.",
                            "Does not implement font installation, metric scaling, character mapping, shaping, or rendering."]}


def parse_afm(raw: bytes) -> dict[str, Any]:
    terminal_sub = raw.endswith(b"\x1a")
    content = raw[:-1] if terminal_sub else raw
    lines = content.splitlines()
    if not lines or not lines[0].strip().startswith(b"StartFontMetrics "):
        raise FontAssetError("AFM does not begin with StartFontMetrics")
    attrs: list[dict[str, Any]] = []
    char_rows: list[dict[str, Any]] = []
    in_char_metrics = False
    declared_chars: int | None = None
    for line_no, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith(b"StartCharMetrics "):
            if in_char_metrics:
                raise FontAssetError(f"nested StartCharMetrics at line {line_no}")
            declared_chars = int(stripped.split(None, 1)[1])
            in_char_metrics = True
            continue
        if stripped == b"EndCharMetrics":
            if not in_char_metrics:
                raise FontAssetError(f"EndCharMetrics without section at line {line_no}")
            in_char_metrics = False
            continue
        if in_char_metrics:
            fields = [part.strip() for part in stripped.split(b";") if part.strip()]
            item: dict[str, Any] = {"line": line_no, "raw_base64": b64(line), "fields": []}
            for field in fields:
                key, _, value = field.partition(b" ")
                item["fields"].append({"key_ascii": decode_ascii(key), "value_ascii": decode_ascii(value)})
            char_rows.append(item)
        elif stripped:
            key, _, value = stripped.partition(b" ")
            attrs.append({"line": line_no, "key_ascii": decode_ascii(key),
                          "value_ascii": decode_ascii(value), "raw_base64": b64(line)})
    if in_char_metrics or declared_chars is None:
        raise FontAssetError("AFM character metrics section is incomplete or absent")
    if declared_chars != len(char_rows):
        raise FontAssetError(f"AFM declares {declared_chars} character rows but contains {len(char_rows)}")
    if not any(line.strip() == b"EndFontMetrics" for line in lines):
        raise FontAssetError("AFM has no EndFontMetrics record")
    return {"format": "afm_type1_text_metrics", "line_count": len(lines), "attribute_count": len(attrs),
            "declared_character_metric_count": declared_chars, "character_metric_count": len(char_rows),
            "terminal_sub_byte_present": terminal_sub, "attributes": attrs, "character_metrics": char_rows,
            "limitations": ["Preserves AFM field text and line provenance; does not interpret composite glyphs, kerning semantics, character encoding, or rendering."]}


def parse(path: Path, raw: bytes) -> dict[str, Any]:
    ext = path.suffix.lower()
    if ext == ".pfb":
        body = parse_pfb(raw)
    elif ext == ".pfm":
        body = parse_pfm(raw)
    elif ext == ".afm":
        body = parse_afm(raw)
    else:
        raise FontAssetError(f"unsupported Type 1 font asset extension {ext!r}")
    return {"schema": "type1-font-assets-v1", "source_size_bytes": len(raw),
            "source_sha256": sha256(raw), **body}


def write_new(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir, manifest_path = out_dir.resolve(), manifest_path.resolve()
    if not source.is_dir():
        raise FontAssetError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise FontAssetError("--out-dir and --manifest must be new paths")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise FontAssetError("output paths must be outside the source tree")
    extensions = {".pfb", ".pfm", ".afm"}
    candidates = sorted((p for p in source.rglob("*") if p.is_file() and p.suffix.lower() in extensions),
                        key=lambda p: p.relative_to(source).as_posix().casefold())
    if not candidates:
        raise FontAssetError("no .pfb/.pfm/.afm files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files, errors = [], []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = parse(path, raw)
            index["source_relative_path"] = relative.as_posix()
            index_raw = (json.dumps(index, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            base = out_dir / relative
            source_out = base.with_suffix(base.suffix + ".source")
            index_out = base.with_suffix(base.suffix + ".records.json")
            write_new(source_out, raw)
            write_new(index_out, index_raw)
            if source_out.read_bytes() != raw or sha256(source_out.read_bytes()) != sha256(raw):
                raise FontAssetError("byte-exact source copy readback mismatch")
            if json.loads(index_out.read_text(encoding="utf-8")) != index:
                raise FontAssetError("JSON index readback mismatch")
            counts = {key: index[key] for key in ("segment_count", "extent_count", "pair_kerning_count", "character_metric_count") if key in index}
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "format": index["format"], "format_counts": counts,
                          "index_sha256": sha256(index_raw),
                          "outputs": [{"path": str(source_out), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_out), "kind": "type1_font_index", "sha256": sha256(index_raw)}]})
        except Exception as exc:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(exc).__name__}: {exc}"})
    manifest = {"schema": "type1-font-asset-extraction-manifest-v1",
                "generated_at_utc": datetime.now(timezone.utc).isoformat(), "source_root": str(source),
                "output_root": str(out_dir), "candidate_count": len(candidates), "parsed_count": len(files),
                "output_file_count": len(files) * 2,
                "format_counts": dict(sorted(Counter(item["format"] for item in files).items())),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_raw = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_raw)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise FontAssetError("manifest readback mismatch")
    return manifest


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", required=True, type=Path)
    cli.add_argument("--out-dir", required=True, type=Path)
    cli.add_argument("--manifest", required=True, type=Path)
    args = cli.parse_args()
    manifest = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: manifest[key] for key in ("candidate_count", "parsed_count", "output_file_count", "format_counts", "error_count")}))
    return 0 if manifest["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
