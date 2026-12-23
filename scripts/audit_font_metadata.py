#!/usr/bin/env python3
"""Extract static metadata and Unicode coverage from real OpenType fonts."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SUPPORTED_EXTENSIONS = {".woff2", ".woff", ".ttf", ".otf"}
NAME_IDS = {
    0: "copyright",
    1: "family",
    2: "subfamily",
    3: "unique_id",
    4: "full_name",
    5: "version",
    6: "postscript_name",
    16: "typographic_family",
    17: "typographic_subfamily",
    18: "compatible_full_name",
    21: "wws_family",
    22: "wws_subfamily",
}
COLOR_TABLE_TAGS = {"COLR", "CPAL", "SVG ", "sbix", "CBDT", "CBLC"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def codepoint_ranges(codepoints: list[int]) -> list[list[int]]:
    if not codepoints:
        return []
    ranges: list[list[int]] = []
    start = previous = codepoints[0]
    for value in codepoints[1:]:
        if value == previous + 1:
            previous = value
            continue
        ranges.append([start, previous])
        start = previous = value
    ranges.append([start, previous])
    return ranges


def parse_font(path: Path) -> dict[str, Any]:
    from fontTools.ttLib import TTFont

    font = TTFont(path, lazy=False, recalcBBoxes=False, recalcTimestamp=False)
    try:
        tables = sorted(tag for tag in font.keys() if tag != "GlyphOrder")
        names: dict[str, list[str]] = {}
        name_table = font.get("name")
        if name_table is not None:
            for record in name_table.names:
                key = NAME_IDS.get(record.nameID)
                if key is None:
                    continue
                try:
                    value = record.toUnicode()
                except (UnicodeDecodeError, LookupError):
                    value = f"RAW_HEX:{record.string.hex()}"
                if value and value not in names.setdefault(key, []):
                    names[key].append(value)

        cmap = font.getBestCmap() or {}
        codepoints = sorted(cmap)
        os2 = font.get("OS/2")
        head = font.get("head")
        hhea = font.get("hhea")
        maxp = font.get("maxp")
        post = font.get("post")
        fvar = font.get("fvar")
        axes = []
        if fvar is not None:
            for axis in fvar.axes:
                axis_names = []
                if name_table is not None:
                    for record in name_table.names:
                        if record.nameID != axis.axisNameID:
                            continue
                        try:
                            value = record.toUnicode()
                        except (UnicodeDecodeError, LookupError):
                            value = f"RAW_HEX:{record.string.hex()}"
                        if value and value not in axis_names:
                            axis_names.append(value)
                axes.append({
                    "tag": axis.axisTag,
                    "min": axis.minValue,
                    "default": axis.defaultValue,
                    "max": axis.maxValue,
                    "name": axis_names,
                })

        return {
            "status": "parsed",
            "source_relative_path": path.name,
            "font_flavor": font.flavor,
            "sfnt_version": font.sfntVersion,
            "table_tags": tables,
            "names": names,
            "glyph_count": maxp.numGlyphs if maxp is not None else None,
            "unicode_character_count": len(codepoints),
            "unicode_codepoint_ranges": codepoint_ranges(codepoints),
            "units_per_em": head.unitsPerEm if head is not None else None,
            "weight_class": os2.usWeightClass if os2 is not None else None,
            "width_class": os2.usWidthClass if os2 is not None else None,
            "fs_selection": os2.fsSelection if os2 is not None else None,
            "typographic_ascender": os2.sTypoAscender if os2 is not None else None,
            "typographic_descender": os2.sTypoDescender if os2 is not None else None,
            "line_gap": os2.sTypoLineGap if os2 is not None else None,
            "hhea_ascender": hhea.ascent if hhea is not None else None,
            "hhea_descender": hhea.descent if hhea is not None else None,
            "fixed_pitch": bool(post.isFixedPitch) if post is not None else None,
            "variation_axes": axes,
            "color_or_svg_glyph_tables": sorted(COLOR_TABLE_TAGS.intersection(tables)),
            "outline_tables": [tag for tag in ("glyf", "CFF ", "CFF2") if tag in tables],
        }
    finally:
        font.close()


def audit(source: Path, extensions: set[str]) -> dict[str, Any]:
    from fontTools.ttLib import TTFont  # Fail before scanning if the dependency is absent.

    del TTFont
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
            parsed = parse_font(path)
            rows.append({**base, **parsed, "source_relative_path": relative})
        except Exception as error:
            errors.append({"source_relative_path": relative, "error": f"{type(error).__name__}: {error}"})
            rows.append({**base, "status": "parse_error", "error": f"{type(error).__name__}: {error}"})

    by_extension = Counter(Path(row["source_relative_path"]).suffix.casefold() for row in rows)
    return {
        "schema": "desktop-app-toolkit.font-metadata.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source),
        "extensions": sorted(extensions),
        "font_files_scanned": len(rows),
        "font_files_parsed": sum(row.get("status") == "parsed" for row in rows),
        "font_files_failed": len(errors),
        "by_extension": dict(sorted(by_extension.items())),
        "errors": errors,
        "scope_note": "This records OpenType metadata, table tags and cmap Unicode coverage. It does not export or validate every glyph outline, shaping behavior, hinting, rasterization, font fallback, or application rendering equivalence.",
        "files": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source/install tree")
    parser.add_argument("--extensions", nargs="+", default=sorted(SUPPORTED_EXTENSIONS), help="Font suffixes; supported by fontTools: .woff2 .woff .ttf .otf")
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
        scope = report["scope_note"]
        record_root = out.parent / f"{out.stem}_font_records"
        record_root.mkdir(parents=False, exist_ok=False)
        records = []
        for row in report["files"]:
            relative = Path(row["source_relative_path"])
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError(f"unsafe font source path: {row['source_relative_path']}")
            record_path = record_root / relative.with_suffix(relative.suffix + ".font.json")
            record_path.parent.mkdir(parents=True, exist_ok=True)
            record_bytes = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            with record_path.open("xb") as stream:
                stream.write(record_bytes)
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"],
                            "status": "complete" if row.get("status") == "parsed" else "partial",
                            "scope": scope,
                            "outputs": [{"path": record_path.relative_to(record_root).as_posix(),
                                         "size_bytes": record_path.stat().st_size,
                                         "sha256": sha256_file(record_path)}]})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"font-metadata-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "font-metadata-parser", "source_root": str(source),
                     "output_root": str(record_root), "supporting_root": str(out.parent),
                     "supporting_files": [{"path": out.name, "size_bytes": out.stat().st_size,
                                           "sha256": sha256_file(out)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({key: report[key] for key in ("font_files_scanned", "font_files_parsed", "font_files_failed", "by_extension")}, ensure_ascii=False, indent=2))
    return 0 if report["font_files_failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
