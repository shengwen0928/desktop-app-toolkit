#!/usr/bin/env python3
"""Preserve and index AutoCAD PostScript font maps and embedded prolog sections."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SECTION = re.compile(r"^\*([A-Za-z][A-Za-z0-9]*)\s*$")
MAP_KEY = re.compile(r"^[A-Za-z0-9_.+-]+$")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def index_psf(data: bytes) -> dict[str, Any]:
    text = data.decode("ascii", errors="strict")
    lines = text.splitlines(keepends=True)
    sections: list[dict[str, Any]] = []
    map_entries: list[dict[str, Any]] = []
    offset = 0
    active_section: dict[str, Any] | None = None
    fonts_end_line: int | None = None
    fonts_section_index: int | None = None

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        marker = SECTION.match(line)
        if marker:
            if active_section is not None:
                active_section["end_line_exclusive"] = line_number
                active_section["end_byte_exclusive"] = offset
            name = marker.group(1)
            active_section = {
                "name": name,
                "start_line": line_number,
                "start_byte": offset,
                "end_line_exclusive": None,
                "end_byte_exclusive": None,
            }
            sections.append(active_section)
            if name.casefold() == "fonts":
                fonts_section_index = len(sections) - 1
            elif fonts_section_index is not None and fonts_end_line is None:
                fonts_end_line = line_number
        elif fonts_section_index is not None and fonts_end_line is None:
            stripped = line.strip()
            if stripped and not stripped.startswith(";"):
                fields = stripped.split()
                if len(fields) not in (2, 3):
                    raise ValueError(f"unrecognized active font-map row at line {line_number}: {stripped!r}")
                if not MAP_KEY.fullmatch(fields[0]) or len(fields[1]) > 255 or (len(fields) == 3 and fields[2] != "ISO"):
                    raise ValueError(f"unsupported font-map fields at line {line_number}: {fields!r}")
                map_entries.append({
                    "line_number": line_number,
                    "byte_offset": offset + len(raw_line[:len(raw_line) - len(raw_line.lstrip())].encode("ascii")),
                    "source_row": stripped,
                    "source_key": fields[0],
                    "postscript_font_name": fields[1],
                    "flags": fields[2:] if len(fields) == 3 else [],
                })
        offset += len(raw_line.encode("ascii"))

    if active_section is not None:
        active_section["end_line_exclusive"] = len(lines) + 1
        active_section["end_byte_exclusive"] = len(data)
    if fonts_section_index is None:
        raise ValueError("missing *fonts section")
    if fonts_end_line is None:
        raise ValueError("missing section boundary after *fonts")
    return {
        "format": "AUTOCAD_POSTSCRIPT_FONT_MAP",
        "encoding": "ASCII",
        "source_bytes": len(data),
        "source_lines": len(lines),
        "section_count": len(sections),
        "sections": sections,
        "font_map_section": sections[fonts_section_index]["name"],
        "font_map_start_line": sections[fonts_section_index]["start_line"],
        "font_map_end_line_exclusive": fonts_end_line,
        "active_font_mapping_count": len(map_entries),
        "font_mappings": map_entries,
        "limitations": "Parses active font-map rows and section boundaries; embedded PostScript prolog/program sections remain exact preserved source and are not interpreted or executed.",
    }


def write_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.read_bytes() == data:
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve(strict=False)
    if not source.is_file() or output == source or output.is_relative_to(source.parent):
        parser.error("source must be a file and output must be outside its parent directory")
    data = source.read_bytes()
    if b"PostScript font substitution map" not in data or b"*fonts" not in data:
        parser.error("missing AutoCAD PSF font-map source signatures")
    index = index_psf(data)
    copy_path = output / (source.name + ".source")
    write_exact(copy_path, data)
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_path": str(source), "source_size_bytes": len(data), "source_sha256": sha(data),
        "preserved_source_path": copy_path.name, "preserved_source_sha256": sha(copy_path.read_bytes()),
        **index,
    }
    encoded = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    index_path = output / (source.name + ".index.json")
    write_exact(index_path, encoded)
    if args.run_manifest:
        if args.coverage is None:
            parser.error("--run-manifest requires --coverage")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            parser.error("--coverage must use extraction-route-coverage-v1")
        source_root = Path(coverage["source_root"]).resolve(strict=True)
        try:
            relative = source.relative_to(source_root).as_posix()
        except ValueError:
            parser.error("source must be inside coverage source_root")
        route_id = "autocad-psf-font-map-indexer"
        candidates = [row for row in coverage.get("files", [])
                      if str(row.get("relative_path", "")).casefold() == relative.casefold()
                      and route_id in row.get("available_routes", [])]
        if len(candidates) != 1:
            parser.error("source must uniquely match an AutoCAD PSF coverage candidate")
        row = candidates[0]
        if len(data) != row["size_bytes"] or sha(data).casefold() != str(row["source_sha256"]).casefold():
            raise ValueError("source differs from coverage inventory")
        run_path = args.run_manifest.resolve(strict=False)
        output_root = output.resolve(strict=True)
        if run_path.exists() or run_path.is_relative_to(source_root) or run_path.is_relative_to(output_root):
            parser.error("--run-manifest must be new and outside source/output trees")
        outputs = [{"path": path.name, "size_bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}
                   for path in (copy_path, index_path)]
        completed = datetime.now(timezone.utc)
        tool_path = Path(__file__).resolve(strict=True)
        route = {"schema": "toolkit-extraction-run-v1",
                 "run_id": "autocad-psf-index-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                 "route_id": route_id, "source_root": str(source_root),
                 "output_root": str(output_root),
                 "tools": [{"path": str(tool_path), "sha256": sha(tool_path.read_bytes())}],
                 "records": [{"source_relative_path": row["relative_path"],
                              "source_size_bytes": row["size_bytes"], "source_sha256": row["source_sha256"],
                              "status": "complete",
                              "scope": "Indexes active AutoCAD PSF font-map rows and section boundaries and preserves source bytes; embedded PostScript program semantics are not executed.",
                              "outputs": outputs}], "completed_utc": completed.isoformat()}
        run_path.parent.mkdir(parents=True, exist_ok=True)
        with run_path.open("xb") as stream:
            stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_path.read_text(encoding="utf-8")) != route:
            raise ValueError("route-run manifest readback mismatch")
    print(json.dumps({"source_sha256": report["source_sha256"], "preserved_sha256": report["preserved_source_sha256"], "source_lines": index["source_lines"], "sections": index["section_count"], "font_mappings": index["active_font_mapping_count"], "errors": 0}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
