#!/usr/bin/env python3
"""Batch-parse all AutoCAD Color Book (.acb) files into structured JSON with route-run evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "cad-format-parser"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_acb_xml(raw: bytes) -> dict[str, Any]:
    root = ET.fromstring(raw)
    book_name = (root.findtext("bookName") or "").strip()
    major = (root.findtext("majorVersion") or "").strip()
    minor = (root.findtext("minorVersion") or "").strip()
    pages: list[dict[str, Any]] = []
    total_colors = 0
    for page in root.findall(".//colorPage"):
        page_rgb = page.find("pageColor/RGB8")
        page_color = None
        if page_rgb is not None:
            page_color = {
                "red": page_rgb.findtext("red"),
                "green": page_rgb.findtext("green"),
                "blue": page_rgb.findtext("blue"),
            }
        entries = []
        for entry in page.findall("colorEntry"):
            cname = (entry.findtext("colorName") or "").strip()
            rgb_el = entry.find("RGB8")
            rgb = None
            if rgb_el is not None:
                rgb = {
                    "red": rgb_el.findtext("red"),
                    "green": rgb_el.findtext("green"),
                    "blue": rgb_el.findtext("blue"),
                }
            entries.append({"color_name": cname, "rgb8": rgb})
            total_colors += 1
        pages.append({"page_color": page_color, "entry_count": len(entries), "entries": entries})
    return {
        "book_name": book_name,
        "major_version": major,
        "minor_version": minor,
        "page_count": len(pages),
        "color_count": total_colors,
        "pages": pages,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--run-id", default="autocad-acb-colorbooks-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    cov = json.loads(args.coverage_report.resolve(strict=True).read_text(encoding="utf-8-sig"))
    source_root = Path(cov["source_root"]).resolve(strict=True)
    out_root = args.output_root.resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    targets = [
        r for r in cov.get("files", [])
        if str(r.get("extension", "")).lower() == ".acb" and ROUTE_ID in r.get("available_routes", [])
    ]
    records = []
    for row in targets:
        rel = PurePosixPath(row["relative_path"])
        src = source_root.joinpath(*rel.parts).resolve(strict=True)
        raw = src.read_bytes()
        src_sha = sha256_bytes(raw)
        parsed = parse_acb_xml(raw)
        out_file = out_root / (rel.as_posix() + ".json")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_bytes = (json.dumps({"source_relative_path": rel.as_posix(), "source_sha256": src_sha, **parsed}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        out_file.write_bytes(out_bytes)
        records.append({
            "source_relative_path": rel.as_posix(),
            "source_size_bytes": len(raw),
            "source_sha256": src_sha,
            "status": "complete",
            "scope": f"Parsed complete ACB color book '{parsed['book_name']}' ({parsed['page_count']} pages, {parsed['color_count']} color entries).",
            "outputs": [{
                "path": out_file.relative_to(out_root).as_posix(),
                "size_bytes": len(out_bytes),
                "sha256": sha256_bytes(out_bytes),
            }],
        })

    script_path = Path(__file__).resolve()
    manifest = {
        "schema": RUN_SCHEMA,
        "run_id": args.run_id,
        "route_id": ROUTE_ID,
        "source_root": str(source_root),
        "output_root": str(out_root),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "tools": [{"path": str(script_path), "sha256": sha256_file(script_path)}],
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"acb_files_parsed": len(records), "manifest": str(mpath)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
