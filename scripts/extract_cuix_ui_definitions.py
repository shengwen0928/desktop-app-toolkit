#!/usr/bin/env python3
"""Extract and structurally index AutoCAD/Autodesk CUIX UI archive definitions.

Unpacks every member of one or more `.cuix` (ZIP-based) UI archives with full
SHA-256 provenance, parses every XML/CUI customization file to index Ribbon
tabs/panels/rows, pop menus, toolbars, macros, workspaces, and shortcut keys,
and emits a standard `toolkit-extraction-run-v1` route-run manifest for
`cuix-ui-parser`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

RUN_SCHEMA = "toolkit-extraction-run-v1"
ROUTE_ID = "cuix-ui-parser"


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_member_rel(name: str) -> PurePosixPath:
    normalized = name.replace("\\", "/").lstrip("/")
    rel = PurePosixPath(normalized)
    if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
        raise ValueError(f"unsafe zip member path: {name!r}")
    return rel


def local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def summarize_cui_xml(xml_bytes: bytes) -> dict[str, Any]:
    root = ET.fromstring(xml_bytes)
    tag_counts: dict[str, int] = {}
    ribbon_tabs: list[dict[str, Any]] = []
    ribbon_panels: list[dict[str, Any]] = []
    macros: list[dict[str, Any]] = []
    pop_menus: list[dict[str, Any]] = []
    toolbars: list[dict[str, Any]] = []
    workspaces: list[dict[str, Any]] = []

    for elem in root.iter():
        t = local_tag(elem.tag)
        tag_counts[t] = tag_counts.get(t, 0) + 1
        if t == "RibbonTabSource":
            ribbon_tabs.append({
                "uid": elem.attrib.get("UID"),
                "text": elem.attrib.get("Text"),
                "name": (elem.findtext("Name") or "").strip() or None,
            })
        elif t == "RibbonPanelSource":
            ribbon_panels.append({
                "uid": elem.attrib.get("UID"),
                "text": elem.attrib.get("Text"),
                "name": (elem.findtext("Name") or "").strip() or None,
            })
        elif t == "MenuMacro":
            macro_el = elem.find("Macro")
            macros.append({
                "uid": elem.attrib.get("UID"),
                "name": (macro_el.findtext("Name") if macro_el is not None else None),
                "command": (macro_el.findtext("Command") if macro_el is not None else None),
                "small_image": (macro_el.findtext("SmallImage") if macro_el is not None else None),
                "large_image": (macro_el.findtext("LargeImage") if macro_el is not None else None),
            })
        elif t == "PopMenu":
            pop_menus.append({
                "uid": elem.attrib.get("UID"),
                "name": (elem.findtext("Name") or "").strip() or None,
            })
        elif t == "Toolbar":
            toolbars.append({
                "uid": elem.attrib.get("UID"),
                "name": (elem.findtext("Name") or "").strip() or None,
            })
        elif t == "Workspace":
            workspaces.append({
                "uid": elem.attrib.get("UID"),
                "name": (elem.findtext("Name") or elem.attrib.get("Name") or "").strip() or None,
            })

    return {
        "root_tag": local_tag(root.tag),
        "tag_counts": dict(sorted(tag_counts.items())),
        "ribbon_tab_count": len(ribbon_tabs),
        "ribbon_panel_count": len(ribbon_panels),
        "macro_count": len(macros),
        "pop_menu_count": len(pop_menus),
        "toolbar_count": len(toolbars),
        "workspace_count": len(workspaces),
        "ribbon_tabs": ribbon_tabs,
        "ribbon_panels": ribbon_panels,
        "pop_menus": pop_menus,
        "toolbars": toolbars,
        "workspaces": workspaces,
        "macros": macros,
    }


def extract_one_cuix(
    source_root: Path,
    rel_posix: str,
    output_root: Path,
) -> dict[str, Any]:
    rel = safe_member_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    src_size = src_path.stat().st_size
    src_sha = sha256_file(src_path)

    slug = "__".join(rel.parts)
    item_root = output_root / slug
    members_root = item_root / "members"
    members_root.mkdir(parents=True, exist_ok=True)

    outputs: list[dict[str, Any]] = []
    members_meta: list[dict[str, Any]] = []
    xml_indexes: list[dict[str, Any]] = []

    with zipfile.ZipFile(src_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            mrel = safe_member_rel(info.filename)
            raw = zf.read(info)
            out_file = members_root.joinpath(*mrel.parts)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_bytes(raw)
            msha = sha256_bytes(raw)
            rel_out = out_file.resolve().relative_to(output_root.resolve()).as_posix()
            outputs.append({"path": rel_out, "size_bytes": len(raw), "sha256": msha})
            members_meta.append({
                "member_path": mrel.as_posix(),
                "size_bytes": len(raw),
                "compressed_bytes": info.compress_size,
                "crc32": f"{info.CRC:08x}",
                "sha256": msha,
            })
            ext = mrel.suffix.lower()
            if ext in (".cui", ".xml", ".mnr", ".rels") or raw.lstrip()[:5] in (b"<?xml", b"<Cust", b"<Ribb"):
                try:
                    summary = summarize_cui_xml(raw)
                    xml_indexes.append({"member_path": mrel.as_posix(), **summary})
                except ET.ParseError as exc:
                    xml_indexes.append({"member_path": mrel.as_posix(), "parse_error": str(exc)})

    index_obj = {
        "schema": "toolkit-cuix-ui-index-v1",
        "generated_utc": now_utc(),
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": src_size,
        "source_sha256": src_sha,
        "member_count": len(members_meta),
        "members": members_meta,
        "xml_ui_indexes": xml_indexes,
    }
    index_path = item_root / "cuix_ui_index.json"
    index_bytes = (json.dumps(index_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    index_path.write_bytes(index_bytes)
    outputs.append({
        "path": index_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(index_bytes),
        "sha256": sha256_bytes(index_bytes),
    })

    total_tabs = sum(x.get("ribbon_tab_count", 0) for x in xml_indexes)
    total_panels = sum(x.get("ribbon_panel_count", 0) for x in xml_indexes)
    total_macros = sum(x.get("macro_count", 0) for x in xml_indexes)
    total_menus = sum(x.get("pop_menu_count", 0) for x in xml_indexes)
    total_toolbars = sum(x.get("toolbar_count", 0) for x in xml_indexes)
    return {
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": src_size,
        "source_sha256": src_sha,
        "status": "complete",
        "scope": (
            f"Extracted all {len(members_meta)} ZIP members and indexed CUIX XML UI definitions "
            f"(tabs={total_tabs}, panels={total_panels}, macros={total_macros}, menus={total_menus}, toolbars={total_toolbars})."
        ),
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage-report", required=True, type=Path, help="extraction-route-coverage-v1 JSON")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path, help="Output toolkit-extraction-run-v1 manifest")
    parser.add_argument("--run-id", default="autocad-cuix-ui-extract-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    cov = json.loads(args.coverage_report.resolve(strict=True).read_text(encoding="utf-8-sig"))
    source_root = Path(cov["source_root"]).resolve(strict=True)
    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    targets = [r["relative_path"] for r in cov.get("files", []) if ROUTE_ID in r.get("available_routes", [])]
    records = [extract_one_cuix(source_root, rel, output_root) for rel in targets]

    script_path = Path(__file__).resolve()
    manifest = {
        "schema": RUN_SCHEMA,
        "run_id": args.run_id,
        "route_id": ROUTE_ID,
        "source_root": str(source_root),
        "output_root": str(output_root),
        "generated_utc": now_utc(),
        "tools": [{"path": str(script_path), "sha256": sha256_file(script_path)}],
        "records": records,
    }
    out_m = args.manifest.resolve()
    out_m.parent.mkdir(parents=True, exist_ok=True)
    out_m.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": args.run_id, "cuix_files_extracted": len(records), "manifest": str(out_m)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
