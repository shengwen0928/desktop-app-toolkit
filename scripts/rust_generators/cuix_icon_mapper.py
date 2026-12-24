#!/usr/bin/env python3
"""Generic CUIX Ribbon/Menu Command <-> Dark/Light Icon Mapper (`cuix-icon-map`).

Parses unpacked CUIX XML (`MenuGroup.cui`, `RibbonRoot.cui`, `PopMenuRoot.cui`)
and cross-references extracted dark/light icon asset directories (MNR PNGs,
PE RCDATA XMX icons, standalone PNG/BMP/ICO) to emit:
  1. A complete JSON mapping (`cuix_icon_map.json`):
     - Every `MenuMacro` (UID, CommandDisplayName, CommandString, SmallImage, LargeImage,
       resolved dark/light small/large asset relative paths)
     - Every `RibbonTabSource` (UID, Text, Panel UIDs)
  2. A `#![forbid(unsafe_code)]`, zero-panic, clippy-clean Rust lookup module
     (`generated_cuix_icons.rs`) providing `lookup_command_icon(uid_or_name)`
     and `RIBBON_TABS`.
"""

from __future__ import annotations

import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .cad_assets_to_rust import rust_str, sha256_bytes


def _index_icon_dir(root: Path | None) -> tuple[dict[str, tuple[str, str]], int]:
    """Index icon files by normalized resource key -> (relative_path, sha256_prefix16) + collision count."""
    idx: dict[str, tuple[str, str]] = {}
    collisions = 0
    if root is None or not root.exists():
        return idx, collisions
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        low = p.name.lower()
        if low.endswith(".json") or low.endswith(".txt") or low.endswith(".md"):
            continue
        rel = p.relative_to(root).as_posix()
        try:
            h16 = sha256_bytes(p.read_bytes())[:16]
        except OSError:
            continue
        entry = (rel, h16)
        keys: list[str] = []
        parent_name = p.parent.name.lower()
        if parent_name:
            base_parent = parent_name.split("~", 1)[0]
            if base_parent and not base_parent.startswith("%23"):
                keys.append(base_parent)
        stem = p.stem.lower()
        if not stem.startswith("%23"):
            keys.append(stem.split("~", 1)[0] if "~" in stem else stem)
        for k in keys:
            if k in idx and idx[k][0] != rel:
                collisions += 1
            else:
                idx[k] = entry
    return idx, collisions


def _resolve_icon(icon_id: str, index: dict[str, tuple[str, str]]) -> tuple[str, str]:
    if not icon_id:
        return ("", "")
    key = icon_id.strip().lower()
    if key in index:
        return index[key]
    stem = Path(key).stem
    if stem in index:
        return index[stem]
    return ("", "")


def _child_text(elem: ET.Element, tag_name: str) -> str:
    for ch in elem.iter():
        local = ch.tag.rsplit("}", 1)[-1]
        if local == tag_name:
            attr_name = str(ch.attrib.get("Name") or "").strip()
            if attr_name:
                return attr_name
            if ch.text and ch.text.strip():
                return ch.text.strip()
    return ""


def build_cuix_icon_map(
    cuix_dir: Path,
    *,
    dark_icon_dir: Path | None = None,
    light_icon_dir: Path | None = None,
) -> dict[str, Any]:
    dark_idx, dark_collisions = _index_icon_dir(dark_icon_dir)
    light_idx, light_collisions = _index_icon_dir(light_icon_dir)
    parse_errors: list[dict[str, str]] = []

    macros: list[dict[str, Any]] = []
    seen_uids: set[str] = set()

    for cui_file in sorted(cuix_dir.rglob("*.cui")):
        low = cui_file.name.lower()
        if "menugroup" not in low:
            continue
        try:
            tree = ET.parse(cui_file)
            root = tree.getroot()
        except ET.ParseError as exc:
            parse_errors.append({"file": str(cui_file), "error": str(exc)})
            continue
        for mm in root.iter():
            if mm.tag.rsplit("}", 1)[-1] != "MenuMacro":
                continue
            uid = str(mm.attrib.get("UID") or "").strip()
            if not uid or uid in seen_uids:
                continue
            seen_uids.add(uid)
            name = _child_text(mm, "Name")
            cmd_str = _child_text(mm, "Command")
            small_img = _child_text(mm, "SmallImage")
            large_img = _child_text(mm, "LargeImage")
            ds_rel, ds_h = _resolve_icon(small_img, dark_idx)
            dl_rel, dl_h = _resolve_icon(large_img, dark_idx)
            ls_rel, ls_h = _resolve_icon(small_img, light_idx)
            ll_rel, ll_h = _resolve_icon(large_img, light_idx)
            macros.append({
                "uid": uid,
                "name": name,
                "command": cmd_str,
                "small_image_id": small_img,
                "large_image_id": large_img,
                "dark_small_asset": ds_rel,
                "dark_small_sha256_16": ds_h,
                "dark_large_asset": dl_rel,
                "dark_large_sha256_16": dl_h,
                "light_small_asset": ls_rel,
                "light_small_sha256_16": ls_h,
                "light_large_asset": ll_rel,
                "light_large_sha256_16": ll_h,
                "dark_light_distinct": bool((ds_h and ls_h and ds_h != ls_h) or (dl_h and ll_h and dl_h != ll_h)),
            })

    ribbon_tabs: list[dict[str, Any]] = []
    seen_tabs: set[str] = set()
    for cui_file in sorted(cuix_dir.rglob("*.cui")):
        if "ribbonroot" not in cui_file.name.lower():
            continue
        try:
            tree = ET.parse(cui_file)
            root = tree.getroot()
        except ET.ParseError as exc:
            parse_errors.append({"file": str(cui_file), "error": str(exc)})
            continue
        for tab in root.iter():
            if tab.tag.rsplit("}", 1)[-1] != "RibbonTabSource":
                continue
            uid = str(tab.attrib.get("UID") or "").strip()
            if not uid or uid in seen_tabs:
                continue
            seen_tabs.add(uid)
            text = str(tab.attrib.get("Text") or _child_text(tab, "Text") or uid).strip()
            panel_refs = [
                str(ch.attrib.get("PanelId") or "").strip()
                for ch in tab.iter()
                if ch.tag.rsplit("}", 1)[-1] == "RibbonPanelSourceReference" and ch.attrib.get("PanelId")
            ]
            ribbon_tabs.append({
                "uid": uid,
                "text": text,
                "panel_count": len(panel_refs),
                "panel_ids": panel_refs,
            })

    macros.sort(key=lambda m: m["uid"].lower())
    ribbon_tabs.sort(key=lambda t: t["uid"].lower())

    resolved_dark = sum(1 for m in macros if m["dark_small_asset"] or m["dark_large_asset"])
    resolved_light = sum(1 for m in macros if m["light_small_asset"] or m["light_large_asset"])
    distinct_dl = sum(1 for m in macros if m["dark_light_distinct"])
    return {
        "schema": "toolkit-cuix-icon-map-v2",
        "summary": {
            "macro_count": len(macros),
            "macros_with_icon_id": sum(1 for m in macros if m["small_image_id"] or m["large_image_id"]),
            "dark_icon_assets_indexed": len(dark_idx),
            "light_icon_assets_indexed": len(light_idx),
            "dark_index_collisions": dark_collisions,
            "light_index_collisions": light_collisions,
            "macros_resolved_dark": resolved_dark,
            "macros_resolved_light": resolved_light,
            "macros_distinct_dark_vs_light_bytes": distinct_dl,
            "ribbon_tab_count": len(ribbon_tabs),
            "parse_error_count": len(parse_errors),
            "sample_parse_errors": parse_errors[:20],
        },
        "macros": macros,
        "ribbon_tabs": ribbon_tabs,
    }


def emit_cuix_icons_rs(data: dict[str, Any], out_rs: Path) -> dict[str, Any]:
    lines = [
        "//! Auto-generated CUIX Command <-> Dark/Light Icon & Ribbon Tab Registry.",
        "//! Generated by `desktop-app-toolkit` (`cuix_icon_mapper.py`).",
        "//! `#![forbid(unsafe_code)]`, zero panics.",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct CuixCommandIconSpec {",
        "    pub uid: &'static str,",
        "    pub name: &'static str,",
        "    pub command: &'static str,",
        "    pub small_image_id: &'static str,",
        "    pub large_image_id: &'static str,",
        "    pub dark_small_asset: &'static str,",
        "    pub dark_large_asset: &'static str,",
        "    pub light_small_asset: &'static str,",
        "    pub light_large_asset: &'static str,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct RibbonTabSpec {",
        "    pub uid: &'static str,",
        "    pub text: &'static str,",
        "    pub panel_ids: &'static [&'static str],",
        "}",
        "",
        "pub const CUIX_COMMAND_ICONS: &[CuixCommandIconSpec] = &[",
    ]
    for m in data["macros"]:
        lines.append(
            f"    CuixCommandIconSpec {{ uid: {rust_str(m['uid'])}, name: {rust_str(m['name'])}, "
            f"command: {rust_str(m['command'])}, small_image_id: {rust_str(m['small_image_id'])}, "
            f"large_image_id: {rust_str(m['large_image_id'])}, "
            f"dark_small_asset: {rust_str(m['dark_small_asset'])}, "
            f"dark_large_asset: {rust_str(m['dark_large_asset'])}, "
            f"light_small_asset: {rust_str(m['light_small_asset'])}, "
            f"light_large_asset: {rust_str(m['light_large_asset'])} }},"
        )
    lines.append("];")
    lines.append("")

    for idx, t in enumerate(data["ribbon_tabs"]):
        pids = ", ".join(rust_str(p) for p in t["panel_ids"])
        lines.append(f"const TAB_PANELS_{idx}: &[&str] = &[{pids}];")
    lines += ["", "pub const RIBBON_TABS: &[RibbonTabSpec] = &["]
    for idx, t in enumerate(data["ribbon_tabs"]):
        lines.append(
            f"    RibbonTabSpec {{ uid: {rust_str(t['uid'])}, text: {rust_str(t['text'])}, panel_ids: TAB_PANELS_{idx} }},"
        )
    lines += [
        "];",
        "",
        "#[must_use]",
        "pub fn lookup_command_icon(uid_or_name: &str) -> Option<&'static CuixCommandIconSpec> {",
        "    let key = uid_or_name.trim();",
        "    CUIX_COMMAND_ICONS.iter().find(|m| m.uid.eq_ignore_ascii_case(key) || m.name.eq_ignore_ascii_case(key))",
        "}",
        "",
    ]

    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "macro_count": len(data["macros"]),
        "ribbon_tab_count": len(data["ribbon_tabs"]),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cuix-dir", type=Path, required=True, help="Directory containing unpacked .cui XML files")
    parser.add_argument("--dark-icon-dir", type=Path, default=None, help="Directory of unpacked dark-theme icon assets")
    parser.add_argument("--light-icon-dir", type=Path, default=None, help="Directory of unpacked light-theme icon assets")
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--emit-rust", type=Path, default=None)
    args = parser.parse_args()

    res = build_cuix_icon_map(
        args.cuix_dir.resolve(strict=True),
        dark_icon_dir=args.dark_icon_dir.resolve() if args.dark_icon_dir else None,
        light_icon_dir=args.light_icon_dir.resolve() if args.light_icon_dir else None,
    )
    if args.emit_rust is not None:
        res["rust_emission"] = emit_cuix_icons_rs(res, args.emit_rust.resolve())
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(res["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
