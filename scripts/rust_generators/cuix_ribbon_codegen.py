#!/usr/bin/env python3
"""Generic CUIX Ribbon Tab -> Panel -> Button Tree Code Generator (`cuix-ribbon-codegen`).

Parses unpacked CUIX XML (`RibbonRoot.cui` + `MenuGroup.cui`) and `cuix_icon_map.json`
to emit a complete `#![forbid(unsafe_code)]`, zero-panic, clippy-clean Rust
declarative Ribbon tree (`generated_ribbon_tree.rs`) with:
  - `RibbonBtnSize` (`LargeWithText`, `SmallWithText`, `SmallWithoutText`)
  - `RibbonButtonSpec` (macro_uid, label, command, size, dark_icon_png, light_icon_png)
  - `RibbonPanelSpec` (uid, title, buttons)
  - `RibbonTabTreeSpec` (uid, title, panels)
  - `find_ribbon_tab(title_or_uid)` & `RIBBON_TAB_TREES`
"""

from __future__ import annotations

import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .cad_assets_to_rust import rust_str, sha256_bytes


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def extract_ribbon_tree(cuix_dir: Path, icon_map_json: Path | None = None) -> dict[str, Any]:
    macro_info: dict[str, dict[str, str]] = {}
    if icon_map_json and icon_map_json.is_file():
        d = json.loads(icon_map_json.read_text(encoding="utf-8-sig"))
        for m in d.get("macros", []):
            uid = str(m.get("uid") or "").strip()
            if uid:
                macro_info[uid] = {
                    "name": str(m.get("name") or ""),
                    "command": str(m.get("command") or ""),
                    "dark_small": str(m.get("dark_small_asset") or ""),
                    "dark_large": str(m.get("dark_large_asset") or ""),
                    "light_small": str(m.get("light_small_asset") or ""),
                    "light_large": str(m.get("light_large_asset") or ""),
                }

    panels_by_uid: dict[str, dict[str, Any]] = {}
    tabs: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []

    for cui in sorted(cuix_dir.rglob("*.cui")):
        if "ribbonroot" not in cui.name.lower():
            continue
        try:
            root = ET.parse(cui).getroot()
        except ET.ParseError as exc:
            parse_errors.append({"file": str(cui), "error": str(exc)})
            continue

        # 1. Index all RibbonPanelSource definitions
        for pnl in root.iter():
            if _local(pnl.tag) != "RibbonPanelSource":
                continue
            puid = str(pnl.attrib.get("UID") or "").strip()
            if not puid or puid in panels_by_uid:
                continue
            ptitle = str(pnl.attrib.get("Text") or puid).strip()
            btns: list[dict[str, str]] = []
            for btn in pnl.iter():
                if _local(btn.tag) != "RibbonCommandButton":
                    continue
                muid = str(
                    btn.attrib.get("MenuMacroID")
                    or btn.attrib.get("MacroID")
                    or btn.attrib.get("CommandID")
                    or ""
                ).strip()
                if not muid:
                    continue
                bstyle_raw = str(btn.attrib.get("ButtonStyle") or "").lower()
                if "large" in bstyle_raw:
                    bsize = "LargeWithText"
                elif "without" in bstyle_raw:
                    bsize = "SmallWithoutText"
                else:
                    bsize = "SmallWithText"
                mi = macro_info.get(muid, {})
                label = str(btn.attrib.get("Text") or mi.get("name") or muid).strip()
                is_large = bsize == "LargeWithText"
                btns.append({
                    "macro_uid": muid,
                    "label": label,
                    "command": mi.get("command", ""),
                    "size": bsize,
                    "dark_icon": mi.get("dark_large" if is_large else "dark_small", ""),
                    "light_icon": mi.get("light_large" if is_large else "light_small", ""),
                })
            panels_by_uid[puid] = {
                "uid": puid,
                "title": ptitle,
                "buttons": btns,
            }

        # 2. Assemble RibbonTabSource -> Panels
        seen_tabs: set[str] = set()
        for tab in root.iter():
            if _local(tab.tag) != "RibbonTabSource":
                continue
            tuid = str(tab.attrib.get("UID") or "").strip()
            if not tuid or tuid in seen_tabs:
                continue
            seen_tabs.add(tuid)
            ttitle = str(tab.attrib.get("Text") or tuid).strip()
            tpanels = []
            for ch in tab.iter():
                if _local(ch.tag) == "RibbonPanelSourceReference":
                    pid = str(ch.attrib.get("PanelId") or "").strip()
                    if pid in panels_by_uid:
                        tpanels.append(panels_by_uid[pid])
            tabs.append({
                "uid": tuid,
                "title": ttitle,
                "panels": tpanels,
            })

    total_panels = sum(len(t["panels"]) for t in tabs)
    total_buttons = sum(len(p["buttons"]) for t in tabs for p in t["panels"])
    return {
        "schema": "toolkit-cuix-ribbon-tree-v1",
        "summary": {
            "tab_count": len(tabs),
            "unique_panel_defs": len(panels_by_uid),
            "tab_panel_refs": total_panels,
            "total_buttons": total_buttons,
            "parse_error_count": len(parse_errors),
            "sample_parse_errors": parse_errors[:20],
        },
        "tabs": tabs,
    }


def emit_ribbon_tree_rs(tree: dict[str, Any], out_rs: Path) -> dict[str, Any]:
    lines = [
        "//! Auto-generated 1:1 CUIX Ribbon Tab -> Panel -> Button Tree.",
        "//! Generated by `desktop-app-toolkit` (`cuix_ribbon_codegen.py`).",
        "//! `#![forbid(unsafe_code)]`, zero panics.",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum RibbonBtnSize {",
        "    LargeWithText,",
        "    SmallWithText,",
        "    SmallWithoutText,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct RibbonButtonSpec {",
        "    pub macro_uid: &'static str,",
        "    pub label: &'static str,",
        "    pub command: &'static str,",
        "    pub size: RibbonBtnSize,",
        "    pub dark_icon: &'static str,",
        "    pub light_icon: &'static str,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct RibbonPanelSpec {",
        "    pub uid: &'static str,",
        "    pub title: &'static str,",
        "    pub buttons: &'static [RibbonButtonSpec],",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct RibbonTabTreeSpec {",
        "    pub uid: &'static str,",
        "    pub title: &'static str,",
        "    pub panels: &'static [RibbonPanelSpec],",
        "}",
        "",
    ]

    p_counter = 0
    tab_panel_consts: list[str] = []
    for ti, tab in enumerate(tree["tabs"]):
        pnl_entries: list[str] = []
        for pnl in tab["panels"]:
            b_const = f"RIBBON_BTNS_{p_counter}"
            p_counter += 1
            if pnl["buttons"]:
                lines.append(f"const {b_const}: &[RibbonButtonSpec] = &[")
                for b in pnl["buttons"]:
                    lines.append(
                        f"    RibbonButtonSpec {{ macro_uid: {rust_str(b['macro_uid'])}, "
                        f"label: {rust_str(b['label'])}, command: {rust_str(b['command'])}, "
                        f"size: RibbonBtnSize::{b['size']}, "
                        f"dark_icon: {rust_str(b['dark_icon'])}, light_icon: {rust_str(b['light_icon'])} }},"
                    )
                lines.append("];")
                b_ref = b_const
            else:
                b_ref = "&[]"
            pnl_entries.append(
                f"    RibbonPanelSpec {{ uid: {rust_str(pnl['uid'])}, title: {rust_str(pnl['title'])}, buttons: {b_ref} }},"
            )
        tp_const = f"RIBBON_TAB_PANELS_{ti}"
        if pnl_entries:
            lines.append(f"const {tp_const}: &[RibbonPanelSpec] = &[")
            lines.extend(pnl_entries)
            lines.append("];")
            tab_panel_consts.append(tp_const)
        else:
            tab_panel_consts.append("&[]")

    lines += ["", "pub const RIBBON_TAB_TREES: &[RibbonTabTreeSpec] = &["]
    for ti, tab in enumerate(tree["tabs"]):
        lines.append(
            f"    RibbonTabTreeSpec {{ uid: {rust_str(tab['uid'])}, title: {rust_str(tab['title'])}, "
            f"panels: {tab_panel_consts[ti]} }},"
        )
    lines += [
        "];",
        "",
        "#[must_use]",
        "pub fn find_ribbon_tab(title_or_uid: &str) -> Option<&'static RibbonTabTreeSpec> {",
        "    let key = title_or_uid.trim();",
        "    RIBBON_TAB_TREES.iter().find(|t| t.uid.eq_ignore_ascii_case(key) || t.title.eq_ignore_ascii_case(key))",
        "}",
        "",
    ]

    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "tab_count": len(tree["tabs"]),
        "total_buttons": tree["summary"]["total_buttons"],
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cuix-dir", type=Path, required=True)
    parser.add_argument("--icon-map-json", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--emit-rust", type=Path, default=None)
    args = parser.parse_args()

    tree = extract_ribbon_tree(
        args.cuix_dir.resolve(strict=True),
        args.icon_map_json.resolve() if args.icon_map_json else None,
    )
    if args.emit_rust is not None:
        tree["rust_emission"] = emit_ribbon_tree_rs(tree, args.emit_rust.resolve())
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(tree, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(tree["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
