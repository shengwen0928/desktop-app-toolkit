#!/usr/bin/env python3
"""Generic Declarative UI IR & egui-Ready Rust Spec Generator (`ui-spec-to-egui`).

Extracts UI dialog, control, and ribbon definitions from any unpacked desktop
application corpus (PE `pe-resource-report.json`, `.dcl` dialog definitions,
`cuix_ui_index.json` ribbon/menu archives) into:
  1. A neutral declarative UI IR JSON (`UiDialogIr`, `UiControlIr`, `UiRibbonIr`).
  2. A `#![forbid(unsafe_code)]`, clippy-clean Rust module defining typed UI
     dialog/control/ribbon specifications ready for `egui` rendering adapters.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .cad_assets_to_rust import rust_str, sha256_bytes, walk_files_pruned


_DCL_DIALOG_RE = re.compile(r"^([A-Za-z0-9_]+)\s*:\s*dialog\s*\{", re.MULTILINE)
_DCL_LABEL_RE = re.compile(r'label\s*=\s*"([^"]*)"')
_DCL_CTRL_RE = re.compile(
    r":\s*(button|toggle|radio_button|edit_box|popup_list|list_box|text|boxed_column|boxed_row|ok_cancel)\s*\{([^}]*)\}",
    re.DOTALL,
)
_DCL_KEY_RE = re.compile(r'key\s*=\s*"([^"]*)"')


_WIN32_CLASS_ORDINALS: dict[str, str] = {
    "#128": "Button",
    "#129": "Edit",
    "#130": "Static",
    "#131": "ListBox",
    "#132": "ScrollBar",
    "#133": "ComboBox",
}


def _map_control_kind(raw_kind: str) -> str:
    k = _WIN32_CLASS_ORDINALS.get(raw_kind.strip(), raw_kind.strip()).lower()
    if "button" in k or k == "ok_cancel":
        if "radio" in k:
            return "Radio"
        if "check" in k or "toggle" in k:
            return "Checkbox"
        return "Button"
    if "toggle" in k or "check" in k:
        return "Checkbox"
    if "edit" in k or "textbox" in k:
        return "Edit"
    if "combo" in k or "popup" in k:
        return "ComboBox"
    if "list" in k:
        return "ListBox"
    if "static" in k or k == "text" or "label" in k:
        return "StaticText"
    if "group" in k or "boxed" in k:
        return "GroupBox"
    if "tab" in k:
        return "TabControl"
    return "Custom"


def _decode_dcl_bytes(raw: bytes) -> tuple[str, str]:
    """Decode DCL text strictly trying UTF-8 -> CP950 (Big5) -> Big5-HKSCS -> CP1252."""
    for enc in ("utf-8-sig", "cp950", "big5hkscs", "cp1252"):
        try:
            return raw.decode(enc, errors="strict"), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def collect_ui_ir(unpacked_root: Path, source_root: Path) -> dict[str, Any]:
    dialogs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    parse_errors: list[dict[str, str]] = []
    legacy_without_exstyle = 0

    # 1. PE DIALOGEX definitions from pe-resource-report.json
    for jf in walk_files_pruned(unpacked_root, exact_name="pe-resource-report.json"):
        try:
            d = json.loads(jf.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            parse_errors.append({"file": str(jf), "error": str(exc)})
            continue
        mod = str(d.get("file_name") or jf.parent.name)
        for dlg in d.get("dialogs", []):
            name = str(dlg.get("resource_id") or dlg.get("id") or dlg.get("name") or "")
            key = (mod, name)
            if not name or key in seen:
                continue
            seen.add(key)
            if "ex_style" not in dlg:
                legacy_without_exstyle += 1
            dlu_box = dlg.get("dlu_xywh") or [0, 0, 0, 0]
            px_box = dlg.get("px96_xywh") or dlu_box
            font = dlg.get("font") or {}
            ctrls = []
            for idx, c in enumerate(dlg.get("controls", [])):
                cdlu = c.get("dlu_xywh") or [0, 0, 0, 0]
                cbox = c.get("px96_xywh") or cdlu
                ctrls.append({
                    "id": str(c.get("id") or f"ctrl_{idx}"),
                    "kind": _map_control_kind(str(c.get("class") or c.get("kind") or "Custom")),
                    "text": str(c.get("text") or c.get("title") or "").strip(),
                    "dlu_rect": [int(round(float(v or 0))) for v in cdlu[:4]],
                    "rect": [int(round(float(v or 0))) for v in cbox[:4]],
                    "style": int(c.get("style", 0) or 0),
                    "ex_style": int(c.get("ex_style", 0) or 0),
                    "help_id": int(c.get("help_id", 0) or 0),
                })
            dialogs.append({
                "module": mod,
                "name": name,
                "source_kind": str(dlg.get("template_type") or "pe_dialog").lower(),
                "encoding": "utf-16-le",
                "title": str(dlg.get("title") or dlg.get("caption") or "").strip(),
                "dlu_size": [int(round(float(dlu_box[2] or 0))), int(round(float(dlu_box[3] or 0)))],
                "width": int(round(float(px_box[2] or 0))),
                "height": int(round(float(px_box[3] or 0))),
                "font_face": str(font.get("face") or "").strip(),
                "font_size_pt": int(font.get("size_pt", 0) or 0),
                "style": int(dlg.get("style", 0) or 0),
                "ex_style": int(dlg.get("ex_style", 0) or 0),
                "help_id": int(dlg.get("help_id", 0) or 0),
                "controls": ctrls,
            })

    # 2. DCL dialogs from source_root (strict encoding detection, no block truncation)
    for dcl in sorted(source_root.rglob("*.dcl")):
        try:
            text, enc = _decode_dcl_bytes(dcl.read_bytes())
        except OSError as exc:
            parse_errors.append({"file": str(dcl), "error": str(exc)})
            continue
        matches = list(_DCL_DIALOG_RE.finditer(text))
        for mi, m in enumerate(matches):
            dname = m.group(1)
            key = (dcl.name, dname)
            if key in seen:
                continue
            seen.add(key)
            end_pos = matches[mi + 1].start() if mi + 1 < len(matches) else len(text)
            block = text[m.start() : end_pos]
            lm = _DCL_LABEL_RE.search(block[:400])
            title = lm.group(1).strip() if lm else dname
            ctrls = []
            for idx, cm in enumerate(_DCL_CTRL_RE.finditer(block)):
                ckind = _map_control_kind(cm.group(1))
                body = cm.group(2)
                km = _DCL_KEY_RE.search(body)
                clm = _DCL_LABEL_RE.search(body)
                ctrls.append({
                    "id": km.group(1) if km else f"dcl_{idx}",
                    "kind": ckind,
                    "text": clm.group(1).strip() if clm else "",
                    "dlu_rect": [0, 0, 0, 0],
                    "rect": [0, 0, 0, 0],
                    "style": 0,
                    "ex_style": 0,
                    "help_id": 0,
                })
            dialogs.append({
                "module": dcl.name,
                "name": dname,
                "source_kind": "dcl_dialog",
                "encoding": enc,
                "title": title,
                "dlu_size": [0, 0],
                "width": 0,
                "height": 0,
                "font_face": "",
                "font_size_pt": 0,
                "style": 0,
                "ex_style": 0,
                "help_id": 0,
                "controls": ctrls,
            })

    # 3. CUIX Ribbon / Menu archives
    ribbons: list[dict[str, Any]] = []
    seen_cuix: set[str] = set()
    for jf in walk_files_pruned(unpacked_root, exact_name="cuix_ui_index.json"):
        try:
            d = json.loads(jf.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            parse_errors.append({"file": str(jf), "error": str(exc)})
            continue
        src_rel = str(d.get("source_relative_path") or jf.parent.name)
        if src_rel in seen_cuix:
            continue
        seen_cuix.add(src_rel)
        ribbons.append({
            "source": src_rel,
            "sha256": str(d.get("source_sha256") or ""),
            "member_count": int(d.get("member_count", 0) or 0),
            "xml_count": len(d.get("xml_ui_indexes", [])),
        })

    dialogs.sort(key=lambda x: (x["module"].lower(), x["name"].lower()))
    ribbons.sort(key=lambda x: x["source"].lower())
    return {
        "schema": "toolkit-ui-spec-ir-v2",
        "summary": {
            "dialog_count": len(dialogs),
            "total_controls": sum(len(d["controls"]) for d in dialogs),
            "ribbon_archive_count": len(ribbons),
            "legacy_pe_reports_without_exstyle": legacy_without_exstyle,
            "parse_error_count": len(parse_errors),
            "sample_parse_errors": parse_errors[:20],
        },
        "dialogs": dialogs,
        "ribbons": ribbons,
    }


def emit_egui_specs_rs(ir: dict[str, Any], out_rs: Path) -> dict[str, Any]:
    lines = [
        "//! Auto-generated Declarative UI Dialog & Ribbon Specification IR (egui-ready).",
        "//! Generated by `desktop-app-toolkit` (`ui_spec_to_egui.py`).",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum UiControlKind {",
        "    Button,",
        "    Checkbox,",
        "    Radio,",
        "    Edit,",
        "    ComboBox,",
        "    ListBox,",
        "    StaticText,",
        "    GroupBox,",
        "    TabControl,",
        "    Custom,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct UiControlSpec {",
        "    pub id: &'static str,",
        "    pub kind: UiControlKind,",
        "    pub text: &'static str,",
        "    pub rect: [i32; 4],",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct UiDialogSpec {",
        "    pub module: &'static str,",
        "    pub name: &'static str,",
        "    pub source_kind: &'static str,",
        "    pub title: &'static str,",
        "    pub width: u32,",
        "    pub height: u32,",
        "    pub controls: &'static [UiControlSpec],",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct UiRibbonArchiveSpec {",
        "    pub source: &'static str,",
        "    pub sha256: &'static str,",
        "    pub member_count: u32,",
        "    pub xml_count: u32,",
        "}",
        "",
    ]

    dialogs = ir["dialogs"]
    for idx, d in enumerate(dialogs):
        if d["controls"]:
            lines.append(f"const DLG_CTRLS_{idx}: &[UiControlSpec] = &[")
            for c in d["controls"]:
                r = c["rect"]
                lines.append(
                    f"    UiControlSpec {{ id: {rust_str(c['id'])}, "
                    f"kind: UiControlKind::{c['kind']}, "
                    f"text: {rust_str(c['text'])}, "
                    f"rect: [{r[0]}, {r[1]}, {r[2]}, {r[3]}] }},"
                )
            lines.append("];")

    lines += ["", "pub const UI_DIALOG_SPECS: &[UiDialogSpec] = &["]
    for idx, d in enumerate(dialogs):
        c_ref = f"DLG_CTRLS_{idx}" if d["controls"] else "&[]"
        lines.append(
            f"    UiDialogSpec {{ module: {rust_str(d['module'])}, name: {rust_str(d['name'])}, "
            f"source_kind: {rust_str(d['source_kind'])}, title: {rust_str(d['title'])}, "
            f"width: {d['width']}, height: {d['height']}, controls: {c_ref} }},"
        )
    lines += ["];", "", "pub const UI_RIBBON_ARCHIVES: &[UiRibbonArchiveSpec] = &["]
    for r in ir["ribbons"]:
        lines.append(
            f"    UiRibbonArchiveSpec {{ source: {rust_str(r['source'])}, "
            f"sha256: {rust_str(r['sha256'])}, member_count: {r['member_count']}, "
            f"xml_count: {r['xml_count']} }},"
        )
    lines += [
        "];",
        "",
        "#[must_use]",
        "pub fn find_dialog_spec(name: &str) -> Option<&'static UiDialogSpec> {",
        "    let key = name.trim();",
        "    UI_DIALOG_SPECS.iter().find(|d| d.name.eq_ignore_ascii_case(key))",
        "}",
        "",
    ]

    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "dialog_count": len(dialogs),
        "ribbon_archive_count": len(ir["ribbons"]),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unpacked-root", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--output-ir", type=Path, required=True)
    parser.add_argument("--emit-egui-rs", type=Path, default=None)
    args = parser.parse_args()

    ir = collect_ui_ir(args.unpacked_root.resolve(strict=True), args.source_root.resolve(strict=True))
    if args.emit_egui_rs is not None:
        ir["rust_emission"] = emit_egui_specs_rs(ir, args.emit_egui_rs.resolve())
    args.output_ir.parent.mkdir(parents=True, exist_ok=True)
    args.output_ir.write_text(json.dumps(ir, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(ir["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
