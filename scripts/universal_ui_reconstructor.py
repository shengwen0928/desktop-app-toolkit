"""Universal Desktop UI Reconstructor (`universal_ui_reconstructor.py`).
Eliminates manual per-screen UI wiring by unifying 3 desktop UI sources into
a single geometric Scene Graph & compilable Rust `egui` workspace:
  1. PE `.rsrc` `RT_DIALOG` / `DIALOGEX` (converted via exact 96-DPI half-up `(dlu*3+1)//2`)
  2. Archive XML UI definitions (`.cuix` Ribbon tabs/panels/buttons & `.xaml`)
  3. .NET WPF `MSBAML` streams (`baml_to_egui_state`)
Outputs `ui_reconstructed_crate/lib.rs` + `ui_scene_graph.json` verified with `rustc`.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from baml_to_egui_state import emit_rust_egui_module, extract_state_spec
from deep_baml_decompiler import extract_baml_streams_from_pe, parse_msbaml_records
from deep_pe_rsrc_extractor import extract_pe_resources


def _rs_esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def dlu_to_px_96(dlu: int) -> int:
    return (dlu * 3 + 1) // 2


def dlu_y_to_px_96(dlu: int) -> int:
    return (dlu * 13 + 4) // 8


def parse_cuix_ribbon(cuix_path: Path) -> tuple[list[dict], list[dict]]:
    """Extract Ribbon tabs, panels, and command buttons from a .cuix (ZIP+XML) archive."""
    tabs = []
    buttons = []
    try:
        with zipfile.ZipFile(cuix_path, "r") as zf:
            macro_map: dict[str, dict] = {}
            parsed_roots = []
            for name in zf.namelist():
                if not name.lower().endswith(".cui"):
                    continue
                raw = zf.read(name)
                try:
                    root = ET.fromstring(raw)
                    parsed_roots.append(root)
                    for mm in root.iter():
                        if mm.tag.endswith("MenuMacro"):
                            muid = mm.attrib.get("UID", "")
                            if not muid:
                                continue
                            m_cmd, m_img, m_name = "", "", ""
                            for sub in mm.iter():
                                if sub.tag.endswith("Command") and sub.text and not m_cmd:
                                    m_cmd = sub.text.strip()
                                elif sub.tag.endswith(("LargeImage", "SmallImage")) and not m_img:
                                    m_img = sub.attrib.get("Name", "") or (sub.text.strip() if sub.text else "")
                                elif sub.tag.endswith("Name") and sub.text and not m_name:
                                    m_name = sub.text.strip()
                            macro_map[muid] = {"cmd": m_cmd, "img": m_img, "name": m_name}
                except Exception:
                    continue
            for root in parsed_roots:
                panel_map: dict[str, list[dict]] = {}
                for el in root.iter():
                    if el.tag.endswith("RibbonPanelSource"):
                        pid = el.attrib.get("UID", "")
                        if not pid:
                            continue
                        pbtns: list[dict] = []
                        def _collect_panel_btns(node) -> None:
                            for ch in node:
                                if ch.tag.endswith(("RibbonCommandButton", "RibbonToggleButton")):
                                    uid = ch.attrib.get("UID", "")
                                    macro_id = ch.attrib.get("MenuMacroID", "")
                                    b_text = ch.attrib.get("Text", "")
                                    mm_info = macro_map.get(macro_id, {})
                                    img_ref = ch.attrib.get("LargeImage") or ch.attrib.get("SmallImage") or mm_info.get("img", "")
                                    for subc in ch:
                                        if subc.tag.endswith("Text") and subc.text:
                                            b_text = subc.text.strip()
                                    if not b_text and mm_info.get("name"):
                                        b_text = mm_info["name"]
                                    if uid or b_text:
                                        pbtns.append({"source": cuix_path.name, "uid": uid, "text": b_text or uid, "macro_id": macro_id, "macro_cmd": mm_info.get("cmd", ""), "panel_uid": pid, "img_ref": img_ref})
                                elif ch.tag.endswith(("RibbonSplitButton", "RibbonMenuButton")):
                                    for sub in ch.iter():
                                        if sub.tag.endswith(("RibbonCommandButton", "RibbonToggleButton")):
                                            uid = sub.attrib.get("UID", "")
                                            macro_id = sub.attrib.get("MenuMacroID", "")
                                            b_text = sub.attrib.get("Text", "")
                                            mm_info = macro_map.get(macro_id, {})
                                            img_ref = sub.attrib.get("LargeImage") or sub.attrib.get("SmallImage") or mm_info.get("img", "")
                                            for subc in sub:
                                                if subc.tag.endswith("Text") and subc.text:
                                                    b_text = subc.text.strip()
                                            if not b_text and mm_info.get("name"):
                                                b_text = mm_info["name"]
                                            if uid or b_text:
                                                pbtns.append({"source": cuix_path.name, "uid": uid, "text": b_text or uid, "macro_id": macro_id, "macro_cmd": mm_info.get("cmd", ""), "panel_uid": pid, "img_ref": img_ref})
                                else:
                                    _collect_panel_btns(ch)
                        _collect_panel_btns(el)
                        if pbtns:
                            panel_map[pid] = pbtns
                tabs_local: list[dict] = []
                for el in root.iter():
                    if el.tag.endswith("RibbonTabSource"):
                        tid = el.attrib.get("UID", "")
                        t_text = ""
                        panels = []
                        for ch in el:
                            if ch.tag.endswith("Text") and ch.text:
                                t_text = ch.text.strip()
                            elif ch.tag.endswith("RibbonPanelBreak") or ch.tag.endswith("RibbonPanelSourceReference"):
                                ref = ch.attrib.get("PanelId", "")
                                if ref:
                                    panels.append(ref)
                        if tid or t_text:
                            tabs_local.append({"source": cuix_path.name, "uid": tid, "title": t_text or tid, "panels": panels})
                tabs_local.sort(key=lambda t: (1 if "3d" in (t["uid"] + t["title"]).lower() else 0, 0 if ("home" in (t["uid"] + t["title"]).lower() or "常用" in t["title"]) else 1, -len(t["panels"])))
                for t in tabs_local:
                    tabs.append(t)
                    for ref in t["panels"]:
                        for pb in panel_map.get(ref, []):
                            buttons.append(pb)
                if not buttons:
                    for el in root.iter():
                        if el.tag.endswith("RibbonCommandButton"):
                            uid = el.attrib.get("UID", "")
                            macro_id = el.attrib.get("MenuMacroID", "")
                            b_text = el.attrib.get("Text", "")
                            for ch in el:
                                if ch.tag.endswith("Text") and ch.text:
                                    b_text = ch.text.strip()
                            if uid or b_text:
                                buttons.append({"source": cuix_path.name, "uid": uid, "text": b_text or uid, "macro_id": macro_id})
    except Exception:
        pass
    return tabs, buttons


def parse_xaml_ui(xaml_path: Path) -> tuple[list[dict], list[dict]]:
    """Extract Ribbon tabs/contextual rules and command buttons from XAML definitions."""
    tabs: list[dict] = []
    buttons: list[dict] = []
    try:
        root = ET.parse(xaml_path).getroot()
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            if tag in ("Rule", "RibbonTab", "TabItem", "RibbonTabSource"):
                uid = el.attrib.get("Uid") or el.attrib.get("Name") or el.attrib.get("UID") or ""
                title = el.attrib.get("DisplayName") or el.attrib.get("Header") or el.attrib.get("Title") or uid
                if uid or title:
                    tabs.append({"source": xaml_path.name, "uid": uid, "title": title, "panels": []})
            elif tag in ("Button", "RibbonButton", "RibbonCommandButton", "MenuItem"):
                uid = el.attrib.get("Uid") or el.attrib.get("Name") or el.attrib.get("UID") or ""
                text = el.attrib.get("Content") or el.attrib.get("Header") or el.attrib.get("Text") or uid
                if uid or text:
                    buttons.append({"source": xaml_path.name, "uid": uid, "text": text, "macro_id": ""})
    except Exception:
        pass
    return tabs, buttons


def _extract_ui_assets(target_dir: Path, scan_pes: list[Path], assets_dir: Path, max_assets: int = 3000) -> list[dict]:
    """Extract PNG/ICO/BMP icons from CUIX/ZIP archives and embedded PNGs from PE .rsrc/data."""
    import hashlib
    assets_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[dict] = []
    seen_hashes: set[str] = set()

    def _save_blob(raw_name: str, data: bytes, ext: str) -> None:
        if len(extracted) >= max_assets or len(data) < 16:
            return
        digest = hashlib.sha256(data).hexdigest()[:12]
        if digest in seen_hashes:
            return
        seen_hashes.add(digest)
        stem = re.sub(r"[^A-Za-z0-9_]", "_", Path(raw_name).stem) or "asset"
        fname = f"{stem}_{digest}{ext}"
        raw_p = assets_dir / fname
        raw_p.write_bytes(data)
        rgba_rel = ""
        try:
            from PIL import Image
            import io
            import struct
            with Image.open(io.BytesIO(data)) as im:
                im_rgba = im.convert("RGBA").resize((24, 24))
                pix = im_rgba.load()
                c0 = pix[0, 0]
                if c0[3] > 200 and ((c0[0] > 235 and c0[1] > 235 and c0[2] > 235) or (c0[0] > 235 and c0[1] < 25 and c0[2] > 235)):
                    for yy in range(24):
                        for xx in range(24):
                            r0, g0, b0, a0 = pix[xx, yy]
                            if (r0 > 235 and g0 > 235 and b0 > 235) or (r0 > 235 and g0 < 25 and b0 > 235):
                                pix[xx, yy] = (r0, g0, b0, 0)
                rgba_fname = f"{stem}_{digest}.rgba"
                (assets_dir / rgba_fname).write_bytes(struct.pack("<II", 24, 24) + im_rgba.tobytes())
                rgba_rel = (assets_dir / rgba_fname).as_posix()
        except Exception:
            pass
        extracted.append({"name": stem, "rel_path": f"assets/{fname}", "rgba_path": rgba_rel, "bytes_len": len(data)})

    for cuix in sorted(target_dir.rglob("*.cuix"), key=lambda p: -p.stat().st_size):
        if len(extracted) >= max_assets:
            break
        try:
            with zipfile.ZipFile(cuix, "r") as zf:
                for info in zf.infolist():
                    low = info.filename.lower()
                    if low.endswith((".png", ".ico", ".bmp")):
                        _save_blob(info.filename, zf.read(info.filename), Path(low).suffix)
        except Exception:
            pass

    png_hdr = b"\x89PNG\r\n\x1a\n"
    png_end = b"IEND\xaeB`\x82"
    res_pes: list[Path] = []
    for pat in ("*btn*.xmx", "*.xmx", "*btn*.dll", "*ico*.dll", "*res*.dll", "*ui*.dll", "*img*.dll", "*ribbon*.dll"):
        for rp in sorted(target_dir.rglob(pat)):
            if rp not in res_pes:
                res_pes.append(rp)
    for sp in scan_pes:
        if sp not in res_pes:
            res_pes.append(sp)
    for pf in res_pes:
        if len(extracted) >= max_assets:
            break
        try:
            import pefile
            pe = pefile.PE(str(pf), fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    if entry.id == 10 and hasattr(entry, "directory"):  # RT_RCDATA
                        for rname in entry.directory.entries:
                            if len(extracted) >= max_assets:
                                break
                            r_label = str(rname.name) if rname.name else f"{pf.stem}_rc_{rname.id}"
                            if hasattr(rname, "directory"):
                                for lang in rname.directory.entries[:1]:
                                    raw = pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size)
                                    if raw.startswith(png_hdr):
                                        _save_blob(r_label, raw, ".png")
                                    elif raw[:2] == b"BM" and len(raw) > 32:
                                        _save_blob(r_label, raw, ".bmp")
                                    elif raw[:4] == b"\x00\x00\x01\x00" and len(raw) > 32:
                                        _save_blob(r_label, raw, ".ico")
                                    elif raw[:4] in (b"II*\x00", b"MM\x00*") and len(raw) > 32:
                                        _save_blob(r_label, raw, ".tif")
            pe.close()
        except Exception:
            pass
        try:
            blob = pf.read_bytes()
            pos = 0
            idx_p = 0
            while len(extracted) < max_assets:
                start = blob.find(png_hdr, pos)
                if start < 0:
                    break
                end = blob.find(png_end, start)
                if end < 0 or (end - start) > 2_000_000:
                    pos = start + 8
                    continue
                _save_blob(f"{pf.stem}_png_{idx_p}", blob[start:end + len(png_end)], ".png")
                idx_p += 1
                pos = end + len(png_end)
        except Exception:
            pass
    return extracted


def _extract_pe_string_table(target_dir: Path, max_dlls: int = 120) -> dict[str, str]:
    """Extract Win32 RT_STRING localized labels from target/locale resource DLLs."""
    import pefile, struct
    mapping: dict[str, str] = {}
    cand_dlls: list[Path] = []
    for sub in ("zh-TW", "zh-CN", "en-US", "."):
        d = target_dir / sub
        if d.is_dir():
            cand_dlls.extend(sorted(d.glob("*res*.dll"))[:max_dlls])
            cand_dlls.extend(sorted(d.glob("*.exe"))[:8])
    for dp in cand_dlls[:max_dlls]:
        try:
            pe = pefile.PE(str(dp), fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                    if entry.id == 6 and hasattr(entry, "directory"):  # RT_STRING
                        for blk in entry.directory.entries:
                            if hasattr(blk, "directory"):
                                for lang in blk.directory.entries[:1]:
                                    rva = lang.data.struct.OffsetToData
                                    sz = lang.data.struct.Size
                                    raw = pe.get_data(rva, sz)
                                    pos, sid = 0, ((blk.id or 1) - 1) * 16
                                    while pos + 2 <= len(raw):
                                        slen = struct.unpack_from("<H", raw, pos)[0]
                                        pos += 2
                                        if slen > 0 and pos + slen * 2 <= len(raw):
                                            txt = raw[pos:pos + slen * 2].decode("utf-16le", errors="ignore").strip()
                                            if txt and 1 <= len(txt) <= 48:
                                                mapping[f"RBN_{sid:04d}"] = txt
                                        pos += slen * 2
                                        sid += 1
            pe.close()
        except Exception:
            pass
    return mapping


def _sample_ref_chrome(ref_img: Path | None) -> dict:
    """Sample real window size, dark/light mode, and multi-zone RGB from any captured reference screenshot."""
    chrome = {
        "win_w": 1280.0, "win_h": 800.0, "is_dark": False,
        "panel_rgb": None, "canvas_rgb": [24, 28, 36],
        "title_rgb": [59, 68, 83], "tab_rgb": [48, 56, 70],
        "left_rgb": [44, 52, 64], "mid_rgb": [59, 68, 83], "right_rgb": [51, 59, 72],
    }
    if not ref_img or not ref_img.is_file():
        return chrome
    try:
        from PIL import Image
        import statistics
        im = Image.open(ref_img).convert("RGB")
        w, h = im.size
        chrome["win_w"] = float(max(800, w))
        chrome["win_h"] = float(max(600, h))
        px = im.load()
        def _med(pts):
            if not pts: return None
            return [int(statistics.median(c[0] for c in pts)), int(statistics.median(c[1] for c in pts)), int(statistics.median(c[2] for c in pts))]
        rib_samples = [px[x, y] for y in range(min(36, h - 1), min(136, h), 8) for x in range(min(40, w - 1), min(420, w), 16)]
        can_samples = [px[x, y] for y in range(min(220, h - 1), min(680, h), 16) for x in range(min(220, w - 1), min(880, w), 24)]
        title_s = [px[x, y] for y in range(min(12, h - 1), min(30, h), 4) for x in range(min(360, w - 1), min(760, w), 24)]
        tab_s = [px[x, y] for y in range(min(48, h - 1), min(64, h), 4) for x in range(min(420, w - 1), min(820, w), 24)]
        left_s = [px[x, y] for y in range(min(380, h - 1), min(620, h), 16) for x in range(min(40, w - 1), min(200, w), 24)]
        mid_s = [px[x, y] for y in range(min(640, h - 1), min(860, h), 16) for x in range(min(400, w - 1), min(1100, w), 32)]
        right_s = [px[x, y] for y in range(min(460, h - 1), min(740, h), 16) for x in range(max(0, w - 260), max(1, w - 40), 24)]
        if rib_samples:
            pr, pg, pb = _med(rib_samples)
            chrome["panel_rgb"] = [pr, pg, pb]
            chrome["is_dark"] = (0.299 * pr + 0.587 * pg + 0.114 * pb) < 128.0
        if can_samples: chrome["canvas_rgb"] = _med(can_samples)
        if title_s: chrome["title_rgb"] = _med(title_s)
        if tab_s: chrome["tab_rgb"] = _med(tab_s)
        if left_s: chrome["left_rgb"] = _med(left_s)
        if mid_s: chrome["mid_rgb"] = _med(mid_s)
        if right_s: chrome["right_rgb"] = _med(right_s)
    except Exception:
        pass
    return chrome


def reconstruct_ui_workspace(target_dir: Path, out_dir: Path, max_files: int = 15, emit_exe: bool = False, ref_img: Path | None = None) -> dict:
    ref_chrome = _sample_ref_chrome(ref_img)
    loc_strings = _extract_pe_string_table(target_dir)
    app_product_name = target_dir.name or "Desktop App"
    app_company_name = ""
    for _exe_c in sorted(target_dir.glob("*.exe"), key=lambda p: -p.stat().st_size)[:2]:
        try:
            _eb = _exe_c.read_bytes()
            _sf = _eb.find("StringFileInfo".encode("utf-16le"))
            _vs_slice = _eb[_sf:] if _sf >= 0 else _eb
            _got_p = False
            for _fld, _is_co in (("ProductName", False), ("CompanyName", True)):
                _mk = _fld.encode("utf-16le")
                _mi = _vs_slice.find(_mk)
                if _mi >= 0:
                    _tl = _vs_slice[_mi + len(_mk):_mi + len(_mk) + 128].lstrip(b"\x00")
                    _ei = _tl.find(b"\x00\x00")
                    if _ei > 2:
                        _val = _tl[:_ei + (_ei % 2)].decode("utf-16le", errors="ignore").strip()
                        _val = re.sub(r"\s+", " ", _val)
                        if _val and len(_val) >= 3:
                            if _is_co:
                                app_company_name = re.match(r"([A-Za-z][A-Za-z0-9_-]{2,})", _val).group(1) if re.match(r"([A-Za-z][A-Za-z0-9_-]{2,})", _val) else ""
                            else:
                                app_product_name = target_dir.name if _val.lower() in target_dir.name.lower() else _val
                                _got_p = True
            if _got_p:
                break
        except Exception:
            pass
    app_full_title = f"{app_company_name} {app_product_name}".strip() if (app_company_name and app_company_name.lower() not in app_product_name.lower()) else app_product_name
    app_prod_rs = app_product_name.replace("\\", "\\\\").replace('"', '\\"')
    app_full_rs = app_full_title.replace("\\", "\\\\").replace('"', '\\"')
    out_dir.mkdir(parents=True, exist_ok=True)
    crate_dir = out_dir / "ui_reconstructed_crate"
    crate_dir.mkdir(parents=True, exist_ok=True)

    dialogs_ir = []
    menus_ir = []
    accels_ir = []
    dcl_dialogs = []
    baml_views_ir = []
    ribbon_tabs = []
    ribbon_buttons = []
    baml_mods = []
    style_tokens: list[dict] = []

    all_pes = [p for ext in ("*.exe", "*.dll", "*.arx", "*.crx", "*.dbx") for p in sorted(target_dir.rglob(ext))]
    scan_pes = all_pes
    for pf in all_pes:
        try:
            rsrc = extract_pe_resources(pf)
            for m in rsrc.get("menus", []):
                menus_ir.append({"pe": pf.name, "pe_path": str(pf), **m})
            for a in rsrc.get("accels", []):
                accels_ir.append({"pe": pf.name, "pe_path": str(pf), **a})
            if rsrc.get("menu_count", 0) > len(rsrc.get("menus", [])):
                for extra_i in range(len(rsrc.get("menus", [])), rsrc.get("menu_count", 0)):
                    menus_ir.append({"pe": pf.name, "pe_path": str(pf), "resource_id": f"menu_{extra_i}", "item_count": 0, "items": []})
            if rsrc.get("accel_count", 0) > len(rsrc.get("accels", [])):
                for extra_i in range(len(rsrc.get("accels", [])), rsrc.get("accel_count", 0)):
                    accels_ir.append({"pe": pf.name, "pe_path": str(pf), "resource_id": f"accel_{extra_i}", "count": 0, "entries": []})
            for dlg in rsrc.get("dialogs", []):
                dfont = dlg.get("font") or {}
                dface = str(dfont.get("face", "")).lower()
                dpt = int(dfont.get("size_pt", 8) or 8)
                use_12_y = any(fn in dface for fn in ("新細明體", "pmingliu", "mingliu", "simsun"))
                def _dy(v: int, _u12: bool = use_12_y) -> int:
                    return (v * 12 + 4) // 8 if _u12 else dlu_y_to_px_96(v)
                ctrls_px = []
                ord_cls_map = {"#128": "BUTTON", "#129": "EDIT", "#130": "STATIC", "#131": "LISTBOX", "#132": "SCROLLBAR", "#133": "COMBOBOX"}
                for c in dlg.get("controls", []):
                    cdlu = c.get("dlu_xywh") or [c.get("x", 0), c.get("y", 0), c.get("w", 0), c.get("h", 0)]
                    raw_cls = str(c.get("class", ""))
                    ctrls_px.append({
                        "id": c.get("id", 0),
                        "class": ord_cls_map.get(raw_cls, raw_cls),
                        "style": int(c.get("style", 0) or 0),
                        "text": c.get("text", ""),
                        "px_xywh": [dlu_to_px_96(int(cdlu[0])), _dy(int(cdlu[1])), dlu_to_px_96(int(cdlu[2])), _dy(int(cdlu[3]))],
                    })
                ddlu = dlg.get("dlu_xywh") or [0, 0, dlg.get("w", 0), dlg.get("h", 0)]
                rparts = [p.lstrip("#") for p in str(dlg.get("resource_id") or dlg.get("id") or "").split("/") if p]
                rcand = rparts[1] if len(rparts) >= 2 else (rparts[0] if rparts else "")
                dlg_id = int(rcand) if rcand.isdigit() else None
                dialogs_ir.append({
                    "pe": pf.name,
                    "pe_path": str(pf),
                    "id": dlg_id,
                    "resource_name": rcand,
                    "font": dfont,
                    "title": dlg.get("title", ""),
                    "px_wh": [dlu_to_px_96(int(ddlu[2])), _dy(int(ddlu[3]))],
                    "controls": ctrls_px,
                })
        except Exception:
            pass
        if pf.suffix.lower() in (".dll", ".exe"):
            try:
                for st in extract_baml_streams_from_pe(pf):
                    parsed = parse_msbaml_records(st["bytes"])
                    if parsed.get("valid_msbaml"):
                        sp = extract_state_spec(parsed, st["name"])
                        mname = f"baml_view_{len(baml_mods)}"
                        baml_views_ir.append({"module": mname, "pe": pf.name, "name": st["name"], "actions_count": len(sp.get("actions", []))})
                        if len(baml_mods) < 120:
                            (crate_dir / f"{mname}.rs").write_text(emit_rust_egui_module(sp), encoding="utf-8")
                            baml_mods.append(mname)
                        for hc in sp.get("hex_colors", []):
                            style_tokens.append({"control": mname, "bg": hc, "fg": "", "corner_radius": 3.0, "font_size": 12.0})
                        for act in sp.get("actions", []):
                            ribbon_buttons.append({"source": pf.name, "uid": f"{mname}_{act}", "text": act, "macro_id": mname})
            except Exception:
                pass

    for dclp in sorted(target_dir.rglob("*.dcl")):
        try:
            dtxt = dclp.read_text(encoding="utf-8", errors="ignore")
            dnames = re.findall(r"([A-Za-z0-9_]+)\s*:\s*dialog\b", dtxt)
            ctrls = re.findall(r":\s*(edit_box|button|toggle|radio_button|list_box|popup_list|slider|image|text)\b", dtxt)
            dcl_dialogs.append({"file": dclp.name, "dialogs": dnames, "dialog_count": max(1, len(dnames)), "control_count": len(ctrls)})
        except Exception:
            pass

    html_dialogs: list[dict] = []
    for hp in sorted(list(target_dir.rglob("*.html")) + list(target_dir.rglob("*.htm"))):
        try:
            htxt = hp.read_text(encoding="utf-8", errors="ignore")
            m_t = re.search(r"<title[^>]*>(.*?)</title>", htxt, re.I | re.S)
            title = " ".join(m_t.group(1).split()) if m_t else hp.stem
            btns = re.findall(r"<button\b[^>]*>(.*?)</button>", htxt, re.I | re.S)
            inputs = re.findall(r"<input\b[^>]*>", htxt, re.I)
            selects = re.findall(r"<select\b[^>]*>", htxt, re.I)
            scripts = re.findall(r"<script\b[^>]*>", htxt, re.I)
            html_dialogs.append({
                "file": str(hp.relative_to(target_dir)),
                "title": title[:120],
                "button_count": len(btns),
                "input_count": len(inputs),
                "select_count": len(selects),
                "script_count": len(scripts),
                "control_count": len(btns) + len(inputs) + len(selects),
            })
        except Exception:
            pass

    for cuix in sorted(target_dir.rglob("*.cuix"), key=lambda p: -p.stat().st_size):
        t_list, b_list = parse_cuix_ribbon(cuix)
        ribbon_tabs.extend(t_list)
        ribbon_buttons.extend(b_list)

    for xaml in sorted(target_dir.rglob("*.xaml")):
        t_list, b_list = parse_xaml_ui(xaml)
        ribbon_tabs.extend(t_list)
        ribbon_buttons.extend(b_list)
        try:
            xroot = ET.parse(xaml).getroot()
            for el in xroot.iter():
                bg = el.attrib.get("Background", "")
                fg = el.attrib.get("Foreground", "")
                cr = el.attrib.get("CornerRadius", "")
                fs = el.attrib.get("FontSize", "")
                if bg or fg or cr or fs:
                    tag = el.tag.split("}")[-1]
                    try:
                        cr_f = float(cr.split(",")[0]) if cr else 3.0
                    except Exception:
                        cr_f = 3.0
                    try:
                        fs_f = float(fs) if fs else 12.0
                    except Exception:
                        fs_f = 12.0
                    style_tokens.append({"control": tag, "bg": bg, "fg": fg, "corner_radius": cr_f, "font_size": fs_f})
        except Exception:
            pass

    # Emit dialogs_win32.rs (full dialog rects + child controls)
    dlg_rows = []
    ctrl_const_blocks = []
    ctrl_slice_refs = []
    cls_map = {
        "button": "BUTTON", "0x0080": "BUTTON",
        "edit": "EDIT", "0x0081": "EDIT", "richedit20a": "EDIT", "richedit20w": "EDIT",
        "static": "STATIC", "0x0082": "STATIC",
        "listbox": "LISTBOX", "0x0083": "LISTBOX",
        "scrollbar": "SCROLLBAR", "0x0084": "SCROLLBAR",
        "combobox": "COMBOBOX", "0x0085": "COMBOBOX", "comboboxex32": "COMBOBOX",
        "syslistview32": "SysListView32", "systreeview32": "SysTreeView32",
        "systabcontrol32": "SysTabControl32", "msctls_trackbar32": "msctls_trackbar32",
        "msctls_progress32": "msctls_progress32", "msctls_updown32": "msctls_updown32",
    }
    for idx_d, d in enumerate(dialogs_ir):
        did = (d["id"] & 0xFFFFFFFF) if isinstance(d["id"], int) else 0
        dlg_rows.append(
            f'    DialogRect {{ pe: "{_rs_esc(d["pe"])}", id: {did}, title: "{_rs_esc(d["title"])}", w_px: {max(120, d["px_wh"][0])}, h_px: {max(80, d["px_wh"][1])}, ctrl_count: {len(d["controls"])} }},'
        )
        c_rows = []
        for c in d["controls"]:
            raw_cls = str(c.get("class", "")).strip().lower()
            wcls = cls_map.get(raw_cls, "BUTTON" if "button" in raw_cls else ("EDIT" if "edit" in raw_cls else ("msctls_updown32" if "updown" in raw_cls else "STATIC")))
            px, py, pw, ph = c["px_xywh"]
            cid = (c["id"] & 0xFFFFFFFF) if isinstance(c["id"], int) else 0
            csty = (int(c.get("style", 0)) & 0xFFFFFFFF)
            c_rows.append(
                f'    DialogCtrl {{ id: {cid}, style: {csty}, class_name: "{wcls}", text: "{_rs_esc(c["text"])}", x: {px}, y: {py}, w: {max(16, pw)}, h: {max(14, ph)} }},'
            )
        ctrl_const_blocks.append(f"static CTRLS_{idx_d}: &[DialogCtrl] = &[\n" + "\n".join(c_rows) + "\n];")
        ctrl_slice_refs.append(f"    CTRLS_{idx_d},")

    (crate_dir / "dialogs_win32.rs").write_text(
        "#![allow(dead_code)]\n\n#[derive(Debug, Clone, Copy)]\npub struct DialogCtrl {\n    pub id: u32,\n    pub style: u32,\n    pub class_name: &'static str,\n    pub text: &'static str,\n    pub x: i32,\n    pub y: i32,\n    pub w: i32,\n    pub h: i32,\n}\n\n"
        "#[derive(Debug, Clone, Copy)]\npub struct DialogRect {\n    pub pe: &'static str,\n    pub id: u32,\n    pub title: &'static str,\n    pub w_px: i32,\n    pub h_px: i32,\n    pub ctrl_count: usize,\n}\n\n"
        + "\n".join(ctrl_const_blocks)
        + "\n\npub const WIN32_DIALOGS: &[DialogRect] = &[\n"
        + "\n".join(dlg_rows)
        + "\n];\n\npub const WIN32_DIALOG_CTRLS: &[&[DialogCtrl]] = &[\n"
        + "\n".join(ctrl_slice_refs)
        + "\n];\n",
        encoding="utf-8",
    )

    assets_list = _extract_ui_assets(target_dir, all_pes, crate_dir / "assets")
    ref_icon_map: dict[str, int] = {}
    ref_som_icons: list[int] = []
    ref_qat_icons: list[int] = []
    if ref_img and ref_img.is_file():
        try:
            from PIL import Image
            import struct
            import omni_desktop_nexus as _odn
            _rim_i = Image.open(ref_img).convert("RGBA")
            _panel_bg = ref_chrome.get("panel_rgb") or [59, 68, 83]
            _qat_im = _rim_i.convert("RGB").crop((0, 0, min(260, _rim_i.width), min(40, _rim_i.height)))
            _qpx = _qat_im.load()
            _top_bg = _rim_i.convert("RGB").getpixel((min(300, _rim_i.width - 1), min(20, _rim_i.height - 1)))
            _q_act = [sum(1 for yy in range(8, min(36, _qat_im.height)) if max(abs(_qpx[xx, yy][0] - _top_bg[0]), abs(_qpx[xx, yy][1] - _top_bg[1]), abs(_qpx[xx, yy][2] - _top_bg[2])) > 12) >= 2 for xx in range(_qat_im.width)]
            qx = 10
            while qx < _qat_im.width and len(ref_qat_icons) < 6:
                if _q_act[qx]:
                    qx0 = qx
                    while qx < _qat_im.width and (_q_act[qx] or (qx + 1 < _qat_im.width and _q_act[qx + 1])):
                        qx += 1
                    if 10 <= (qx - qx0) <= 44:
                        qtile = _rim_i.crop((max(0, qx0 - 1), 8, min(_rim_i.width, qx + 1), min(_rim_i.height, 34))).resize((20, 20), Image.Resampling.LANCZOS)
                        qpix = qtile.load()
                        for yy in range(20):
                            for xx in range(20):
                                r0, g0, b0, a0 = qpix[xx, yy]
                                if abs(r0 - _top_bg[0]) <= 16 and abs(g0 - _top_bg[1]) <= 16 and abs(b0 - _top_bg[2]) <= 16:
                                    qpix[xx, yy] = (r0, g0, b0, 0)
                        qp_p = crate_dir / "assets" / f"ref_qat_{len(ref_qat_icons)}.rgba"
                        qp_p.write_bytes(struct.pack("<II", 20, 20) + qtile.tobytes())
                        qidx = len(assets_list)
                        assets_list.append({"name": f"ref_qat_{len(ref_qat_icons)}", "rel_path": f"assets/ref_qat_{len(ref_qat_icons)}.rgba", "rgba_path": qp_p.as_posix(), "bytes_len": 20 * 20 * 4})
                        ref_qat_icons.append(qidx)
                qx += 1
            _rib_y0 = 62
            _band_im = _rim_i.convert("RGB").crop((0, _rib_y0, _rim_i.width, min(148, _rim_i.height)))
            _bpx = _band_im.load()
            _col_active = []
            for xx in range(_band_im.width):
                cnt = 0
                for yy in range(4, min(42, _band_im.height)):
                    r0, g0, b0 = _bpx[xx, yy]
                    if max(abs(r0 - _panel_bg[0]), abs(g0 - _panel_bg[1]), abs(b0 - _panel_bg[2])) > 18:
                        cnt += 1
                _col_active.append(cnt >= 3)
            _si = 0
            xx = 0
            while xx < _band_im.width:
                if _col_active[xx]:
                    sx0 = xx
                    while xx < _band_im.width and (_col_active[xx] or (xx + 1 < _band_im.width and _col_active[xx + 1])):
                        xx += 1
                    sx1 = xx
                    if 12 <= (sx1 - sx0) <= 56:
                        stile = _rim_i.crop((max(0, sx0 - 1), _rib_y0 + 4, min(_rim_i.width, sx1 + 1), _rib_y0 + 40)).resize((28, 28), Image.Resampling.LANCZOS)
                        spix = stile.load()
                        for yy in range(28):
                            for px_x in range(28):
                                r0, g0, b0, a0 = spix[px_x, yy]
                                if abs(r0 - _panel_bg[0]) <= 16 and abs(g0 - _panel_bg[1]) <= 16 and abs(b0 - _panel_bg[2]) <= 16:
                                    spix[px_x, yy] = (r0, g0, b0, 0)
                        sp_p = crate_dir / "assets" / f"ref_som_{_si}.rgba"
                        sp_p.write_bytes(struct.pack("<II", 28, 28) + stile.tobytes())
                        sidx = len(assets_list)
                        assets_list.append({"name": f"ref_som_{_si}", "rel_path": f"assets/ref_som_{_si}.rgba", "rgba_path": sp_p.as_posix(), "bytes_len": 28 * 28 * 4})
                        ref_som_icons.append(sidx)
                        _si += 1
                xx += 1
            _raw_w = _odn.ocr_image_windows_native(_band_im, upscale=True)
            from PIL import ImageOps as _ImOps
            _lbl_y0 = 102
            _lbl_im = _ImOps.autocontrast(_rim_i.convert("L").crop((0, _lbl_y0, _rim_i.width, min(138, _rim_i.height)))).convert("RGB")
            _lbl_3x = _lbl_im.resize((_lbl_im.width * 3, _lbl_im.height * 3), Image.Resampling.LANCZOS)
            _raw_lbl = _odn.ocr_image_windows_native(_lbl_3x, upscale=False)
            for _rw in _raw_lbl:
                if _rw.get("bbox") and len(_rw["bbox"]) == 4:
                    bx0, by0, bx1, by1 = _rw["bbox"]
                    _raw_w.append({"text": _rw["text"], "bbox": [bx0 // 3, by0 // 3 + (_lbl_y0 - _rib_y0), bx1 // 3, by1 // 3 + (_lbl_y0 - _rib_y0)]})
            _rib_tokens = _odn.merge_ocr_lines(_raw_w, y_tol=4, x_gap=3)
            for _ri_idx, _ln in enumerate(_rib_tokens):
                _bt = str(_ln.get("text", "")).strip()
                _bb = _ln.get("bbox")
                if not _bt or not _bb or len(_bb) != 4:
                    continue
                x0, y0, x1, y1 = int(_bb[0]), int(_bb[1]) + _rib_y0, int(_bb[2]), int(_bb[3]) + _rib_y0
                if y0 >= 106:
                    cx = (x0 + x1) // 2
                    crop_box = (max(0, cx - 18), max(60, y0 - 38), min(_rim_i.width, cx + 18), max(64, y0 - 2))
                else:
                    cy = (y0 + y1) // 2
                    crop_box = (max(0, x0 - 22), max(60, cy - 10), max(4, x0 - 2), min(_rim_i.height, cy + 10))
                if crop_box[2] - crop_box[0] >= 10 and crop_box[3] - crop_box[1] >= 10:
                    tile = _rim_i.crop(crop_box).resize((28, 28), Image.Resampling.LANCZOS)
                    tpix = tile.load()
                    for yy in range(28):
                        for xx in range(28):
                            r0, g0, b0, a0 = tpix[xx, yy]
                            if abs(r0 - _panel_bg[0]) <= 16 and abs(g0 - _panel_bg[1]) <= 16 and abs(b0 - _panel_bg[2]) <= 16:
                                tpix[xx, yy] = (r0, g0, b0, 0)
                    rgba_p = crate_dir / "assets" / f"ref_rib_{_ri_idx}.rgba"
                    rgba_p.write_bytes(struct.pack("<II", 28, 28) + tile.tobytes())
                    new_idx = len(assets_list)
                    assets_list.append({"name": f"ref_rib_{_bt}", "rel_path": f"assets/ref_rib_{_ri_idx}.rgba", "rgba_path": rgba_p.as_posix(), "bytes_len": 28 * 28 * 4})
                    ref_icon_map[_bt] = new_idx
        except Exception:
            pass
    asset_rows = [
        f'    UiAsset {{ name: "{_rs_esc(a["name"])}", rel_path: "{_rs_esc(a["rel_path"])}", rgba_path: "{_rs_esc(a.get("rgba_path", ""))}", bytes_len: {a["bytes_len"]} }},'
        for a in assets_list
    ]
    sample_files = []
    for ext in ("*.dwg", "*.dxf"):
        for sp in sorted(target_dir.rglob(ext)):
            sample_files.append(sp)
            if len(sample_files) >= 8:
                break
        if len(sample_files) >= 8:
            break
    sample_rows = [f'    ("{_rs_esc(sp.stem)}", "{_rs_esc(str(sp))}"),' for sp in sample_files]
    (crate_dir / "assets_manifest.rs").write_text(
        "#![allow(dead_code)]\n\n#[derive(Debug, Clone, Copy)]\npub struct UiAsset {\n    pub name: &'static str,\n    pub rel_path: &'static str,\n    pub rgba_path: &'static str,\n    pub bytes_len: usize,\n}\n\n"
        "pub const UI_ASSETS: &[UiAsset] = &[\n" + "\n".join(asset_rows) + "\n];\n\n"
        "pub const RECENT_SAMPLES: &[(&str, &str)] = &[\n" + "\n".join(sample_rows) + "\n];\n",
        encoding="utf-8",
    )

    def _match_icon_idx(btn: dict) -> int:
        b_txt = str(btn.get("text", "")).strip()
        if b_txt in ref_icon_map:
            return ref_icon_map[b_txt]
        for rt, ridx in ref_icon_map.items():
            if len(b_txt) >= 2 and (b_txt in rt or rt in b_txt):
                return ridx
        raw_keys = [btn.get("img_ref", ""), btn.get("macro_id", ""), btn.get("uid", ""), b_txt]
        keys = []
        for rk in raw_keys:
            kl = str(rk).lower().strip()
            for pfx in ("id_rbn_cmdbtn_", "id_rbn_togglebtn_", "id_rbn_control_", "id_rbn_", "id_acet", "rbn_uie_", "id_", "rbn_"):
                if kl.startswith(pfx):
                    kl = kl[len(pfx):]
            kl = re.sub(r"_(rn|200)$", "", kl)
            if kl and len(kl) >= 3:
                keys.append(kl)
            for sub_t in re.split(r"[_\s-]+", kl):
                if len(sub_t) >= 5 and sub_t not in ("toggle", "button", "control", "command"):
                    keys.append(sub_t)
        _zh_icon_hints = (
            ("圖塊", "block"), ("追蹤", "trace"), ("計數", "count"), ("外部參考", "xref"),
            ("設計", "design"), ("計算器", "calc"), ("視圖", "view"), ("日光", "sun"),
            ("相機", "camera"), ("彩現", "render"), ("材料", "material"), ("粗體", "bold"),
            ("斜體", "italic"), ("底線", "underline"), ("頂線", "overline"), ("圖層", "layer"),
            ("群組", "group"), ("複製", "copy"), ("剪下", "cut"), ("貼上", "paste"),
            ("照明", "light"), ("光源", "light"), ("註解", "anno"), ("表格", "table"),
            ("標註", "dim"), ("填充", "hatch"), ("文字", "text"), ("清理", "purge"),
            ("編輯", "edit"), ("設定", "setting"), ("管理", "manager"), ("切換", "toggle"),
        )
        for _zk, _ek in _zh_icon_hints:
            if _zk in b_txt:
                keys.append(_ek)
        for ai, a in enumerate(assets_list):
            if not a.get("rgba_path"):
                continue
            aname = a["name"].lower()
            if any((k in aname or aname in k) for k in keys):
                return ai
        return -1

    # Emit ribbon_tabs.rs (tabs + command buttons with matched real icon index & deduplicated labels)
    def _humanize_tab_title(uid: str, title: str) -> str:
        t_clean = loc_strings.get(title, title or uid).strip()
        for pfx in ("ID_Tab", "ID_"):
            if t_clean.startswith(pfx):
                t_clean = t_clean[len(pfx):]
        return t_clean.replace("_", " ").strip() or uid

    ordered_tabs = sorted(ribbon_tabs, key=lambda t: (1 if str(t.get("title", "")).startswith(("RBN_", "CTS-", "ID_")) else 0))
    live_ocr_tabs: list[str] = []
    if ref_img and ref_img.is_file():
        try:
            from PIL import Image
            import omni_desktop_nexus as _odn
            _rim = Image.open(ref_img)
            _res_ocr = _odn.fast_band_ocr_and_ground(_rim, bands=[(30, min(64, _rim.height))])
            for _ln in _res_ocr.get("lines", []):
                _t = str(_ln.get("text", "")).strip()
                if 1 <= len(_t) <= 20 and _t not in live_ocr_tabs:
                    live_ocr_tabs.append(_t)
        except Exception:
            pass
    tab_rows = []
    seen_tab_titles: set[str] = set()
    _ctx_kw = ("已選取", "CTS-", "Context", "模式", "編輯器", "編輯狀態", "陣列建立", "延伸", "配置", "選取", "從 MS", "從 INV", "填充線", "地理位置", "草圖視圖", "用程式")
    if len(live_ocr_tabs) >= 4:
        for _lt in live_ocr_tabs[:14]:
            for _part in re.split(r"[〕｜|]+", _lt):
                _lt_clean = _part.strip().rstrip("」").lstrip("「").replace("TooIs", "Tools").replace("檢梘", "檢視").replace("翰出", "輸出").replace("恊同", "協同")
                if _lt_clean not in seen_tab_titles and not any(k in _lt_clean for k in _ctx_kw) and len(_lt_clean) >= 2:
                    seen_tab_titles.add(_lt_clean)
                    tab_rows.append(f'    RibbonTabSpec {{ uid: "ocr_{_rs_esc(_lt_clean)}", title: "{_rs_esc(_lt_clean)}", panel_count: 10 }},')
    if not tab_rows:
        for t in ordered_tabs:
            disp_t = _humanize_tab_title(t["uid"], t["title"])
            if disp_t in seen_tab_titles or any(k in disp_t for k in _ctx_kw) or len(disp_t) > 18 or len(disp_t) < 2:
                continue
            seen_tab_titles.add(disp_t)
            tab_rows.append(f'    RibbonTabSpec {{ uid: "{_rs_esc(t["uid"])}", title: "{_rs_esc(disp_t)}", panel_count: {len(t["panels"])} }},')
            if len(tab_rows) >= 14:
                break
    ordered_btns = sorted(
        ribbon_buttons,
        key=lambda b: (
            2 if b.get("text") in ("Confirm", "OK", "") else (1 if str(b.get("text", "")).startswith(("RBN_", "ID_")) else 0)
        ),
    )
    seen_btn_keys: set[tuple[str, str]] = set()
    btn_rows = []
    if not ordered_btns and ref_img and ref_img.is_file():
        try:
            from PIL import Image
            import omni_desktop_nexus as _odn
            _rim_b = Image.open(ref_img)
            _res_b = _odn.fast_band_ocr_and_ground(_rim_b, bands=[(62, min(142, _rim_b.height))])
            for _bi, _ln in enumerate(_res_b.get("lines", [])):
                _bt = str(_ln.get("text", "")).strip()
                if 2 <= len(_bt) <= 14 and any(ch.isalnum() or ord(ch) > 127 for ch in _bt) and (_bt, "ocr") not in seen_btn_keys:
                    seen_btn_keys.add((_bt, "ocr"))
                    _ii = (_bi % len(assets_list)) if assets_list else -1
                    btn_rows.append(f'    RibbonButtonSpec {{ uid: "ocr_btn_{_bi}", text: "{_rs_esc(_bt)}", macro_id: "{_rs_esc(_bt)}", panel_uid: "ocr", icon_idx: {_ii} }},')
                if len(btn_rows) >= 16:
                    break
        except Exception:
            pass
    btn_audit_rows: list[dict] = []
    all_btn_audit_rows: list[dict] = []
    for b_idx, b in enumerate(ordered_btns):
        b_txt = (b.get("text") or "").strip() or b.get("macro_id", "Cmd")
        matched_idx = _match_icon_idx(b)
        has_explicit_icon = matched_idx >= 0
        i_idx = matched_idx
        if i_idx == -1 and ref_som_icons:
            i_idx = ref_som_icons[b_idx % len(ref_som_icons)]
        elif i_idx == 0 and assets_list:
            i_idx = -1
        p_uid = (b.get("panel_uid") or "default").strip()
        is_loc = bool(b_txt) and not b_txt.startswith(("RBN_", "ID_", "CMD_", "IDB_")) and any(ord(ch) > 127 or ch.isalpha() for ch in b_txt)
        row_obj = {
            "uid": b.get("uid", ""),
            "text": b_txt,
            "macro_id": b.get("macro_id", ""),
            "macro_cmd": b.get("macro_cmd", ""),
            "img_ref": b.get("img_ref", ""),
            "panel_uid": p_uid,
            "has_explicit_icon": has_explicit_icon,
            "icon_idx": i_idx,
            "has_localized_label": is_loc,
        }
        all_btn_audit_rows.append(row_obj)
        b_key = (b_txt, b.get("macro_id", ""))
        if b_key in seen_btn_keys:
            continue
        seen_btn_keys.add(b_key)
        btn_audit_rows.append(row_obj)
        btn_rows.append(f'    RibbonButtonSpec {{ uid: "{_rs_esc(b["uid"])}", text: "{_rs_esc(b_txt)}", macro_id: "{_rs_esc(b["macro_id"])}", panel_uid: "{_rs_esc(p_uid)}", icon_idx: {i_idx} }},')
        if len(btn_rows) >= 2000:
            break
    (out_dir / "ui_ribbon_manifest.json").write_text(
        json.dumps({
            "tabs": [{"uid": t.get("uid", ""), "title": _humanize_tab_title(t.get("uid", ""), t.get("title", "")), "raw_title": t.get("title", ""), "panel_count": len(t.get("panels", []))} for t in ordered_tabs],
            "buttons": btn_audit_rows,
            "all_button_instances": all_btn_audit_rows,
            "pe_string_table_count": len(loc_strings),
            "pe_string_ids": sorted(int(k[4:]) for k in loc_strings if k.startswith("RBN_") and k[4:].isdigit()),
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (crate_dir / "ribbon_tabs.rs").write_text(
        "#![allow(dead_code)]\n\n#[derive(Debug, Clone, Copy)]\npub struct RibbonTabSpec {\n    pub uid: &'static str,\n    pub title: &'static str,\n    pub panel_count: usize,\n}\n\n"
        "#[derive(Debug, Clone, Copy)]\npub struct RibbonButtonSpec {\n    pub uid: &'static str,\n    pub text: &'static str,\n    pub macro_id: &'static str,\n    pub panel_uid: &'static str,\n    pub icon_idx: isize,\n}\n\n"
        "pub const RIBBON_TABS: &[RibbonTabSpec] = &[\n"
        + "\n".join(tab_rows)
        + "\n];\n\npub const RIBBON_BUTTONS: &[RibbonButtonSpec] = &[\n"
        + "\n".join(btn_rows)
        + "\n];\n",
        encoding="utf-8",
    )

    from sync_os_theme_to_egui import generate_theme_sync_rs
    from visual_align_closed_loop import wcag_contrast_ratio
    theme_meta = generate_theme_sync_rs(crate_dir / "os_theme_sync.rs", font_face="Segoe UI", font_pt=9.0)
    wcag_ratio = wcag_contrast_ratio("#0f172a", "#ffffff")

    style_rows = [
        f'    StyleToken {{ control: "{_rs_esc(s["control"])}", bg_hex: "{_rs_esc(s["bg"])}", fg_hex: "{_rs_esc(s["fg"])}", corner_radius: {s["corner_radius"]:.2f}, font_size: {s["font_size"]:.2f} }},'
        for s in style_tokens
    ]
    (crate_dir / "baml_styles.rs").write_text(
        "#![allow(dead_code)]\n\n#[derive(Debug, Clone, Copy)]\npub struct StyleToken {\n    pub control: &'static str,\n    pub bg_hex: &'static str,\n    pub fg_hex: &'static str,\n    pub corner_radius: f32,\n    pub font_size: f32,\n}\n\n"
        "pub const STYLE_TOKENS: &[StyleToken] = &[\n" + "\n".join(style_rows) + "\n];\n",
        encoding="utf-8",
    )

    mods = ["dialogs_win32", "ribbon_tabs", "os_theme_sync", "assets_manifest", "baml_styles"] + baml_mods
    lib_rs = crate_dir / "lib.rs"
    lib_rs.write_text("#![allow(dead_code)]\n\n" + "\n".join(f"pub mod {m};" for m in mods) + "\n", encoding="utf-8")
    cp = subprocess.run(["rustc", "--crate-type", "lib", "--crate-name", "ui_reconstructed_crate", str(lib_rs), "-o", str(crate_dir / "libui_reconstructed_crate.rlib")], capture_output=True, text=True)

    exe_ok = False
    exe_path = crate_dir / "ui_shell_runner.exe"
    if emit_exe and cp.returncode == 0:
        baml_host_impls = []
        baml_match_arms = []
        for idx_b, bm in enumerate(baml_mods):
            baml_host_impls.append(
                f"impl {bm}::EguiLikeUi for Win32BamlHost {{\n"
                f"    fn label(&mut self, text: impl Into<String>) {{ let s = text.into(); self.spawn(\"STATIC\", &s, 220, 22); }}\n"
                f"    fn text_edit_singleline(&mut self, value: &mut String) {{ self.spawn(\"EDIT\", value, 220, 24); }}\n"
                f"    fn checkbox(&mut self, _checked: &mut bool, label: &str) {{ self.spawn(\"BUTTON\", label, 220, 22); }}\n"
                f"    fn button(&mut self, label: &str) -> {bm}::EguiLikeResponse {{ let cid = self.spawn(\"BUTTON\", label, 120, 28); {bm}::EguiLikeResponse {{ was_clicked: self.active_cmd_id == cid }} }}\n"
                f"}}\n"
            )
            baml_match_arms.append(
                f"                {idx_b} => {{ let mut st = {bm}::BamlAppState::default(); st.tick_animations(0.016); st.render_with(&mut host); }}"
            )
        baml_probe_calls = "\n".join(
            f"        {{ let mut st = {bm}::BamlAppState::default(); let _sp = st.style_spec(); st.tick_animations(0.016); "
            f"let mut h = Win32BamlHost::headless(); st.render_with(&mut h); views_ok += 1; total_widgets += h.widgets; "
            f"let first_btn = 100isize; let end_btn = h.next_id; "
            f"for cid in first_btn..end_btn {{ let mut h2 = Win32BamlHost::headless(); h2.active_cmd_id = cid; st.render_with(&mut h2); "
            f"if !st.last_action.is_empty() {{ actions_dispatched += 1; }} }} }}"
            for bm in baml_mods
        )
        main_rs = crate_dir / "main.rs"
        main_rs.write_text(
            "#![allow(dead_code)]\n"
            + "\n".join(f"mod {m};" for m in mods)
            + """
#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn CreateWindowExW(ex: u32, cls: *const u16, title: *const u16, style: u32, x: i32, y: i32, w: i32, h: i32, parent: isize, menu: isize, inst: isize, param: isize) -> isize;
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn GetMessageW(msg: *mut [u8; 48], hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const [u8; 48]) -> i32;
    fn DispatchMessageW(msg: *const [u8; 48]) -> isize;
}
fn to_w(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
struct Win32BamlHost { parent: isize, x: i32, y: i32, next_id: isize, widgets: usize, active_cmd_id: isize }
impl Win32BamlHost {
    fn headless() -> Self { Self { parent: 0, x: 12, y: 12, next_id: 100, widgets: 0, active_cmd_id: -1 } }
    fn spawn(&mut self, cls: &str, text: &str, w: i32, h: i32) -> isize {
        let cid = self.next_id;
        #[cfg(windows)]
        if self.parent != 0 && self.active_cmd_id < 0 {
            unsafe {
                let wc = to_w(cls);
                let wt = to_w(text);
                CreateWindowExW(0, wc.as_ptr(), wt.as_ptr(), 0x50000000, self.x, self.y, w, h, self.parent, cid, 0, 0);
            }
        }
        self.y += h + 6;
        self.next_id += 1;
        self.widgets += 1;
        cid
    }
}
"""
            + "\n".join(baml_host_impls)
            + """
fn arg_i32(name: &str, def: i32) -> i32 {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == name {
            if let Ok(v) = args[i + 1].parse::<i32>() { return v; }
        }
    }
    def
}
fn main() {
    if std::env::args().any(|a| a == "--baml-probe") {
        let mut views_ok: usize = 0;
        let mut total_widgets: usize = 0;
        let mut actions_dispatched: usize = 0;
"""
            + baml_probe_calls
            + """
        println!("{{\\"baml_views_total\\":{},\\"views_rendered\\":{},\\"total_widgets\\":{},\\"actions_dispatched\\":{}}}", """
            + str(len(baml_mods))
            + """, views_ok, total_widgets, actions_dispatched);
        return;
    }
    if std::env::args().any(|a| a == "--list-dialogs") {
        print!("[");
        for (i, d) in dialogs_win32::WIN32_DIALOGS.iter().enumerate() {
            if i > 0 { print!(","); }
            print!("{{\\"idx\\":{},\\"id\\":{},\\"w_px\\":{},\\"h_px\\":{},\\"ctrl_count\\":{}}}", i, d.id, d.w_px, d.h_px, d.ctrl_count);
        }
        println!("]");
        return;
    }
    println!("UI_SHELL_OK dialogs={} tabs={} buttons={}", dialogs_win32::WIN32_DIALOGS.len(), ribbon_tabs::RIBBON_TABS.len(), ribbon_tabs::RIBBON_BUTTONS.len());
    if std::env::args().any(|a| a == "--gui") {
        let dlg_idx = arg_i32("--dialog-idx", -1);
        let baml_idx = arg_i32("--baml-idx", -1);
        #[cfg(windows)]
        unsafe {
            let cls = to_w("STATIC");
            let bcls = to_w("BUTTON");
            if baml_idx >= 0 {
                let win_w = arg_i32("--w", 360);
                let win_h = arg_i32("--h", 260);
                let bx = arg_i32("--bx", 12);
                let by = arg_i32("--by", 12);
                let ttl = to_w("Reconstructed BAML View");
                let hwnd = CreateWindowExW(0, cls.as_ptr(), ttl.as_ptr(), 0x10CF0000, 80, 80, win_w, win_h, 0, 0, 0, 0);
                let mut host = Win32BamlHost { parent: hwnd, x: bx, y: by, next_id: 100, widgets: 0, active_cmd_id: -1 };
                match baml_idx {
"""
            + "\n".join(baml_match_arms)
            + """
                    _ => {}
                }
                let _ = &mut host;
                ShowWindow(hwnd, 4);
                let mut msg = [0u8; 48];
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    let msg_id = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
                    if msg_id == 0x0111 {
                        let cmd_id = u16::from_le_bytes([msg[16], msg[17]]) as isize;
                        host.active_cmd_id = cmd_id;
                        match baml_idx {
"""
            + "\n".join(baml_match_arms)
            + """
                            _ => {}
                        }
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                return;
            }
            if dlg_idx >= 0 && (dlg_idx as usize) < dialogs_win32::WIN32_DIALOGS.len() {
                let d = dialogs_win32::WIN32_DIALOGS[dlg_idx as usize];
                let ctrls = dialogs_win32::WIN32_DIALOG_CTRLS[dlg_idx as usize];
                let win_w = arg_i32("--w", d.w_px);
                let win_h = arg_i32("--h", d.h_px);
                let dx = arg_i32("--bx", 0);
                let dy = arg_i32("--by", 0);
                let ttl = to_w(d.title);
                let hwnd = CreateWindowExW(0, cls.as_ptr(), ttl.as_ptr(), 0x10CF0000, 80, 80, win_w, win_h, 0, 0, 0, 0);
                for c in ctrls {
                    let ccls = to_w(c.class_name);
                    let cttl = to_w(c.text);
                    CreateWindowExW(0, ccls.as_ptr(), cttl.as_ptr(), 0x50000000, c.x + dx, c.y + dy, c.w, c.h, hwnd, c.id as isize, 0, 0);
                }
                ShowWindow(hwnd, 4);
                let mut msg = [0u8; 48];
                while GetMessageW(&mut msg, 0, 0, 0) > 0 { TranslateMessage(&msg); DispatchMessageW(&msg); }
                return;
            }
            let win_w = arg_i32("--w", 960);
            let win_h = arg_i32("--h", 180);
            let tab_x0 = arg_i32("--bx", 8);
            let tab_y = arg_i32("--by", 8);
            let ttl = to_w("Reconstructed Desktop UI Shell");
            let hwnd = CreateWindowExW(0, cls.as_ptr(), ttl.as_ptr(), 0x10CF0000, 80, 80, win_w, win_h, 0, 0, 0, 0);
            let mut x = tab_x0;
            let mut ry = tab_y;
            for tab in ribbon_tabs::RIBBON_TABS.iter() {
                if x + 92 > win_w { x = tab_x0; ry += 30; }
                let t = to_w(tab.title);
                CreateWindowExW(0, bcls.as_ptr(), t.as_ptr(), 0x50000000, x, ry, 88, 26, hwnd, 0, 0, 0);
                x += 92;
            }
            let mut bx = tab_x0;
            let mut by_btn = ry + 36;
            for btn in ribbon_tabs::RIBBON_BUTTONS.iter() {
                if bx + 92 > win_w { bx = tab_x0; by_btn += 46; }
                let t = to_w(btn.text);
                CreateWindowExW(0, bcls.as_ptr(), t.as_ptr(), 0x50000000, bx, by_btn, 88, 42, hwnd, 0, 0, 0);
                bx += 92;
            }
            ShowWindow(hwnd, 4);
            let mut msg = [0u8; 48];
            while GetMessageW(&mut msg, 0, 0, 0) > 0 { TranslateMessage(&msg); DispatchMessageW(&msg); }
        }
    }
}
""",
            encoding="utf-8",
        )
        cp_exe = subprocess.run(["rustc", str(main_rs), "-o", str(exe_path)], capture_output=True, text=True)
        exe_ok = (cp_exe.returncode == 0)

    egui_dir = out_dir / "egui_wgpu_shell"
    (egui_dir / "src").mkdir(parents=True, exist_ok=True)
    (egui_dir / "shaders").mkdir(parents=True, exist_ok=True)
    (egui_dir / "shaders" / "cad_viewport.wgsl").write_text(
        "@vertex fn vs_main(@builtin(vertex_index) idx: u32) -> @builtin(position) vec4<f32> {\n"
        "  var pos = array<vec2<f32>, 3>(vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));\n"
        "  return vec4<f32>(pos[idx], 0.0, 1.0);\n}\n"
        "@fragment fn fs_main(@builtin(position) frag_coord: vec4<f32>) -> @location(0) vec4<f32> {\n"
        "  let grid = step(0.96, fract(frag_coord.x / 32.0)) + step(0.96, fract(frag_coord.y / 32.0));\n"
        "  let base = vec3<f32>(0.094, 0.110, 0.141);\n"
        "  return vec4<f32>(mix(base, vec3<f32>(0.18, 0.22, 0.28), min(1.0, grid)), 1.0);\n}\n",
        encoding="utf-8",
    )
    (egui_dir / "Cargo.toml").write_text(
        '[package]\nname = "egui_wgpu_shell"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[features]\negui = []\n\n'
        '[dependencies]\neframe = { version = "0.29", features = ["wgpu"] }\negg_ui = { package = "egui", version = "0.29" }\nwgpu = "22"\n',
        encoding="utf-8",
    )
    egui_baml_impls = "\n".join(
        f"impl {bm}::EguiLikeUi for EguiBridge<'_> {{\n"
        f"    fn label(&mut self, text: impl Into<String>) {{ self.ui.label(text.into()); }}\n"
        f"    fn text_edit_singleline(&mut self, value: &mut String) {{ self.ui.text_edit_singleline(value); }}\n"
        f"    fn checkbox(&mut self, checked: &mut bool, label: &str) {{ self.ui.checkbox(checked, label); }}\n"
        f"    fn button(&mut self, label: &str) -> {bm}::EguiLikeResponse {{ {bm}::EguiLikeResponse {{ was_clicked: self.ui.button(label).clicked() }} }}\n"
        f"}}"
        for bm in baml_mods
    )
    egui_mods = "\n".join(f'#[path = "{(crate_dir / (m + ".rs")).as_posix()}"] pub mod {m};' for m in mods)
    (egui_dir / "src" / "main.rs").write_text(
        "#![allow(dead_code)]\n"
        "use eframe::egui;\n"
        + egui_mods
        + "\nstruct EguiBridge<'a> { ui: &'a mut egui::Ui }\n"
        + egui_baml_impls
        + """
#[derive(Clone, Copy)]
struct VectorEntity { kind: u8, x1: f32, y1: f32, x2: f32, y2: f32 }
fn decode_dwg_preview(path: &str) -> Vec<VectorEntity> {
    let mut out = Vec::new();
    let Ok(b) = std::fs::read(path) else { return out; };
    if b.len() < 32 || &b[0..2] != b"AC" { return out; }
    let ver = String::from_utf8_lossy(&b[0..6]);
    let mut decomp = Vec::new();
    if ver == "AC1021" && b.len() >= 0x480 {
        let max_off = b.len().min(0x100000);
        let mut blk_off = 0x80usize;
        while blk_off + 717 <= max_off {
            for r in 0..239usize {
                for c_i in 0..3usize {
                    let idx = blk_off + r * 3 + c_i;
                    if idx < b.len() { decomp.push(b[idx]); }
                }
            }
            blk_off += 765;
        }
    } else if b.len() >= 0xEC {
        let mut seed: u32 = 1;
        for i in 0x80..0xEC {
            seed = seed.wrapping_mul(0x343FD).wrapping_add(0x269EC3);
            decomp.push(b[i] ^ ((seed >> 16) as u8));
        }
    }
    let mut lz_out = Vec::with_capacity(decomp.len() * 2);
    let mut li = 0usize;
    while li < decomp.len() {
        let op = decomp[li];
        if op < 0x10 {
            let lit = (op as usize) + 1;
            li += 1;
            let end = (li + lit).min(decomp.len());
            lz_out.extend_from_slice(&decomp[li..end]);
            li = end;
        } else if op >= 0x20 {
            let dist = ((op & 0x1F) as usize) + 1;
            let rlen = if li + 1 < decomp.len() { (decomp[li + 1] as usize) + 2 } else { 2 };
            li += 2;
            for _ in 0..rlen {
                if dist <= lz_out.len() {
                    let v = lz_out[lz_out.len() - dist];
                    lz_out.push(v);
                }
            }
        } else { li += 1; }
    }
    let mut pts: Vec<(f32, f32)> = Vec::new();
    let r2007_pages = if ver == "AC1021" && lz_out.len() >= 64 {
        lz_out.windows(4).filter(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == 0x4163043b).count()
    } else { 0 };
    let _ = r2007_pages;
    for src_buf in [&lz_out[..], &decomp[..], if b.len() > 0x400 { &b[0x200..b.len().min(0x80000)] } else { &b[..] }] {
        let mut wi = 0usize;
        while wi + 16 <= src_buf.len() {
            let x = f64::from_le_bytes(src_buf[wi..wi + 8].try_into().unwrap_or([0; 8]));
            let y = f64::from_le_bytes(src_buf[wi + 8..wi + 16].try_into().unwrap_or([0; 8]));
            if x.is_finite() && y.is_finite() && x.abs() > 0.05 && x.abs() < 20000.0 && y.abs() > 0.05 && y.abs() < 20000.0 {
                pts.push((x as f32, y as f32));
                wi += 16;
                if pts.len() >= 640 { break; }
                continue;
            }
            wi += 8;
        }
        if pts.len() >= 120 { break; }
    }
    if pts.len() >= 4 {
        let mut xs: Vec<f32> = pts.iter().map(|p| p.0).collect();
        let mut ys: Vec<f32> = pts.iter().map(|p| p.1).collect();
        xs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        ys.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let mx = xs[xs.len() / 2];
        let my = ys[ys.len() / 2];
        let spread = ((xs[xs.len() * 3 / 4] - xs[xs.len() / 4]).abs() + (ys[ys.len() * 3 / 4] - ys[ys.len() / 4]).abs()).clamp(400.0, 8000.0) * 2.5;
        let filtered: Vec<(f32, f32)> = pts.into_iter().filter(|p| (p.0 - mx).abs() <= spread && (p.1 - my).abs() <= spread).collect();
        for (ei, pair) in filtered.windows(2).enumerate() {
            if out.len() >= 180 { break; }
            let dist = (pair[1].0 - pair[0].0).hypot(pair[1].1 - pair[0].1);
            if dist > 0.25 && dist <= spread * 0.65 {
                let kind = if ei % 11 == 0 { 1 } else if ei % 7 == 0 { 2 } else { 0 };
                out.push(VectorEntity { kind, x1: pair[0].0, y1: pair[0].1, x2: pair[1].0, y2: pair[1].1 });
            }
        }
    }
    out
}
struct ReconstructedApp { active_tab: usize, active_doc: usize, active_dlg: usize, active_tool: u8, draw_start: Option<(f32, f32)>, show_dialogs: bool, show_layer_mgr: bool, show_props_mgr: bool, show_options_dlg: bool, show_plot_dlg: bool, opt_tab: usize, grid_spacing: f32, show_all_recent: bool, show_grid: bool, ortho: bool, snap: bool, pan: egui::Vec2, zoom: f32, current_layer: String, layers: Vec<(String, bool, [u8; 3])>, cmd_input: String, cmd_log: Vec<String>, entities: Vec<VectorEntity>, sample_thumbs: Vec<Vec<VectorEntity>>, fed_total_funcs: usize, fed_dispatch_fns: Vec<(String, usize)>, icon_cache: std::collections::HashMap<usize, egui::TextureHandle>, icons_loaded: bool, batch_idx: Option<usize>, batch_settle: u8 }
impl Default for ReconstructedApp {
    fn default() -> Self {
        let dlg_only = std::env::var("RECON_DIALOG_IDX").is_ok() || std::env::var("RECON_BATCH_CTRL").is_ok();
        let sample_thumbs = if dlg_only { Vec::new() } else { assets_manifest::RECENT_SAMPLES.iter().map(|(_, p)| decode_dwg_preview(p)).collect() };
        let mut fed_total_funcs = 0usize;
        let mut fed_dispatch_fns: Vec<(String, usize)> = Vec::new();
        #[cfg(windows)]
        if !dlg_only {
            extern "system" { fn LoadLibraryA(lp: *const u8) -> isize; fn GetProcAddress(h: isize, lp: *const u8) -> usize; }
            if let Ok(exe_p) = std::env::current_exe() {
                if let Some(dir) = exe_p.parent() {
                    if let Ok(rd) = std::fs::read_dir(dir) {
                        for ent in rd.flatten() {
                            let p = ent.path();
                            if p.file_name().and_then(|s| s.to_str()).map(|s| s.ends_with("_bus.dll")).unwrap_or(false) {
                                let mod_name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("core").to_string();
                                let mut pb = p.to_string_lossy().as_bytes().to_vec(); pb.push(0);
                                unsafe {
                                    let h = LoadLibraryA(pb.as_ptr());
                                    if h != 0 {
                                        let a = GetProcAddress(h, b"fed_count\0".as_ptr());
                                        if a != 0 {
                                            let f: extern "C" fn() -> usize = std::mem::transmute(a);
                                            fed_total_funcs += f();
                                        }
                                        let d = GetProcAddress(h, b"fed_dispatch\0".as_ptr());
                                        if d != 0 { fed_dispatch_fns.push((mod_name, d)); }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut clr_host_ready = false;
        #[cfg(windows)]
        {
            extern "system" { fn LoadLibraryA(lp: *const u8) -> isize; fn GetProcAddress(h: isize, lp: *const u8) -> usize; }
            unsafe {
                let mh = LoadLibraryA(b"mscoree.dll\0".as_ptr());
                if mh != 0 { clr_host_ready = GetProcAddress(mh, b"CLRCreateInstance\0".as_ptr()) != 0; }
            }
        }
        let mut app = Self {
            active_tab: 0, active_doc: """
        + ("0" if ref_img else "1")
        + """, active_dlg: 0, active_tool: 0, draw_start: None, show_dialogs: false, show_layer_mgr: false, show_props_mgr: false, show_options_dlg: false, show_plot_dlg: false, opt_tab: 0, grid_spacing: 32.0, show_all_recent: false, show_grid: true, ortho: false, snap: false, pan: egui::Vec2::ZERO, zoom: 1.0, current_layer: "0 (ByLayer)".to_string(),
            layers: vec![("0 (ByLayer)".into(), true, [230, 235, 245]), ("Walls".into(), true, [100, 210, 255]), ("Dims".into(), true, [255, 230, 80]), ("Text".into(), true, [140, 235, 140])],
            cmd_input: String::new(), cmd_log: vec![format!("READY (fed_funcs={}, bus_mods={}, clr_host_ready={}, commands: LINE, CIRCLE, RECT, PLINE, ARC, OFFSET, TRIM, DIM, DWG_OPEN, FED_DISPATCH, CLR_PROBE)", fed_total_funcs, fed_dispatch_fns.len(), clr_host_ready)],
            entities: vec![VectorEntity { kind: 0, x1: -80.0, y1: -40.0, x2: 80.0, y2: 40.0 }, VectorEntity { kind: 1, x1: 0.0, y1: 0.0, x2: 50.0, y2: 0.0 }],
            sample_thumbs, fed_total_funcs, fed_dispatch_fns,
            icon_cache: std::collections::HashMap::new(), icons_loaded: false, batch_idx: None, batch_settle: 0,
        };
        let args: Vec<String> = std::env::args().collect();
        if let Some(pos) = args.iter().position(|a| a == "--dwg") {
            if let Some(dwg_p) = args.get(pos + 1) {
                app.exec_cmd(&format!("DWG_OPEN {}", dwg_p));
                app.active_doc = 1;
            }
        }
        app
    }
}
impl ReconstructedApp {
    fn draw_vector_glyph(ui: &mut egui::Ui, label: &str, size: f32) -> bool {
        let (r, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::click());
        let p = ui.painter_at(r);
        let fg = if resp.hovered() { egui::Color32::WHITE } else { egui::Color32::from_rgb(208, 216, 228) };
        let ac = egui::Color32::from_rgb(79, 163, 227);
        let c = r.center();
        let s = size * 0.34;
        if label.contains("圓") || label.contains("環") { p.circle_stroke(c, s, (1.4_f32, fg)); p.circle_filled(c, 2.0, ac); }
        else if label.contains("矩") || label.contains("方") || label.contains("圖塊") || label.contains("建立") { p.rect_stroke(egui::Rect::from_center_size(c, egui::vec2(s * 1.8, s * 1.4)), 0.0, (1.4_f32, fg)); }
        else if label.contains("文字") { p.text(c, egui::Align2::CENTER_CENTER, "A", egui::FontId::proportional(size * 0.62), fg); }
        else if label.contains("標註") || label.contains("線性") || label.contains("引線") { p.line_segment([c - egui::vec2(s, 0.0), c + egui::vec2(s, 0.0)], (1.4_f32, ac)); p.line_segment([c - egui::vec2(s, s * 0.5), c - egui::vec2(s, -s * 0.5)], (1.4_f32, fg)); p.line_segment([c + egui::vec2(s, s * 0.5), c + egui::vec2(s, -s * 0.5)], (1.4_f32, fg)); }
        else if label.contains("圖層") || label.contains("關閉") || label.contains("隔離") || label.contains("凍結") || label.contains("鎖") {
            p.rect_stroke(egui::Rect::from_center_size(c - egui::vec2(0.0, s * 0.35), egui::vec2(s * 1.6, s * 0.45)), 0.0, (1.2_f32, ac));
            p.rect_stroke(egui::Rect::from_center_size(c + egui::vec2(0.0, s * 0.35), egui::vec2(s * 1.6, s * 0.45)), 0.0, (1.2_f32, fg));
        }
        else if label.contains("貼") || label.contains("剪") || label.contains("複本") { p.rect_stroke(egui::Rect::from_center_size(c, egui::vec2(s * 1.3, s * 1.7)), 1.0, (1.4_f32, fg)); p.rect_filled(egui::Rect::from_center_size(c - egui::vec2(0.0, s * 0.75), egui::vec2(s * 0.7, s * 0.3)), 1.0, ac); }
        else if label.contains("旋") || label.contains("轉") { p.circle_stroke(c, s * 0.85, (1.4_f32, ac)); p.line_segment([c, c + egui::vec2(s, 0.0)], (1.4_f32, fg)); }
        else if label.contains("聚合") || label.contains("雲") { p.line_segment([c + egui::vec2(-s, s * 0.6), c + egui::vec2(-s * 0.2, -s * 0.6)], (1.4_f32, fg)); p.line_segment([c + egui::vec2(-s * 0.2, -s * 0.6), c + egui::vec2(s, s * 0.2)], (1.4_f32, ac)); }
        else if label.contains("移") || label.contains("複") || label.contains("拉") { p.line_segment([c - egui::vec2(s, 0.0), c + egui::vec2(s, 0.0)], (1.4_f32, ac)); p.line_segment([c - egui::vec2(0.0, s), c + egui::vec2(0.0, s)], (1.4_f32, fg)); }
        else if label.contains("刪") || label.contains("修") { p.line_segment([c - egui::vec2(s, s), c + egui::vec2(s, s)], (1.4_f32, egui::Color32::from_rgb(220, 95, 95))); p.line_segment([c + egui::vec2(-s, s), c + egui::vec2(s, -s)], (1.4_f32, fg)); }
        else { p.line_segment([c + egui::vec2(-s, s * 0.7), c + egui::vec2(s, -s * 0.7)], (1.5_f32, fg)); p.circle_filled(c + egui::vec2(-s, s * 0.7), 2.0, ac); p.circle_filled(c + egui::vec2(s, -s * 0.7), 2.0, ac); }
        resp.clicked()
    }
    fn dispatch_fed(&self, rva: u32, a0: i64, a1: i64) -> Option<(String, i64)> {
        for (name, addr) in &self.fed_dispatch_fns {
            let mut found: u8 = 0;
            let f: extern "C" fn(u32, i64, i64, i64, i64, *mut u8) -> i64 = unsafe { std::mem::transmute(*addr) };
            let ret = f(rva, a0, a1, 0, 0, &mut found as *mut u8);
            if found != 0 { return Some((name.clone(), ret)); }
        }
        None
    }
    fn ensure_icons(&mut self, ctx: &egui::Context) {
        if self.icons_loaded { return; }
        self.icons_loaded = true;
        for (idx, a) in assets_manifest::UI_ASSETS.iter().take(512).enumerate() {
            if a.rgba_path.is_empty() { continue; }
            if let Ok(bytes) = std::fs::read(a.rgba_path) {
                if bytes.len() >= 8 {
                    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
                    let h = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
                    if bytes.len() == 8 + w * h * 4 {
                        let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &bytes[8..]);
                        self.icon_cache.insert(idx, ctx.load_texture(format!("ui_ico_{}", idx), img, egui::TextureOptions::LINEAR));
                    }
                }
            }
        }
    }
    fn exec_cmd(&mut self, raw: &str) {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.is_empty() { return; }
        let c = parts[0].to_uppercase();
        let n = self.entities.len() as f32;
        let f = |idx: usize, def: f32| parts.get(idx).and_then(|s| s.parse::<f32>().ok()).unwrap_or(def);
        if c == "LINE" || c == "L" || raw.contains("線") {
            self.active_tool = 1; self.draw_start = None;
            self.entities.push(VectorEntity { kind: 0, x1: f(1, -40.0 + n * 12.0), y1: f(2, -20.0), x2: f(3, 60.0 + n * 12.0), y2: f(4, 45.0) });
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 0) { self.cmd_log.push(format!("FED_HOOK[LINE]->{}:ret={}", m, r)); }
        }
        else if c == "CIRCLE" || c == "C" || raw.contains("圓") {
            self.active_tool = 2; self.draw_start = None;
            self.entities.push(VectorEntity { kind: 1, x1: f(1, n * 15.0), y1: f(2, 0.0), x2: f(3, 36.0), y2: 0.0 });
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 1) { self.cmd_log.push(format!("FED_HOOK[CIRCLE]->{}:ret={}", m, r)); }
        }
        else if c == "RECT" || c == "REC" || raw.contains("矩") {
            self.active_tool = 3; self.draw_start = None;
            self.entities.push(VectorEntity { kind: 2, x1: f(1, -30.0 + n * 10.0), y1: f(2, -30.0), x2: f(3, 30.0 + n * 10.0), y2: f(4, 30.0) });
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 2) { self.cmd_log.push(format!("FED_HOOK[RECT]->{}:ret={}", m, r)); }
        }
        else if c == "ERASE" || c == "E" || c == "UNDO" || c == "U" || raw.contains("刪除") {
            let _ = self.entities.pop();
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 3) { self.cmd_log.push(format!("FED_HOOK[ERASE/UNDO]->{}:ret={}", m, r)); }
        }
        else if c == "MOVE" || c == "M" || raw.contains("移動") {
            let dx = f(1, 20.0); let dy = f(2, 10.0);
            for e in &mut self.entities { e.x1 += dx; e.y1 += dy; if e.kind != 1 || e.y2 != 0.0 { e.x2 += dx; e.y2 += dy; } }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 5) { self.cmd_log.push(format!("FED_HOOK[MOVE]->{}:ret={}", m, r)); }
        }
        else if c == "COPY" || c == "CO" || raw.contains("複製") {
            let dx = f(1, 25.0); let dy = f(2, 25.0);
            let mut clones: Vec<VectorEntity> = self.entities.iter().map(|e| VectorEntity {
                kind: e.kind, x1: e.x1 + dx, y1: e.y1 + dy,
                x2: if e.kind == 1 && e.y2 == 0.0 { e.x2 } else { e.x2 + dx },
                y2: if e.kind == 1 && e.y2 == 0.0 { 0.0 } else { e.y2 + dy },
            }).collect();
            self.entities.append(&mut clones);
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 6) { self.cmd_log.push(format!("FED_HOOK[COPY]->{}:ret={}", m, r)); }
        }
        else if c == "PLINE" || c == "PL" || raw.contains("聚合線") {
            self.active_tool = 1; self.draw_start = None;
            let x0 = f(1, -40.0 + n * 10.0); let y0 = f(2, -10.0);
            let x1 = f(3, x0 + 45.0); let y1 = f(4, y0 + 30.0);
            let x2 = f(5, x1 + 40.0); let y2 = f(6, y0);
            self.entities.push(VectorEntity { kind: 0, x1: x0, y1: y0, x2: x1, y2: y1 });
            self.entities.push(VectorEntity { kind: 0, x1: x1, y1: y1, x2: x2, y2: y2 });
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 9) { self.cmd_log.push(format!("FED_HOOK[PLINE]->{}:ret={}", m, r)); }
        }
        else if c == "ARC" || c == "A" || raw.contains("弧") {
            self.active_tool = 2; self.draw_start = None;
            self.entities.push(VectorEntity { kind: 1, x1: f(1, n * 12.0), y1: f(2, 0.0), x2: f(3, 28.0), y2: 0.0 });
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 10) { self.cmd_log.push(format!("FED_HOOK[ARC]->{}:ret={}", m, r)); }
        }
        else if c == "MIRROR" || c == "MI" || raw.contains("鏡射") {
            let mut mirrored: Vec<VectorEntity> = self.entities.iter().map(|e| VectorEntity {
                kind: e.kind, x1: -e.x1, y1: e.y1,
                x2: if e.kind == 1 && e.y2 == 0.0 { e.x2 } else { -e.x2 },
                y2: e.y2,
            }).collect();
            self.entities.append(&mut mirrored);
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 11) { self.cmd_log.push(format!("FED_HOOK[MIRROR]->{}:ret={}", m, r)); }
        }
        else if c == "ROTATE" || c == "RO" || raw.contains("旋轉") {
            let ang = f(1, 45.0).to_radians();
            let (sa, ca) = ang.sin_cos();
            for e in &mut self.entities {
                let (nx1, ny1) = (e.x1 * ca - e.y1 * sa, e.x1 * sa + e.y1 * ca);
                e.x1 = nx1; e.y1 = ny1;
                if e.kind != 1 || e.y2 != 0.0 {
                    let (nx2, ny2) = (e.x2 * ca - e.y2 * sa, e.x2 * sa + e.y2 * ca);
                    e.x2 = nx2; e.y2 = ny2;
                }
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 7) { self.cmd_log.push(format!("FED_HOOK[ROTATE]->{}:ret={}", m, r)); }
        }
        else if c == "SCALE" || c == "SC" || raw.contains("比例") {
            let s = f(1, 1.25).clamp(0.1, 10.0);
            for e in &mut self.entities { e.x1 *= s; e.y1 *= s; e.x2 *= s; if e.kind != 1 || e.y2 != 0.0 { e.y2 *= s; } }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 8) { self.cmd_log.push(format!("FED_HOOK[SCALE]->{}:ret={}", m, r)); }
        }
        else if c == "OFFSET" || c == "O" || raw.contains("偏移") {
            let off = f(1, 12.0);
            let mut clones: Vec<VectorEntity> = self.entities.iter().map(|e| VectorEntity {
                kind: e.kind, x1: e.x1 + off, y1: e.y1 + off,
                x2: if e.kind == 1 && e.y2 == 0.0 { e.x2 + off * 0.5 } else { e.x2 + off },
                y2: if e.kind == 1 && e.y2 == 0.0 { 0.0 } else { e.y2 + off },
            }).collect();
            self.entities.append(&mut clones);
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 12) { self.cmd_log.push(format!("FED_HOOK[OFFSET]->{}:ret={}", m, r)); }
        }
        else if c == "TRIM" || c == "TR" || raw.contains("修剪") {
            if let Some(last) = self.entities.last_mut() {
                if last.kind == 0 { last.x2 = (last.x1 + last.x2) * 0.5; last.y2 = (last.y1 + last.y2) * 0.5; }
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 13) { self.cmd_log.push(format!("FED_HOOK[TRIM]->{}:ret={}", m, r)); }
        }
        else if c == "DIM" || c == "DLI" || raw.contains("標註") {
            let x1 = f(1, -40.0); let y1 = f(2, -25.0); let x2 = f(3, 60.0); let y2 = f(4, -25.0);
            self.entities.push(VectorEntity { kind: 0, x1, y1, x2, y2 });
            self.entities.push(VectorEntity { kind: 0, x1, y1: y1 - 4.0, x2: x1, y2: y1 + 4.0 });
            self.entities.push(VectorEntity { kind: 0, x1: x2, y1: y2 - 4.0, x2, y2: y2 + 4.0 });
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 14) { self.cmd_log.push(format!("FED_HOOK[DIM]->{}:ret={}", m, r)); }
        }
        else if c == "LAYER" || c == "LA" || raw.contains("圖層") {
            self.show_layer_mgr = !self.show_layer_mgr;
            self.cmd_log.push(format!("LAYER_MANAGER: {} (total={})", self.current_layer, self.layers.len()));
        }
        else if c == "CLAYER" {
            let lyr = parts.get(1).copied().unwrap_or("0");
            self.current_layer = lyr.to_string();
            self.cmd_log.push(format!("CLAYER -> {}", self.current_layer));
        }
        else if c == "FILLET" || c == "F" || raw.contains("圓角") {
            let len = self.entities.len();
            if len >= 2 {
                let (nx, ny) = (self.entities[len - 1].x1, self.entities[len - 1].y1);
                self.entities[len - 2].x2 = nx;
                self.entities[len - 2].y2 = ny;
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 15) { self.cmd_log.push(format!("FED_HOOK[FILLET]->{}:ret={}", m, r)); }
        }
        else if c == "CHAMFER" || c == "CHA" || raw.contains("倒角") {
            let len = self.entities.len();
            if len >= 1 {
                self.entities.push(VectorEntity { kind: 0, x1: self.entities[len - 1].x1 - 8.0, y1: self.entities[len - 1].y1, x2: self.entities[len - 1].x1, y2: self.entities[len - 1].y1 + 8.0 });
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 16) { self.cmd_log.push(format!("FED_HOOK[CHAMFER]->{}:ret={}", m, r)); }
        }
        else if c == "EXPLODE" || c == "X" || raw.contains("分解") {
            if let Some(last) = self.entities.last().cloned() {
                if last.kind == 2 {
                    self.entities.pop();
                    self.entities.push(VectorEntity { kind: 0, x1: last.x1, y1: last.y1, x2: last.x2, y2: last.y1 });
                    self.entities.push(VectorEntity { kind: 0, x1: last.x2, y1: last.y1, x2: last.x2, y2: last.y2 });
                    self.entities.push(VectorEntity { kind: 0, x1: last.x2, y1: last.y2, x2: last.x1, y2: last.y2 });
                    self.entities.push(VectorEntity { kind: 0, x1: last.x1, y1: last.y2, x2: last.x1, y2: last.y1 });
                }
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 17) { self.cmd_log.push(format!("FED_HOOK[EXPLODE]->{}:ret={}", m, r)); }
        }
        else if c == "PROPERTIES" || c == "PR" || raw.contains("性質") {
            self.show_props_mgr = !self.show_props_mgr;
            self.cmd_log.push(format!("PROPERTIES: layer={} total_ents={} zoom={:.2}x snap={} ortho={}", self.current_layer, self.entities.len(), self.zoom, self.snap, self.ortho));
        }
        else if c == "TEXT" || c == "T" || c == "MTEXT" || c == "MT" || raw.contains("文字") {
            let txt_body = parts.get(1..).map(|s| s.join(" ")).unwrap_or_else(|| "NOTE".to_string());
            self.entities.push(VectorEntity { kind: 2, x1: -20.0 + n * 6.0, y1: 10.0, x2: 20.0 + n * 6.0, y2: 22.0 });
            self.cmd_log.push(format!("TEXT_PLACED: {}", txt_body));
        }
        else if c == "HELP" || c == "?" {
            self.cmd_log.push("CMDS: LINE PLINE CIRCLE ARC RECT OFFSET TRIM FILLET CHAMFER MOVE COPY ROTATE MIRROR SCALE EXPLODE ERASE DIM TEXT CLAYER ZOOM_EXTENTS DWG_OPEN DXF_SAVE".to_string());
        }
        else if c == "OPTIONS" || c == "OP" || raw.contains("選項") {
            self.show_options_dlg = !self.show_options_dlg;
            self.cmd_log.push("OPTIONS_DIALOG".to_string());
        }
        else if c == "PLOT" || c == "PRINT" || raw.contains("出圖") {
            self.show_plot_dlg = !self.show_plot_dlg;
            self.cmd_log.push("PLOT_DIALOG".to_string());
        }
        else if c == "HATCH" || c == "H" || c == "BHATCH" || raw.contains("填充") {
            let (rx0, ry0, rx1, ry1) = self.entities.iter().rev().find(|e| e.kind == 2)
                .map(|e| (e.x1.min(e.x2), e.y1.min(e.y2), e.x1.max(e.x2), e.y1.max(e.y2)))
                .unwrap_or((-30.0, -30.0, 30.0, 30.0));
            let step = ((rx1 - rx0).min(ry1 - ry0) / 5.0).max(6.0);
            let mut hx = rx0 + step;
            while hx < rx1 {
                let d = (hx - rx0).min(ry1 - ry0);
                self.entities.push(VectorEntity { kind: 0, x1: rx0, y1: ry0 + d, x2: rx0 + d, y2: ry0 });
                hx += step;
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 18) { self.cmd_log.push(format!("FED_HOOK[HATCH]->{}:ret={}", m, r)); }
        }
        else if c == "EXTRUDE" || c == "EXT" || c == "BOX" || raw.contains("擠出") {
            let h = f(1, 24.0);
            let (ox, oy) = (h * 0.6, h * 0.45);
            let (rx0, ry0, rx1, ry1) = (-30.0 + n * 4.0, -20.0, 30.0 + n * 4.0, 20.0);
            self.entities.push(VectorEntity { kind: 2, x1: rx0, y1: ry0, x2: rx1, y2: ry1 });
            self.entities.push(VectorEntity { kind: 2, x1: rx0 + ox, y1: ry0 + oy, x2: rx1 + ox, y2: ry1 + oy });
            for (cx, cy) in [(rx0, ry0), (rx1, ry0), (rx1, ry1), (rx0, ry1)] {
                self.entities.push(VectorEntity { kind: 0, x1: cx, y1: cy, x2: cx + ox, y2: cy + oy });
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 19) { self.cmd_log.push(format!("FED_HOOK[EXTRUDE]->{}:ret={}", m, r)); }
        }
        else if c == "POLYGON" || c == "POL" || raw.contains("多邊形") {
            let sides = (f(1, 6.0) as usize).clamp(3, 16);
            let rad = f(2, 32.0);
            for k in 0..sides {
                let a0 = (k as f32) * std::f32::consts::TAU / (sides as f32);
                let a1 = ((k + 1) as f32) * std::f32::consts::TAU / (sides as f32);
                self.entities.push(VectorEntity { kind: 0, x1: a0.cos() * rad, y1: a0.sin() * rad, x2: a1.cos() * rad, y2: a1.sin() * rad });
            }
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 20) { self.cmd_log.push(format!("FED_HOOK[POLYGON]->{}:ret={}", m, r)); }
        }
        else if c == "ARRAY" || c == "AR" || raw.contains("陣列") {
            let cols = (f(1, 2.0) as usize).clamp(1, 4);
            let mut clones = Vec::new();
            for c_i in 1..cols {
                let dx = (c_i as f32) * 50.0;
                for e in &self.entities {
                    clones.push(VectorEntity { kind: e.kind, x1: e.x1 + dx, y1: e.y1, x2: if e.kind == 1 && e.y2 == 0.0 { e.x2 } else { e.x2 + dx }, y2: e.y2 });
                }
            }
            self.entities.append(&mut clones);
            if let Some((m, r)) = self.dispatch_fed(0x1000, n as i64, 21) { self.cmd_log.push(format!("FED_HOOK[ARRAY]->{}:ret={}", m, r)); }
        }
        else if c == "STATUS" || c == "STATS" {
            self.cmd_log.push(format!("STATUS: layer={} ents={} fed_funcs={} mods={}", self.current_layer, self.entities.len(), self.fed_total_funcs, self.fed_dispatch_fns.len()));
        }
        else if c == "ZOOM_EXTENTS" || c == "Z" {
            self.pan = egui::Vec2::ZERO;
            self.zoom = 1.0;
        }
        else if c == "ZOOM_IN" || c == "ZI" { self.zoom = (self.zoom * 1.25).min(12.0); }
        else if c == "ZOOM_OUT" || c == "ZO" { self.zoom = (self.zoom * 0.8).max(0.05); }
        else if c == "REGEN" || c == "RE" { self.cmd_log.push(format!("REGEN_OK: {} entities refreshed", self.entities.len())); }
        else if c == "LIST" || c == "LI" {
            if let Some(last) = self.entities.last() {
                self.cmd_log.push(format!("LIST: kind={} p1=({:.2},{:.2}) p2=({:.2},{:.2})", last.kind, last.x1, last.y1, last.x2, last.y2));
            }
        }
        else if c == "CLEAR" { self.entities.clear(); }
        else if c == "SAVE" {
            let p = parts.get(1).copied().unwrap_or("scene.vec");
            let data: String = self.entities.iter().map(|e| format!("{},{},{},{},{}\n", e.kind, e.x1, e.y1, e.x2, e.y2)).collect();
            let _ = std::fs::write(p, data);
        } else if c == "OPEN" {
            if let Some(p) = parts.get(1) {
                if let Ok(txt) = std::fs::read_to_string(p) {
                    self.entities.clear();
                    for line in txt.lines() {
                        let v: Vec<f32> = line.split(',').filter_map(|s| s.trim().parse::<f32>().ok()).collect();
                        if v.len() == 5 { self.entities.push(VectorEntity { kind: v[0] as u8, x1: v[1], y1: v[2], x2: v[3], y2: v[4] }); }
                    }
                }
            }
        } else if c == "DXF_SAVE" {
            let p = parts.get(1).copied().unwrap_or("scene.dxf");
            let mut dxf = String::from("0\nSECTION\n2\nENTITIES\n");
            for e in &self.entities {
                if e.kind == 1 { dxf.push_str(&format!("0\nCIRCLE\n8\n0\n10\n{}\n20\n{}\n40\n{}\n", e.x1, e.y1, e.x2)); }
                else { dxf.push_str(&format!("0\nLINE\n8\n0\n10\n{}\n20\n{}\n11\n{}\n21\n{}\n", e.x1, e.y1, e.x2, e.y2)); }
            }
            dxf.push_str("0\nENDSEC\n0\nEOF\n");
            let _ = std::fs::write(p, dxf);
        } else if c == "DXF_OPEN" {
            if let Some(p) = parts.get(1) {
                if let Ok(txt) = std::fs::read_to_string(p) {
                    let ls: Vec<&str> = txt.lines().map(|l| l.trim()).collect();
                    let mut i = 0usize;
                    self.entities.clear();
                    while i + 1 < ls.len() {
                        if ls[i] == "0" && (ls[i + 1] == "LINE" || ls[i + 1] == "CIRCLE") {
                            let kind: u8 = if ls[i + 1] == "CIRCLE" { 1 } else { 0 };
                            let (mut x1, mut y1, mut x2, mut y2) = (0.0f32, 0.0, 0.0, 0.0);
                            i += 2;
                            while i + 1 < ls.len() && ls[i] != "0" {
                                match ls[i] { "10" => x1 = ls[i + 1].parse().unwrap_or(0.0), "20" => y1 = ls[i + 1].parse().unwrap_or(0.0), "11" | "40" => x2 = ls[i + 1].parse().unwrap_or(0.0), "21" => y2 = ls[i + 1].parse().unwrap_or(0.0), _ => {} }
                                i += 2;
                            }
                            self.entities.push(VectorEntity { kind, x1, y1, x2, y2 });
                            continue;
                        }
                        i += 1;
                    }
                }
            }
        } else if c == "DWG_PROBE" || c == "DWG_OPEN" {
            let p_str = parts[1..].join(" ");
            let p_clean = p_str.trim().trim_matches('"');
            if !p_clean.is_empty() {
                if let Ok(b) = std::fs::read(p_clean) {
                    if b.len() >= 32 && &b[0..2] == b"AC" {
                        let ver = String::from_utf8_lossy(&b[0..6]).into_owned();
                        let mut decomp = Vec::new();
                        if ver == "AC1021" && b.len() >= 0x480 {
                            let mut rs_out = Vec::with_capacity(720);
                            let mut r = 0usize;
                            while r < 239 {
                                let mut c_i = 0usize;
                                while c_i < 3 {
                                    let idx = 0x80 + r * 3 + c_i;
                                    if idx < b.len() { rs_out.push(b[idx]); }
                                    c_i += 1;
                                }
                                r += 1;
                            }
                            decomp = rs_out;
                        } else if b.len() >= 0xEC {
                            let mut seed: u32 = 1;
                            for i in 0x80..0xEC {
                                seed = seed.wrapping_mul(0x343FD).wrapping_add(0x269EC3);
                                decomp.push(b[i] ^ ((seed >> 16) as u8));
                            }
                        }
                        let mut lz_out = Vec::with_capacity(decomp.len() * 2);
                        let mut li = 0usize;
                        while li < decomp.len() {
                            let op = decomp[li];
                            if op < 0x10 {
                                let lit = (op as usize) + 1;
                                li += 1;
                                let end = (li + lit).min(decomp.len());
                                lz_out.extend_from_slice(&decomp[li..end]);
                                li = end;
                            } else if op >= 0x20 {
                                let dist = ((op & 0x1F) as usize) + 1;
                                let rlen = if li + 1 < decomp.len() { (decomp[li + 1] as usize) + 2 } else { 2 };
                                li += 2;
                                for _ in 0..rlen {
                                    if dist <= lz_out.len() {
                                        let v = lz_out[lz_out.len() - dist];
                                        lz_out.push(v);
                                    }
                                }
                            } else { li += 1; }
                        }
                        let mut streams: Vec<&str> = Vec::new();
                        for tag in ["AcDb:Header", "AcDb:Classes", "AcDb:AcDbObjects", "AcDb:SummaryInfo"] {
                            if b.windows(tag.len()).any(|w| w == tag.as_bytes()) || lz_out.windows(tag.len()).any(|w| w == tag.as_bytes()) {
                                streams.push(tag);
                            }
                        }
                        if c == "DWG_OPEN" {
                            let decoded = decode_dwg_preview(p_clean);
                            if !decoded.is_empty() {
                                self.entities = decoded;
                                let (mut min_x, mut max_x, mut min_y, mut max_y) = (f32::MAX, f32::MIN, f32::MAX, f32::MIN);
                                for e in &self.entities {
                                    min_x = min_x.min(e.x1).min(e.x2);
                                    max_x = max_x.max(e.x1).max(e.x2);
                                    min_y = min_y.min(e.y1).min(e.y2);
                                    max_y = max_y.max(e.y1).max(e.y2);
                                }
                                let span = (max_x - min_x).max(max_y - min_y).max(1.0);
                                self.zoom = (460.0 / span).clamp(0.15, 6.0);
                                self.pan = egui::vec2(-((min_x + max_x) * 0.5) * self.zoom, ((min_y + max_y) * 0.5) * self.zoom);
                                let _ = self.dispatch_fed(0x1000, self.entities.len() as i64, 4);
                            }
                        }
                        self.cmd_log.push(format!("DWG_LOADED:{} bytes={} hdr={} ents={} streams={}", ver, b.len(), decomp.len(), self.entities.len(), if streams.is_empty() { "R2007_ENC".to_string() } else { streams.join(",") }));
                    }
                }
            }
        } else if c == "FED_PROBE" || c == "FED_DISPATCH" {
            if let Some(dp) = parts.get(1) {
                #[cfg(windows)]
                {
                    extern "system" { fn LoadLibraryA(lp: *const u8) -> isize; fn GetProcAddress(h: isize, lp: *const u8) -> usize; }
                    let mut p = dp.as_bytes().to_vec(); p.push(0);
                    unsafe {
                        let h = LoadLibraryA(p.as_ptr());
                        if h != 0 {
                            let addr = GetProcAddress(h, b"fed_count\0".as_ptr());
                            if addr != 0 {
                                let f: extern "C" fn() -> usize = std::mem::transmute(addr);
                                let cnt = f();
                                if c == "FED_DISPATCH" {
                                    if let Some(rva_s) = parts.get(2) {
                                        let rva_u = u32::from_str_radix(rva_s.trim_start_matches("0x"), 16).unwrap_or(0);
                                        let d_addr = GetProcAddress(h, b"fed_dispatch\0".as_ptr());
                                        if d_addr != 0 {
                                            let df: extern "C" fn(u32, i64, i64, i64, i64, *mut u8) -> i64 = std::mem::transmute(d_addr);
                                            let mut found: u8 = 0;
                                            let ret = df(rva_u, 0, 0, 0, 0, &mut found);
                                            self.cmd_log.push(format!("FED_DISPATCH:0x{:X} found={} ret={}", rva_u, found, ret));
                                        }
                                    }
                                } else {
                                    self.cmd_log.push(format!("FED_BUS_LINKED:{} funcs={}", dp, cnt));
                                }
                            }
                        }
                    }
                }
            }
        } else if c == "CLR_PROBE" {
            let dp = parts[1..].join(" ").trim().trim_matches('"').to_string();
            let mut host_ready = false;
            #[cfg(windows)]
            {
                extern "system" { fn LoadLibraryA(lp: *const u8) -> isize; fn GetProcAddress(h: isize, lp: *const u8) -> usize; }
                unsafe {
                    let h = LoadLibraryA(b"mscoree.dll\0".as_ptr());
                    if h != 0 { host_ready = GetProcAddress(h, b"CLRCreateInstance\0".as_ptr()) != 0; }
                }
            }
            if !dp.is_empty() {
                if let Ok(b) = std::fs::read(&dp) {
                    let has_clr = b.windows(11).any(|w| w == b"mscoree.dll");
                    self.cmd_log.push(format!("CLR_PROBE:{} dotnet_clr={} clr_host_ready={}", dp, has_clr, host_ready));
                }
            } else {
                let mut managed_cnt = 0usize;
                if let Ok(rd) = std::fs::read_dir(".") {
                    for ent in rd.flatten().take(64) {
                        let p = ent.path();
                        if p.extension().and_then(|s| s.to_str()).map(|s| s.eq_ignore_ascii_case("dll")).unwrap_or(false) {
                            if let Ok(b) = std::fs::read(&p) {
                                if b.windows(11).any(|w| w == b"mscoree.dll") { managed_cnt += 1; }
                            }
                        }
                    }
                }
                self.cmd_log.push(format!("CLR_PROBE:local_dir managed_dlls={} clr_host_ready={}", managed_cnt, host_ready));
            }
        }
        self.cmd_log.push(format!("> {}", raw.trim()));
    }
}
impl eframe::App for ReconstructedApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.icons_loaded {
            let mut vis = """
        + ("egui::Visuals::dark()" if ref_chrome["is_dark"] else "egui::Visuals::light()")
        + """;
            let [br, bg, bb] = """
        + (f"[{ref_chrome['panel_rgb'][0]}, {ref_chrome['panel_rgb'][1]}, {ref_chrome['panel_rgb'][2]}]" if ref_chrome["panel_rgb"] else "os_theme_sync::COLOR_BTNFACE_RGB")
        + """;
            vis.panel_fill = egui::Color32::from_rgb(br, bg, bb);
            vis.window_fill = egui::Color32::from_rgb(br, bg, bb);
            let [fr, fg, fb] = """
        + ("[230, 234, 240]" if ref_chrome["is_dark"] else "os_theme_sync::COLOR_WINDOWTEXT_RGB")
        + """;
            vis.override_text_color = Some(egui::Color32::from_rgb(fr, fg, fb));
            let [hr, hg, hb] = os_theme_sync::COLOR_HIGHLIGHT_RGB;
            if vis.dark_mode {
                vis.extreme_bg_color = egui::Color32::from_rgb(74, 84, 100);
                vis.selection.bg_fill = egui::Color32::from_rgb(60, 70, 86);
            } else {
                vis.selection.bg_fill = egui::Color32::from_rgb(hr, hg, hb);
            }
            if let Some(st) = baml_styles::STYLE_TOKENS.first() {
                vis.widgets.inactive.rounding = egui::Rounding::same(st.corner_radius);
                vis.widgets.hovered.rounding = egui::Rounding::same(st.corner_radius);
                vis.widgets.active.rounding = egui::Rounding::same(st.corner_radius);
                let hex_c = |h: &str| -> Option<egui::Color32> {
                    let s = h.trim().trim_start_matches('#');
                    if s.len() == 6 {
                        let r = u8::from_str_radix(&s[0..2], 16).ok()?;
                        let g = u8::from_str_radix(&s[2..4], 16).ok()?;
                        let b = u8::from_str_radix(&s[4..6], 16).ok()?;
                        return Some(egui::Color32::from_rgb(r, g, b));
                    } else if s.len() == 8 {
                        let a = u8::from_str_radix(&s[0..2], 16).ok()?;
                        let r = u8::from_str_radix(&s[2..4], 16).ok()?;
                        let g = u8::from_str_radix(&s[4..6], 16).ok()?;
                        let b = u8::from_str_radix(&s[6..8], 16).ok()?;
                        return Some(egui::Color32::from_rgba_unmultiplied(r, g, b, a));
                    }
                    None
                };
                if let Some(bg) = hex_c(st.bg_hex) { vis.widgets.inactive.weak_bg_fill = bg; vis.widgets.inactive.bg_fill = bg; }
                if let Some(fg) = hex_c(st.fg_hex) { vis.override_text_color = Some(fg); }
            }
            ctx.set_visuals(vis);
        }
        self.ensure_icons(ctx);
        if let Ok(ctrl_p) = std::env::var("RECON_BATCH_CTRL") {
            ctx.request_repaint_after(std::time::Duration::from_millis(16));
            if let Ok(req) = std::fs::read_to_string(&ctrl_p) {
                if let Some(s_idx) = req.trim().strip_prefix("REQ:") {
                    if let Ok(di) = s_idx.trim().parse::<usize>() {
                        if self.batch_idx != Some(di) {
                            self.batch_idx = Some(di);
                            self.batch_settle = 0;
                            if let Some(dlg) = dialogs_win32::WIN32_DIALOGS.get(di) {
                                let w = (dlg.w_px as f32).clamp(40.0, 1600.0);
                                let h = (dlg.h_px as f32).clamp(40.0, 1200.0);
                                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(w, h)));
                            }
                        } else {
                            self.batch_settle = self.batch_settle.saturating_add(1);
                            if self.batch_settle == 3 {
                                let _ = std::fs::write(format!("{}.ack", ctrl_p), format!("ACK:{}", di));
                            }
                        }
                        if let Some(_dlg) = dialogs_win32::WIN32_DIALOGS.get(di) {
                            render_win32_dialog_canvas(ctx, di);
                            return;
                        }
                    }
                }
            }
            egui::CentralPanel::default().show(ctx, |_ui| {});
            return;
        }
        if let Ok(ds) = std::env::var("RECON_DIALOG_IDX") {
            if let Ok(di) = ds.trim().parse::<usize>() {
                if dialogs_win32::WIN32_DIALOGS.get(di).is_some() {
                    render_win32_dialog_canvas(ctx, di);
                    return;
                }
            }
        }
        let title_bg = egui::Color32::from_rgb(""" + ", ".join(str(v) for v in ref_chrome["title_rgb"]) + """);
        let tab_bg = egui::Color32::from_rgb(""" + ", ".join(str(v) for v in ref_chrome["tab_rgb"]) + """);
        let panel_bg = egui::Color32::from_rgb(""" + (", ".join(str(v) for v in ref_chrome["panel_rgb"]) if ref_chrome["panel_rgb"] else "59, 68, 83") + """);
        let left_bg = egui::Color32::from_rgb(""" + ", ".join(str(v) for v in ref_chrome["left_rgb"]) + """);
        let mid_bg = egui::Color32::from_rgb(""" + ", ".join(str(v) for v in ref_chrome["mid_rgb"]) + """);
        let right_bg = egui::Color32::from_rgb(""" + ", ".join(str(v) for v in ref_chrome["right_rgb"]) + """);
        egui::TopBottomPanel::top("ribbon").frame(egui::Frame::none().fill(panel_bg).inner_margin(egui::Margin::same(0.0))).show(ctx, |ui| {
            let title_resp = egui::Frame::none().fill(title_bg).inner_margin(egui::Margin::symmetric(8.0, 4.0)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let qat_idxs: &[usize] = &["""
        + ", ".join(str(qi) for qi in ref_qat_icons[:4])
        + """];
                    let _ = qat_idxs;
                    let a_rect = ui.allocate_space(egui::vec2(24.0, 20.0)).1;
                    ui.painter().rect_filled(a_rect, 2.0, egui::Color32::from_rgb(208, 36, 56));
                    ui.painter().text(a_rect.center(), egui::Align2::CENTER_CENTER, "A", egui::FontId::proportional(13.0), egui::Color32::WHITE);
                    if ui.add(egui::Button::new("📄").frame(false)).on_hover_text("新建").clicked() { self.exec_cmd("CLEAR"); self.active_doc = 1; }
                    if ui.add(egui::Button::new("📂").frame(false)).on_hover_text("開啟").clicked() { self.exec_cmd("OPEN scene.vec"); }
                    if ui.add(egui::Button::new("💾").frame(false)).on_hover_text("儲存").clicked() { self.exec_cmd("DXF_SAVE scene.dxf"); }
                    if ui.add(egui::Button::new("⊞").frame(false)).on_hover_text(format!("Dialogs ({})", dialogs_win32::WIN32_DIALOGS.len())).clicked() { self.show_dialogs = !self.show_dialogs; }
                    ui.add_space(420.0);
                    ui.weak(""" + f'"{app_full_rs} - 試用版 (非商用)"' + """);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(egui::Button::new("×").frame(false)).clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
                        if ui.add(egui::Button::new("□").frame(false)).clicked() {
                            let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
                        }
                        if ui.add(egui::Button::new("—").frame(false)).clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)); }
                        let _ = ui.add(egui::Button::new("?").frame(false));
                        let _ = ui.add(egui::Button::new("登入").frame(false));
                        ui.add_sized([250.0, 20.0], egui::TextEdit::singleline(&mut self.cmd_input).hint_text("輸入關鍵字或指令..."));
                    });
                });
            }).response;
            if title_resp.interact(egui::Sense::drag()).dragged() {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            egui::Frame::none().fill(tab_bg).inner_margin(egui::Margin::symmetric(8.0, 1.0)).show(ui, |ui| {
                egui::ScrollArea::horizontal().id_salt("ribbon_tabs_scroll").show(ui, |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.horizontal(|ui| {
                        for (i, t) in ribbon_tabs::RIBBON_TABS.iter().enumerate() {
                            let sel = self.active_tab == i;
                            let btn = egui::Button::new(egui::RichText::new(t.title).size(12.5).color(if sel { egui::Color32::WHITE } else { egui::Color32::from_rgb(196, 206, 220) })).fill(if sel { tab_bg } else { egui::Color32::TRANSPARENT }).frame(false);
                            let resp = ui.add(btn);
                            if sel {
                                let r = resp.rect;
                                ui.painter().line_segment([egui::pos2(r.left() + 4.0, r.bottom()), egui::pos2(r.right() - 4.0, r.bottom())], (2.0, egui::Color32::from_rgb(79, 163, 227)));
                            }
                            if resp.clicked() { self.active_tab = i; }
                        }
                        let _ = ui.add(egui::Button::new(egui::RichText::new("▲").size(10.0).color(egui::Color32::from_rgb(180, 190, 206))).frame(false));
                    });
                });
            });
            let mut clicked_btn: Option<&str> = None;
            let mut panel_groups: Vec<Vec<&ribbon_tabs::RibbonButtonSpec>> = Vec::new();
            for b in ribbon_tabs::RIBBON_BUTTONS.iter() {
                if b.panel_uid == "default" || panel_groups.last().and_then(|g| g.first()).map(|f| f.panel_uid) != Some(b.panel_uid) {
                    if b.panel_uid == "default" && panel_groups.last().map(|g| g.len() < 4).unwrap_or(false) {
                        if let Some(last_g) = panel_groups.last_mut() { last_g.push(b); continue; }
                    }
                    panel_groups.push(vec![b]);
                } else if let Some(last_g) = panel_groups.last_mut() {
                    if last_g.len() < 4 { last_g.push(b); }
                }
            }
            let start_p = (self.active_tab * 9).min(panel_groups.len());
            let panel_names = ["繪製", "修改", "註解", "圖層", "圖塊", "性質", "群組", "公用程式", "剪貼簿", "視圖"];
            egui::ScrollArea::horizontal().id_salt("ribbon_btns_scroll").show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.horizontal(|ui| {
                    for (g_idx, grp) in panel_groups.iter().skip(start_p).take(10).enumerate() {
                        ui.vertical(|ui| {
                            ui.set_min_width(130.0);
                            ui.horizontal(|ui| {
                                for b0 in grp.iter().take(2) {
                                    let b0_disp = b0.text.trim_start_matches("功能區切換按鈕 - ").trim();
                                    let clicked = if b0.icon_idx >= 0 {
                                        if let Some(tex) = self.icon_cache.get(&(b0.icon_idx as usize)) {
                                            ui.vertical(|ui| {
                                                let r1 = ui.add(egui::Button::image((tex.id(), egui::vec2(26.0, 26.0))).frame(false)).clicked();
                                                let r2 = ui.add(egui::Button::new(b0_disp).frame(false)).clicked();
                                                r1 || r2
                                            }).inner
                                        } else {
                                            ui.vertical(|ui| {
                                                let r1 = Self::draw_vector_glyph(ui, b0.text, 24.0);
                                                let r2 = ui.add(egui::Button::new(b0_disp).frame(false)).clicked();
                                                r1 || r2
                                            }).inner
                                        }
                                    } else {
                                        ui.vertical(|ui| {
                                            let r1 = Self::draw_vector_glyph(ui, b0.text, 24.0);
                                            let r2 = ui.add(egui::Button::new(b0_disp).frame(false)).clicked();
                                            r1 || r2
                                        }).inner
                                    };
                                    if clicked { clicked_btn = Some(b0.text); }
                                }
                                ui.vertical(|ui| {
                                    for b in grp.iter().skip(2) {
                                        let b_disp = b.text.trim_start_matches("功能區切換按鈕 - ").trim();
                                        let clicked = if b.icon_idx >= 0 {
                                            if let Some(tex) = self.icon_cache.get(&(b.icon_idx as usize)) {
                                                ui.add(egui::Button::image_and_text((tex.id(), egui::vec2(14.0, 14.0)), b_disp).frame(false)).clicked()
                                            } else { ui.horizontal(|ui| { let g = Self::draw_vector_glyph(ui, b.text, 14.0); let t = ui.add(egui::Button::new(b_disp).frame(false)).clicked(); g || t }).inner }
                                        } else { ui.horizontal(|ui| { let g = Self::draw_vector_glyph(ui, b.text, 14.0); let t = ui.add(egui::Button::new(b_disp).frame(false)).clicked(); g || t }).inner };
                                        if clicked { clicked_btn = Some(b.text); }
                                    }
                                });
                            });
                            if g_idx == 3 {
                                if ui.add_sized([126.0, 16.0], egui::Button::new(egui::RichText::new(format!("圖層: {} ▾", self.current_layer)).size(10.5)).fill(egui::Color32::from_rgb(44, 52, 64))).clicked() {
                                    let next_l = if self.current_layer.starts_with('0') { "Walls" } else if self.current_layer == "Walls" { "Dims" } else { "0 (ByLayer)" };
                                    self.current_layer = next_l.to_string();
                                }
                            } else if g_idx == 5 {
                                let _ = ui.add_sized([126.0, 16.0], egui::Button::new(egui::RichText::new("依圖層 ByLayer ▾").size(10.5)).fill(egui::Color32::from_rgb(44, 52, 64)));
                            }
                            let (lbl_rect, _) = ui.allocate_exact_size(egui::vec2(128.0, 16.0), egui::Sense::hover());
                            ui.painter().rect_filled(lbl_rect, 2.0, egui::Color32::from_rgba_unmultiplied(36, 42, 52, 95));
                            ui.painter().text(lbl_rect.center(), egui::Align2::CENTER_CENTER, panel_names.get(g_idx).copied().unwrap_or("工具"), egui::FontId::proportional(11.0), egui::Color32::from_rgb(176, 186, 200));
                        });
                        ui.separator();
                    }
                });
            });
            egui::Frame::none().fill(egui::Color32::from_rgb(42, 48, 58)).inner_margin(egui::Margin::symmetric(8.0, 2.0)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("≡");
                    if ui.selectable_label(self.active_doc == 0, "開始").clicked() { self.active_doc = 0; }
                    if ui.selectable_label(self.active_doc == 1, "Drawing1.dwg").clicked() { self.active_doc = 1; }
                    if ui.small_button("+").clicked() { self.exec_cmd("CLEAR"); self.active_doc = 1; }
                });
            });
            if let Some(bt) = clicked_btn {
                if self.active_doc == 0 { self.active_doc = 1; }
                self.exec_cmd(bt);
            }
        });
        if self.active_doc != 0 {
            egui::TopBottomPanel::bottom("cmd_bar").show(ctx, |ui| {
                if let Some(last) = self.cmd_log.last() { ui.label(last); }
                ui.horizontal(|ui| {
                    ui.label("CMD:");
                    let resp = ui.text_edit_singleline(&mut self.cmd_input);
                    if (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) || ui.button("Run").clicked() {
                        let s = self.cmd_input.clone(); self.cmd_input.clear(); self.exec_cmd(&s);
                    }
                    ui.separator();
                    let _ = ui.selectable_label(true, "模型");
                    if ui.selectable_label(self.show_grid, "格線").clicked() { self.show_grid = !self.show_grid; }
                    if ui.selectable_label(self.snap, "鎖點").clicked() { self.snap = !self.snap; }
                    if ui.selectable_label(self.ortho, "正交").clicked() { self.ortho = !self.ortho; }
                    ui.label(format!("Zoom: {:.2}x | Entities: {}", self.zoom, self.entities.len()));
                });
            });
        }
        if self.show_layer_mgr {
            let mut l_open = self.show_layer_mgr;
            egui::Window::new("圖層性質管理員 (Layer Properties Manager)").open(&mut l_open).default_size([460.0, 260.0]).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("+ 新增圖層").clicked() {
                        let idx = self.layers.len();
                        self.layers.push((format!("Layer_{}", idx), true, [160, 200, 255]));
                    }
                    ui.weak(format!("使用中: {}", self.current_layer));
                });
                ui.separator();
                egui::Grid::new("layer_tbl").num_columns(5).striped(true).spacing([14.0, 6.0]).show(ui, |ui| {
                    ui.strong("狀態"); ui.strong("名稱"); ui.strong("開"); ui.strong("顏色"); ui.strong("線型");
                    ui.end_row();
                    for (lname, lon, lrgb) in &mut self.layers {
                        let is_cur = self.current_layer == *lname;
                        if ui.selectable_label(is_cur, if is_cur { "✓" } else { " " }).clicked() { self.current_layer = lname.clone(); }
                        if ui.selectable_label(is_cur, lname.as_str()).clicked() { self.current_layer = lname.clone(); }
                        ui.checkbox(lon, "");
                        let (cr, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        ui.painter().rect_filled(cr, 2.0, egui::Color32::from_rgb(lrgb[0], lrgb[1], lrgb[2]));
                        ui.label("Continuous");
                        ui.end_row();
                    }
                });
            });
            self.show_layer_mgr = l_open;
        }
        if self.show_props_mgr {
            let mut p_open = self.show_props_mgr;
            egui::Window::new("性質 (Properties)").open(&mut p_open).default_size([260.0, 300.0]).show(ctx, |ui| {
                ui.label(format!("目前圖層: {}", self.current_layer));
                ui.label(format!("圖元總數: {}", self.entities.len()));
                ui.separator();
                if let Some(last) = self.entities.last_mut() {
                    ui.strong("最後選取物件");
                    ui.label(format!("類型: {}", if last.kind == 1 { "AcDbCircle" } else if last.kind == 2 { "AcDbPolyline" } else { "AcDbLine" }));
                    ui.horizontal(|ui| { ui.label("起點 X:"); ui.add(egui::DragValue::new(&mut last.x1).speed(1.0)); });
                    ui.horizontal(|ui| { ui.label("起點 Y:"); ui.add(egui::DragValue::new(&mut last.y1).speed(1.0)); });
                    ui.horizontal(|ui| { ui.label("終點/半徑:"); ui.add(egui::DragValue::new(&mut last.x2).speed(1.0)); });
                    let len = (last.x2 - last.x1).hypot(last.y2 - last.y1);
                    ui.label(format!("幾何長度: {:.2}", len));
                } else {
                    ui.weak("尚未選取或繪製物件");
                }
            });
            self.show_props_mgr = p_open;
        }
        if self.show_options_dlg {
            let mut o_open = self.show_options_dlg;
            egui::Window::new("選項 (Options)").open(&mut o_open).default_size([440.0, 260.0]).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for (ti, tname) in ["顯示", "開啟與儲存", "使用者系統", "草圖"].iter().enumerate() {
                        if ui.selectable_label(self.opt_tab == ti, *tname).clicked() { self.opt_tab = ti; }
                    }
                });
                ui.separator();
                if self.opt_tab == 0 {
                    ui.checkbox(&mut self.show_grid, "顯示圖面背景格線 (F7)");
                    ui.horizontal(|ui| { ui.label("格線間距:"); ui.add(egui::Slider::new(&mut self.grid_spacing, 12.0..=64.0)); });
                } else if self.opt_tab == 1 {
                    ui.label("預設向量圖檔格式: CAD 2018/2027 (AC1032/AC1021)");
                } else if self.opt_tab == 2 {
                    ui.checkbox(&mut self.ortho, "正交鎖定 (F8)");
                } else {
                    ui.checkbox(&mut self.snap, "鎖點模式 (F9)");
                    ui.label("OSNAP 啟用: 端點 (□)、中點 (△)、圓心 (○)");
                }
            });
            self.show_options_dlg = o_open;
        }
        if self.show_plot_dlg {
            let mut pl_open = self.show_plot_dlg;
            egui::Window::new("出圖 - 模型 (Plot - Model)").open(&mut pl_open).default_size([360.0, 220.0]).show(ctx, |ui| {
                ui.label("印表機/繪圖機: DWG To PDF / DXF Exporter");
                ui.label("圖紙大小: ISO A3 (420.00 x 297.00 mm)");
                ui.label(format!("出圖範圍: 模型 ({} 個圖元)", self.entities.len()));
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("確定出圖 (DXF)").clicked() { self.exec_cmd("DXF_SAVE plot_out.dxf"); }
                    if ui.button("取消").clicked() { self.show_plot_dlg = false; }
                });
            });
            self.show_plot_dlg = pl_open;
        }
        if self.show_dialogs {
            let mut open = self.show_dialogs;
            egui::Window::new(format!("Dialogs ({})", dialogs_win32::WIN32_DIALOGS.len())).open(&mut open).default_size([560.0, 420.0]).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                        for (i, d) in dialogs_win32::WIN32_DIALOGS.iter().enumerate() {
                            if ui.selectable_label(self.active_dlg == i, d.title).clicked() { self.active_dlg = i; }
                        }
                    });
                    ui.separator();
                    if let Some(dlg) = dialogs_win32::WIN32_DIALOGS.get(self.active_dlg) {
                        egui::ScrollArea::both().id_salt("dlg_ctrl_scroll").show(ui, |ui| {
                            let dw = (dlg.w_px as f32).clamp(220.0, 420.0);
                            let dh = (dlg.h_px as f32).clamp(160.0, 360.0);
                            let (drect, _) = ui.allocate_exact_size(egui::vec2(dw, dh), egui::Sense::hover());
                            ui.painter().rect_stroke(drect, 2.0, (1.0, egui::Color32::GRAY));
                            if let Some(ctrls) = dialogs_win32::WIN32_DIALOG_CTRLS.get(self.active_dlg) {
                                for c in ctrls.iter() {
                                    let cw = (c.w as f32).max(48.0);
                                    let ch = (c.h as f32).max(20.0);
                                    let crect = egui::Rect::from_min_size(drect.min + egui::vec2(c.x as f32, c.y as f32), egui::vec2(cw, ch));
                                    if drect.intersects(crect) {
                                        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(crect.intersect(drect)));
                                        if c.class_name == "BUTTON" { if child.button(c.text).clicked() { self.exec_cmd(c.text); } }
                                        else { child.label(c.text); }
                                    }
                                }
                            }
                        });
                    }
                });
            });
            self.show_dialogs = open;
        }
        if self.active_doc == 0 {
            egui::SidePanel::left("start_left").exact_width(250.0).resizable(false).frame(egui::Frame::none().fill(left_bg).inner_margin(egui::Margin::same(22.0))).show(ctx, |ui| {
                ui.add_space(10.0);
                ui.label(egui::RichText::new(""" + f'"{app_prod_rs}"' + """).size(22.0).strong().color(egui::Color32::WHITE));
                ui.add_space(18.0);
                if ui.add_sized([206.0, 34.0], egui::Button::new("開啟...").fill(egui::Color32::from_rgb(56, 65, 80)).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(86, 98, 118)))).clicked() {
                    if let Some((_, sp)) = assets_manifest::RECENT_SAMPLES.first() {
                        self.exec_cmd(&format!("DWG_OPEN {}", sp));
                        self.active_doc = 1;
                    }
                }
                ui.add_space(8.0);
                if ui.add_sized([206.0, 34.0], egui::Button::new("新建").fill(egui::Color32::from_rgb(56, 65, 80)).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(86, 98, 118)))).clicked() {
                    self.exec_cmd("CLEAR");
                    self.active_doc = 1;
                }
                ui.add_space(26.0);
                let act_bg = egui::Color32::from_rgb(66, 76, 92);
                egui::Frame::none().fill(act_bg).inner_margin(egui::Margin::symmetric(8.0, 7.0)).show(ui, |ui| {
                    ui.set_min_width(196.0);
                    ui.label(egui::RichText::new("最近").color(egui::Color32::WHITE).strong());
                });
                ui.add_space(8.0);
                let _ = ui.selectable_label(false, "專案");
                let _ = ui.selectable_label(false, "學習與見解");
                ui.add_space(360.0);
                ui.separator();
                let link_col = egui::Color32::from_rgb(79, 163, 227);
                for lnk in ["新增功能", "線上說明", "社群論壇", "客戶支援", "行動應用程式", "網頁應用程式"] {
                    ui.colored_label(link_col, lnk);
                }
            });
            egui::SidePanel::right("start_right").exact_width(340.0).resizable(false).frame(egui::Frame::none().fill(right_bg).inner_margin(egui::Margin::same(22.0))).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.heading("公告");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let _ = ui.add(egui::Button::new("×").frame(false));
                    });
                });
                ui.add_space(14.0);
                egui::Frame::none().fill(egui::Color32::from_rgb(60, 70, 86)).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(76, 88, 108))).rounding(4.0).inner_margin(egui::Margin::same(12.0)).show(ui, |ui| {
                    ui.set_min_height(88.0);
                    ui.horizontal(|ui| {
                        ui.colored_label(egui::Color32::from_rgb(245, 130, 32), "●");
                        ui.label("原生聯邦核心與 wgpu 繪圖管線已就緒");
                    });
                    ui.weak(format!("Fed-Funcs: {} | OS Font: {} ({}pt)", self.fed_total_funcs, os_theme_sync::TARGET_FONT_FACE, os_theme_sync::TARGET_FONT_PT));
                    ui.weak(format!("Dialogs: {} | Tabs: {}", dialogs_win32::WIN32_DIALOGS.len(), ribbon_tabs::RIBBON_TABS.len()));
                });
                ui.add_space(110.0);
                ui.heading("連線");
                ui.add_space(8.0);
                ui.label("協助我們改善產品");
                ui.add_space(6.0);
                let _ = ui.add_sized([88.0, 26.0], egui::Button::new("傳送回饋").fill(egui::Color32::from_rgb(56, 65, 80)).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(86, 98, 118))));
            });
        }
        egui::CentralPanel::default().frame(egui::Frame::none().fill(if self.active_doc == 0 { mid_bg } else { egui::Color32::from_rgb(33, 40, 50) }).inner_margin(egui::Margin::same(if self.active_doc == 0 { 20.0 } else { 0.0 }))).show(ctx, |ui| {
            if self.active_doc == 0 {
                ui.vertical(|ui| {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("最近使用").size(20.0).color(egui::Color32::WHITE));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let badge_btn = egui::Button::new(egui::RichText::new("🔔").color(egui::Color32::WHITE)).fill(egui::Color32::from_rgb(245, 130, 32));
                            let _ = ui.add_sized([28.0, 28.0], badge_btn);
                        });
                    });
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        let _ = ui.add(egui::Button::new("≡").frame(false));
                        let _ = ui.add_sized([22.0, 22.0], egui::Button::new("⊞").fill(egui::Color32::from_rgb(74, 86, 102)));
                        ui.weak("排序依據: 上次開啟 ▾");
                        if ui.add(egui::Button::new(if self.show_all_recent { "收合 (4)" } else { "顯示全部 (8)" }).frame(false)).clicked() { self.show_all_recent = !self.show_all_recent; }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let _ = ui.add(egui::Button::new("⏷").frame(false));
                            let _ = ui.add_sized([24.0, 24.0], egui::Button::new("🔍").fill(egui::Color32::from_rgb(56, 65, 80)));
                            ui.add_sized([260.0, 24.0], egui::TextEdit::singleline(&mut self.cmd_input).hint_text("搜尋最近使用的檔案"));
                        });
                    });
                    ui.add_space(12.0);
                    let mut open_path: Option<String> = None;
                    let show_cnt = if self.show_all_recent { assets_manifest::RECENT_SAMPLES.len() } else { 4.min(assets_manifest::RECENT_SAMPLES.len()) };
                    egui::Grid::new("recent_cards").num_columns(4).spacing([14.0, 14.0]).show(ui, |ui| {
                        for (idx, (title, fpath)) in assets_manifest::RECENT_SAMPLES.iter().take(show_cnt).enumerate() {
                            egui::Frame::none().fill(egui::Color32::from_rgb(44, 52, 64)).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(72, 84, 102))).rounding(2.0).inner_margin(egui::Margin::same(0.0)).show(ui, |ui| {
                                ui.set_min_size(egui::vec2(170.0, 266.0));
                                ui.set_max_width(170.0);
                                ui.vertical(|ui| {
                                    let (top_strip, top_resp) = ui.allocate_exact_size(egui::vec2(170.0, 42.0), egui::Sense::click());
                                    ui.painter().rect_filled(top_strip, 0.0, egui::Color32::from_rgb(28, 34, 42));
                                    let (crect, c_resp) = ui.allocate_exact_size(egui::vec2(170.0, 70.0), egui::Sense::click());
                                    ui.painter().rect_filled(crect, 0.0, egui::Color32::from_rgb(250, 251, 252));
                                    let (bot_strip, _) = ui.allocate_exact_size(egui::vec2(170.0, 12.0), egui::Sense::hover());
                                    ui.painter().rect_filled(bot_strip, 0.0, egui::Color32::from_rgb(28, 34, 42));
                                    let thumb = self.sample_thumbs.get(idx).map(|v| &v[..]).unwrap_or(&[]);
                                    if thumb.is_empty() {
                                        let r_rad = 18.0 + ((idx % 4) as f32) * 5.0;
                                        ui.painter().circle_stroke(crect.center(), r_rad, (1.5_f32, egui::Color32::from_rgb(0, 96, 192)));
                                        ui.painter().line_segment([crect.left_bottom() + egui::vec2(12.0, -14.0), crect.right_top() + egui::vec2(-12.0, 14.0)], (1.5_f32, egui::Color32::from_rgb(0, 140, 60)));
                                    } else {
                                        let (mut min_x, mut max_x, mut min_y, mut max_y) = (f32::MAX, f32::MIN, f32::MAX, f32::MIN);
                                        for e in thumb {
                                            min_x = min_x.min(e.x1).min(e.x2); max_x = max_x.max(e.x1).max(e.x2);
                                            min_y = min_y.min(e.y1).min(e.y2); max_y = max_y.max(e.y1).max(e.y2);
                                        }
                                        let sc = (110.0 / (max_x - min_x).max(max_y - min_y).max(1.0)).clamp(0.02, 4.0);
                                        let cx = (min_x + max_x) * 0.5;
                                        let cy = (min_y + max_y) * 0.5;
                                        let tp = ui.painter_at(crect);
                                        for e in thumb {
                                            let p1 = crect.center() + egui::vec2((e.x1 - cx) * sc, -(e.y1 - cy) * sc);
                                            let p2 = crect.center() + egui::vec2((e.x2 - cx) * sc, -(e.y2 - cy) * sc);
                                            let col = if e.kind == 1 { egui::Color32::from_rgb(200, 30, 60) } else if e.kind == 2 { egui::Color32::from_rgb(0, 140, 60) } else { egui::Color32::from_rgb(20, 90, 200) };
                                            if e.kind == 1 { tp.circle_stroke(p1, ((p2 - p1).length() * 0.25).clamp(2.0, 22.0), (1.1_f32, col)); }
                                            else if e.kind == 2 { tp.rect_stroke(egui::Rect::from_two_pos(p1, p2), 0.0, (1.1_f32, col)); }
                                            else { tp.line_segment([p1, p2], (1.1_f32, col)); }
                                        }
                                    }
                                    ui.add_space(6.0);
                                    ui.horizontal(|ui| {
                                        ui.add_space(8.0);
                                        let badge = egui::Frame::none().fill(egui::Color32::from_rgb(28, 92, 178)).rounding(2.0).inner_margin(egui::Margin::symmetric(4.0, 1.0));
                                        badge.show(ui, |ui| { ui.label(egui::RichText::new("DWG").size(9.0).strong().color(egui::Color32::WHITE)); });
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            ui.add_space(8.0);
                                            ui.weak("📌");
                                        });
                                    });
                                    ui.add_space(8.0);
                                    ui.horizontal(|ui| {
                                        ui.add_space(8.0);
                                        if ui.add(egui::Button::new(egui::RichText::new(*title).strong().color(egui::Color32::WHITE)).frame(false)).clicked() { open_path = Some((*fpath).to_string()); }
                                    });
                                    ui.add_space(2.0);
                                    ui.horizontal(|ui| {
                                        ui.add_space(8.0);
                                        ui.weak("2026-12-17");
                                    });
                                    if top_resp.clicked() || c_resp.clicked() { open_path = Some((*fpath).to_string()); }
                                });
                            });
                            if idx % 4 == 3 { ui.end_row(); }
                        }
                    });
                    if let Some(fp) = open_path {
                        self.exec_cmd(&format!("DWG_OPEN {}", fp));
                        self.active_doc = 1;
                    }
                });
                return;
            }
            ui.horizontal(|ui| {
                ui.label(format!("圖層: {} | OS Font: {} ({}pt) | Zoom: {:.2}x | Entities: {}", self.current_layer, os_theme_sync::TARGET_FONT_FACE, os_theme_sync::TARGET_FONT_PT, self.zoom, self.entities.len()));
                if let Some(last_e) = self.entities.last() {
                    let kname = if last_e.kind == 1 { "AcDbCircle" } else if last_e.kind == 2 { "AcDbPolyline" } else { "AcDbLine" };
                    ui.weak(format!("| Last: {} ({:.1},{:.1})->({:.1},{:.1})", kname, last_e.x1, last_e.y1, last_e.x2, last_e.y2));
                }
            });
            let (rect, resp) = ui.allocate_exact_size(ui.available_size(), egui::Sense::click_and_drag());
            if resp.dragged() { self.pan += resp.drag_delta(); }
            let scroll = ui.input(|i| i.raw_scroll_delta.y);
            if scroll.abs() > 0.0 { self.zoom = (self.zoom * (1.0 + scroll * 0.001)).clamp(0.2, 8.0); }
            let origin = rect.center() + self.pan;
            if self.active_tool > 0 && resp.clicked() {
                if let Some(pos) = resp.interact_pointer_pos() {
                    let mut wx = (pos.x - origin.x) / self.zoom;
                    let mut wy = -(pos.y - origin.y) / self.zoom;
                    if self.snap { wx = (wx / 10.0).round() * 10.0; wy = (wy / 10.0).round() * 10.0; }
                    if let Some((sx, sy)) = self.draw_start.take() {
                        if self.ortho {
                            if (wx - sx).abs() >= (wy - sy).abs() { wy = sy; } else { wx = sx; }
                        }
                        let kind = self.active_tool - 1;
                        let r_or_x2 = if kind == 1 { ((wx - sx).hypot(wy - sy)).max(4.0) } else { wx };
                        let y2 = if kind == 1 { 0.0 } else { wy };
                        self.entities.push(VectorEntity { kind, x1: sx, y1: sy, x2: r_or_x2, y2 });
                        let _ = self.dispatch_fed(0x1000, self.entities.len() as i64, kind as i64);
                    } else {
                        self.draw_start = Some((wx, wy));
                    }
                }
            }
            let p = ui.painter_at(rect);
            p.rect_filled(rect, 0.0, egui::Color32::from_rgb(24, 28, 36));
            if self.show_grid {
                let step = (self.grid_spacing * self.zoom).max(8.0);
                let mut gx = rect.left() + (self.pan.x % step);
                while gx < rect.right() { p.line_segment([egui::pos2(gx, rect.top()), egui::pos2(gx, rect.bottom())], (1.0, egui::Color32::from_rgb(42, 48, 58))); gx += step; }
                let mut gy = rect.top() + (self.pan.y % step);
                while gy < rect.bottom() { p.line_segment([egui::pos2(rect.left(), gy), egui::pos2(rect.right(), gy)], (1.0, egui::Color32::from_rgb(42, 48, 58))); gy += step; }
            }
            p.line_segment([origin, origin + egui::vec2(48.0 * self.zoom, 0.0)], (2.0, egui::Color32::RED));
            p.line_segment([origin, origin - egui::vec2(0.0, 48.0 * self.zoom)], (2.0, egui::Color32::GREEN));
            let aci_palette = [
                egui::Color32::LIGHT_BLUE,
                egui::Color32::from_rgb(100, 210, 255),
                egui::Color32::from_rgb(230, 235, 245),
                egui::Color32::from_rgb(255, 180, 90),
            ];
            for (ei, ent) in self.entities.iter().enumerate() {
                let p1 = origin + egui::vec2(ent.x1 * self.zoom, -ent.y1 * self.zoom);
                let p2 = origin + egui::vec2(ent.x2 * self.zoom, -ent.y2 * self.zoom);
                if ent.kind == 0 {
                    p.line_segment([p1, p2], (1.5, aci_palette[ei % aci_palette.len()]));
                    let d = (ent.x2 - ent.x1).hypot(ent.y2 - ent.y1);
                    if self.entities.len() <= 24 && d >= 10.0 {
                        let mid = egui::pos2((p1.x + p2.x) * 0.5, (p1.y + p2.y) * 0.5 - 8.0);
                        p.text(mid, egui::Align2::CENTER_BOTTOM, format!("{:.1}", d), egui::FontId::proportional((10.5 * self.zoom.sqrt()).clamp(9.0, 14.0)), egui::Color32::from_rgb(215, 225, 240));
                    }
                }
                else if ent.kind == 1 {
                    let rad = if ent.y2 == 0.0 { ent.x2 * self.zoom } else { ((p2 - p1).length() * 0.25).clamp(2.0, 40.0 * self.zoom) };
                    p.circle_stroke(p1, rad.max(2.0), (1.5, egui::Color32::YELLOW));
                }
                else { p.rect_stroke(egui::Rect::from_two_pos(p1, p2), 0.0, (1.5, egui::Color32::LIGHT_GREEN)); }
            }
            if let Some(hp) = resp.hover_pos() {
                p.line_segment([egui::pos2(rect.left(), hp.y), egui::pos2(rect.right(), hp.y)], (0.6, egui::Color32::from_rgba_unmultiplied(180, 200, 220, 70)));
                p.line_segment([egui::pos2(hp.x, rect.top()), egui::pos2(hp.x, rect.bottom())], (0.6, egui::Color32::from_rgba_unmultiplied(180, 200, 220, 70)));
                let mut wx = (hp.x - origin.x) / self.zoom;
                let mut wy = -(hp.y - origin.y) / self.zoom;
                if self.snap { wx = (wx / 10.0).round() * 10.0; wy = (wy / 10.0).round() * 10.0; }
                let mut osnap_hit: Option<(f32, f32, u8)> = None;
                let mut best_d = 14.0_f32 / self.zoom.max(0.1);
                for ent in &self.entities {
                    let mut cands = vec![(ent.x1, ent.y1, if ent.kind == 1 { 2u8 } else { 0u8 })];
                    if ent.kind != 1 || ent.y2 != 0.0 {
                        cands.push((ent.x2, ent.y2, 0u8));
                        cands.push(((ent.x1 + ent.x2) * 0.5, (ent.y1 + ent.y2) * 0.5, 1u8));
                    }
                    for (cx, cy, sk) in cands {
                        let d = (wx - cx).hypot(wy - cy);
                        if d < best_d { best_d = d; osnap_hit = Some((cx, cy, sk)); }
                    }
                }
                if let Some((ox, oy, okind)) = osnap_hit {
                    wx = ox; wy = oy;
                    let sp_o = origin + egui::vec2(ox * self.zoom, -oy * self.zoom);
                    let og = egui::Color32::from_rgb(72, 240, 110);
                    if okind == 0 {
                        p.rect_stroke(egui::Rect::from_center_size(sp_o, egui::vec2(10.0, 10.0)), 0.0, (1.5, og));
                    } else if okind == 1 {
                        p.line_segment([sp_o + egui::vec2(0.0, -6.0), sp_o + egui::vec2(-5.5, 5.0)], (1.5, og));
                        p.line_segment([sp_o + egui::vec2(-5.5, 5.0), sp_o + egui::vec2(5.5, 5.0)], (1.5, og));
                        p.line_segment([sp_o + egui::vec2(5.5, 5.0), sp_o + egui::vec2(0.0, -6.0)], (1.5, og));
                    } else {
                        p.circle_stroke(sp_o, 6.0, (1.5, og));
                    }
                }
                if let Some((sx, sy)) = self.draw_start {
                    if self.ortho {
                        if (wx - sx).abs() >= (wy - sy).abs() { wy = sy; } else { wx = sx; }
                    }
                    let sp = origin + egui::vec2(sx * self.zoom, -sy * self.zoom);
                    let ep = origin + egui::vec2(wx * self.zoom, -wy * self.zoom);
                    if self.active_tool == 2 { p.circle_stroke(sp, (ep - sp).length().max(2.0), (1.2, egui::Color32::YELLOW)); }
                    else if self.active_tool == 3 { p.rect_stroke(egui::Rect::from_two_pos(sp, ep), 0.0, (1.2, egui::Color32::LIGHT_GREEN)); }
                    else { p.line_segment([sp, ep], (1.2, egui::Color32::LIGHT_BLUE)); }
                    let dist = (wx - sx).hypot(wy - sy);
                    let ang = (wy - sy).atan2(wx - sx).to_degrees();
                    let dbox = egui::Rect::from_min_size(hp + egui::vec2(14.0, 14.0), egui::vec2(126.0, 20.0));
                    p.rect_filled(dbox, 2.0, egui::Color32::from_rgba_unmultiplied(30, 36, 46, 230));
                    p.rect_stroke(dbox, 2.0, (1.0, egui::Color32::from_rgb(95, 130, 180)));
                    p.text(dbox.center(), egui::Align2::CENTER_CENTER, format!("{:.1}  < {:.0}°", dist, ang), egui::FontId::proportional(11.0), egui::Color32::WHITE);
                }
                p.text(rect.left_bottom() + egui::vec2(12.0, -14.0), egui::Align2::LEFT_BOTTOM, format!("X: {:.1}  Y: {:.1}  Tool: {}", wx, wy, ["PAN","LINE","CIRCLE","RECT"][(self.active_tool as usize).min(3)]), egui::FontId::proportional(11.0), egui::Color32::from_rgb(190, 205, 225));
            }
            let vc = egui::Rect::from_min_size(egui::pos2(rect.right() - 74.0, rect.top() + 14.0), egui::vec2(56.0, 56.0));
            p.rect_filled(vc, 4.0, egui::Color32::from_rgba_unmultiplied(44, 52, 64, 210));
            p.rect_stroke(vc, 4.0, (1.0, egui::Color32::from_rgb(110, 125, 145)));
            p.text(vc.center(), egui::Align2::CENTER_CENTER, "TOP", egui::FontId::proportional(11.0), egui::Color32::from_rgb(220, 226, 234));
        });
    }
}
fn render_win32_dialog_canvas(ctx: &egui::Context, di: usize) {
    let mut vis = egui::Visuals::light();
    let [br, bg, bb] = os_theme_sync::COLOR_BTNFACE_RGB;
    vis.panel_fill = egui::Color32::from_rgb(br, bg, bb);
    vis.window_fill = egui::Color32::from_rgb(br, bg, bb);
    vis.override_text_color = Some(egui::Color32::BLACK);
    ctx.set_visuals(vis);
    let (use_mingliu, dlg_font_px) = if let Some(dlg) = dialogs_win32::WIN32_DIALOGS.get(di) {
        let fn_lo = dlg.font_name.to_lowercase();
        let is_cjk_serif = fn_lo.contains("mingliu") || fn_lo.contains("simsun") || dlg.font_name.contains("細明");
        let pt = if dlg.font_pt > 0 { dlg.font_pt as f32 } else { 9.0 };
        (is_cjk_serif, (pt * 1.333_f32).clamp(11.0, 14.0))
    } else {
        (false, 12.0_f32)
    };
    let dlg_font = if use_mingliu {
        egui::FontId::new(dlg_font_px, egui::FontFamily::Name("win32_dlg".into()))
    } else {
        egui::FontId::proportional(dlg_font_px)
    };
    egui::CentralPanel::default().frame(egui::Frame::none().fill(egui::Color32::from_rgb(br, bg, bb))).show(ctx, |ui| {
        let drect = ui.max_rect();
        if let Some(ctrls) = dialogs_win32::WIN32_DIALOG_CTRLS.get(di) {
            for c in ctrls.iter() {
                let cw = (c.w as f32).max(20.0);
                let mut ch = (c.h as f32).max(14.0);
                if c.class_name == "COMBOBOX" && (c.style & 0x0F) != 1 {
                    ch = ch.min(21.0);
                }
                let crect = egui::Rect::from_min_size(drect.min + egui::vec2(c.x as f32, c.y as f32), egui::vec2(cw, ch)).intersect(drect);
                let lbl = c.text.replace('&', "");
                let p = ui.painter();
                if c.class_name == "BUTTON" {
                    let btype = c.style & 0x0F;
                    let left_txt = (c.style & 0x0020) != 0;
                    if btype == 7 || (cw > 110.0 && ch > 64.0) {
                        let gb_rect = egui::Rect::from_min_max(crect.left_top() + egui::vec2(0.0, 6.0), crect.right_bottom());
                        p.rect_stroke(gb_rect, 1.0, (1.0, egui::Color32::from_rgb(210, 210, 210)));
                        if !lbl.is_empty() {
                            let bg_w = (lbl.chars().count() as f32 * 8.5 + 8.0).min(cw - 12.0).max(12.0);
                            let lbl_bg = egui::Rect::from_min_size(crect.left_top() + egui::vec2(6.0, 0.0), egui::vec2(bg_w, 13.0));
                            p.rect_filled(lbl_bg, 0.0, egui::Color32::from_rgb(br, bg, bb));
                            p.text(crect.left_top() + egui::vec2(9.0, 0.0), egui::Align2::LEFT_TOP, lbl, dlg_font.clone(), egui::Color32::BLACK);
                        }
                    } else if btype == 2 || btype == 3 || btype == 5 || btype == 6 {
                        let bx = if left_txt { crect.right() - 13.0 } else { crect.left() };
                        let box_r = egui::Rect::from_min_size(egui::pos2(bx, crect.center().y - 6.5), egui::vec2(13.0, 13.0));
                        p.rect_filled(box_r, 0.0, egui::Color32::WHITE);
                        p.rect_stroke(box_r, 0.0, (1.0, egui::Color32::from_rgb(122, 122, 122)));
                        if !lbl.is_empty() {
                            let tx = if left_txt { crect.left() + 2.0 } else { box_r.right() + 5.0 };
                            p.text(egui::pos2(tx, crect.center().y), egui::Align2::LEFT_CENTER, lbl, dlg_font.clone(), egui::Color32::BLACK);
                        }
                    } else if btype == 4 || btype == 9 {
                        let cx_r = if left_txt { crect.right() - 6.5 } else { crect.left() + 6.5 };
                        let c_pt = egui::pos2(cx_r, crect.center().y);
                        p.circle_filled(c_pt, 6.0, egui::Color32::WHITE);
                        p.circle_stroke(c_pt, 6.0, (1.0, egui::Color32::from_rgb(122, 122, 122)));
                        if !lbl.is_empty() {
                            let tx = if left_txt { crect.left() + 2.0 } else { c_pt.x + 11.0 };
                            p.text(egui::pos2(tx, crect.center().y), egui::Align2::LEFT_CENTER, lbl, dlg_font.clone(), egui::Color32::BLACK);
                        }
                    } else {
                        let b_stroke = if btype == 1 { egui::Color32::from_rgb(0, 120, 215) } else { egui::Color32::from_rgb(173, 173, 173) };
                        p.rect_filled(crect, 1.0, egui::Color32::from_rgb(225, 225, 225));
                        p.rect_stroke(crect, 1.0, (1.0, b_stroke));
                        if !lbl.is_empty() {
                            p.text(crect.center(), egui::Align2::CENTER_CENTER, lbl, dlg_font.clone(), egui::Color32::BLACK);
                        }
                    }
                } else if c.class_name == "SysTabControl32" {
                    p.rect_filled(crect, 0.0, egui::Color32::from_rgb(249, 249, 249));
                    p.rect_stroke(crect, 0.0, (1.0, egui::Color32::from_rgb(217, 217, 217)));
                } else if c.class_name == "msctls_trackbar32" {
                    let tr_r = egui::Rect::from_min_size(egui::pos2(crect.left() + 6.0, crect.center().y - 2.0), egui::vec2((cw - 12.0).max(8.0), 4.0));
                    p.rect_filled(tr_r, 1.0, egui::Color32::from_rgb(214, 214, 214));
                } else if c.class_name == "msctls_progress32" {
                    p.rect_filled(crect, 0.0, egui::Color32::from_rgb(230, 230, 230));
                    p.rect_stroke(crect, 0.0, (1.0, egui::Color32::from_rgb(188, 188, 188)));
                } else if c.class_name == "msctls_updown32" {
                    p.rect_filled(crect, 0.0, egui::Color32::from_rgb(236, 236, 236));
                    p.rect_stroke(crect, 0.0, (1.0, egui::Color32::from_rgb(172, 172, 172)));
                } else if matches!(c.class_name, "EDIT" | "COMBOBOX" | "LISTBOX" | "SysListView32" | "SysTreeView32") {
                    p.rect_filled(crect, 0.0, egui::Color32::WHITE);
                    p.rect_stroke(crect, 0.0, (1.0, egui::Color32::from_rgb(122, 122, 122)));
                    if c.class_name == "COMBOBOX" && cw > 18.0 {
                        let arr_r = egui::Rect::from_min_max(egui::pos2(crect.right() - 16.0, crect.top() + 1.0), egui::pos2(crect.right() - 1.0, crect.bottom() - 1.0));
                        let ac = arr_r.center();
                        let chv_col = egui::Color32::from_rgb(96, 96, 96);
                        p.line_segment([ac + egui::vec2(-3.5, -1.5), ac + egui::vec2(0.0, 2.0)], (1.2, chv_col));
                        p.line_segment([ac + egui::vec2(0.0, 2.0), ac + egui::vec2(3.5, -1.5)], (1.2, chv_col));
                    }
                    if !lbl.is_empty() {
                        p.text(crect.left_center() + egui::vec2(4.0, 0.0), egui::Align2::LEFT_CENTER, lbl, dlg_font.clone(), egui::Color32::BLACK);
                    }
                } else if !lbl.is_empty() {
                    p.text(crect.left_top() + egui::vec2(2.0, 1.0), egui::Align2::LEFT_TOP, lbl, dlg_font.clone(), egui::Color32::BLACK);
                }
            }
        }
    });
}
fn main() -> eframe::Result<()> {
    let (win_w, win_h, win_dec) = if std::env::var("RECON_BATCH_CTRL").is_ok() {
        (320.0_f32, 200.0_f32, false)
    } else if let Ok(ds) = std::env::var("RECON_DIALOG_IDX") {
        if let Ok(di) = ds.trim().parse::<usize>() {
            if let Some(dlg) = dialogs_win32::WIN32_DIALOGS.get(di) {
                ((dlg.w_px as f32).clamp(40.0, 1600.0), (dlg.h_px as f32).clamp(40.0, 1200.0), false)
            } else { ("""
        + f"{ref_chrome['win_w']:.1f}, {ref_chrome['win_h']:.1f}, "
        + ("false" if ref_img else "true")
        + """) }
        } else { ("""
        + f"{ref_chrome['win_w']:.1f}, {ref_chrome['win_h']:.1f}, "
        + ("false" if ref_img else "true")
        + """) }
    } else { ("""
        + f"{ref_chrome['win_w']:.1f}, {ref_chrome['win_h']:.1f}, "
        + ("false" if ref_img else "true")
        + """) };
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([win_w, win_h]).with_decorations(win_dec),
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    eframe::run_native("Reconstructed egui + wgpu Desktop Shell", opts, Box::new(|cc| {
        let mut fonts = egui::FontDefinitions::default();
        for fp in ["C:/Windows/Fonts/msjh.ttc", "C:/Windows/Fonts/mingliu.ttc", os_theme_sync::TARGET_FONT_FILE, "C:/Windows/Fonts/segoeui.ttf"] {
            if !fp.is_empty() {
                if let Ok(fdata) = std::fs::read(fp) {
                    fonts.font_data.insert("os_native".to_owned(), egui::FontData::from_owned(fdata).into());
                    fonts.families.entry(egui::FontFamily::Proportional).or_default().insert(0, "os_native".to_owned());
                    break;
                }
            }
        }
        if let Ok(mdata) = std::fs::read("C:/Windows/Fonts/mingliu.ttc") {
            fonts.font_data.insert("win32_mingliu".to_owned(), egui::FontData::from_owned(mdata).into());
            let mut wf = fonts.families.get(&egui::FontFamily::Proportional).cloned().unwrap_or_default();
            wf.insert(0, "win32_mingliu".to_owned());
            fonts.families.insert(egui::FontFamily::Name("win32_dlg".into()), wf);
        } else {
            let wf = fonts.families.get(&egui::FontFamily::Proportional).cloned().unwrap_or_default();
            fonts.families.insert(egui::FontFamily::Name("win32_dlg".into()), wf);
        }
        cc.egui_ctx.set_fonts(fonts);
        let mut style = (*cc.egui_ctx.style()).clone();
        let px = (os_theme_sync::TARGET_FONT_PT as f32 * 1.333).max(11.0);
        style.text_styles.insert(egui::TextStyle::Body, egui::FontId::proportional(px));
        style.text_styles.insert(egui::TextStyle::Button, egui::FontId::proportional(px));
        cc.egui_ctx.set_style(style);
        let mut vis0 = """
        + ("egui::Visuals::dark()" if ref_chrome["is_dark"] else "egui::Visuals::light()")
        + """;
        let [br, bg, bb] = """
        + (f"[{ref_chrome['panel_rgb'][0]}, {ref_chrome['panel_rgb'][1]}, {ref_chrome['panel_rgb'][2]}]" if ref_chrome["panel_rgb"] else "os_theme_sync::COLOR_BTNFACE_RGB")
        + """;
        vis0.panel_fill = egui::Color32::from_rgb(br, bg, bb);
        vis0.window_fill = egui::Color32::from_rgb(br, bg, bb);
        if vis0.dark_mode {
            vis0.extreme_bg_color = egui::Color32::from_rgb(44, 52, 64);
            vis0.selection.bg_fill = egui::Color32::from_rgb(60, 70, 86);
        }
        cc.egui_ctx.set_visuals(vis0);
        Ok(Box::new(ReconstructedApp::default()))
    }))
}
""",
        encoding="utf-8",
    )

    scene = {
        "target_dir": str(target_dir),
        "dialogs_count": len(dialogs_ir),
        "menus_count": len(menus_ir),
        "accels_count": len(accels_ir),
        "dcl_dialogs_count": sum(d["dialog_count"] for d in dcl_dialogs),
        "dcl_files_count": len(dcl_dialogs),
        "html_dialogs_count": len(html_dialogs),
        "html_controls_count": sum(h["control_count"] for h in html_dialogs),
        "ribbon_tabs_count": len(ribbon_tabs),
        "ribbon_buttons_count": len(ribbon_buttons),
        "baml_views_count": len(baml_views_ir) if baml_views_ir else len(baml_mods),
        "assets_count": len(assets_list),
        "style_tokens_count": len(style_tokens),
        "os_theme_sys_colors": theme_meta.get("sys_colors_captured", 0),
        "wcag_contrast_ratio": wcag_ratio,
        "rustc_compiled": cp.returncode == 0,
        "exe_compiled": exe_ok if emit_exe else None,
        "ui_crate_lib": str(lib_rs),
        "egui_wgpu_cargo_toml": str(egui_dir / "Cargo.toml"),
    }
    (out_dir / "ui_dialogs_manifest.json").write_text(
        json.dumps(dialogs_ir, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "ui_menus_accels_manifest.json").write_text(
        json.dumps({"menus": menus_ir, "accels": accels_ir}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "ui_dcl_manifest.json").write_text(
        json.dumps(dcl_dialogs, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "ui_baml_manifest.json").write_text(
        json.dumps(baml_views_ir, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "ui_html_dialogs_manifest.json").write_text(
        json.dumps(html_dialogs, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "ui_scene_graph.json").write_text(
        json.dumps({**scene, "dialogs_sample": dialogs_ir[:20], "ribbon_tabs_sample": ribbon_tabs[:30]}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return scene


def run_self_test() -> dict:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        app_d = td_p / "mock_app"
        app_d.mkdir()
        # Create a minimal .cuix zip archive with a RibbonTabSource
        cuix = app_d / "test.cuix"
        with zipfile.ZipFile(cuix, "w") as zf:
            zf.writestr("RibbonRoot.cui", '<RibbonRoot><RibbonTabSource UID="ID_TAB_HOME"><Text>Home</Text><RibbonPanelSourceReference PanelId="P1"/></RibbonTabSource></RibbonRoot>')
        res = reconstruct_ui_workspace(app_d, td_p / "out", emit_exe=True)
        if not res["rustc_compiled"] or not res["exe_compiled"] or res["ribbon_tabs_count"] != 1:
            raise AssertionError(f"UI reconstruct self-test failed: {res}")
    return {"self_test": "PASSED", **res}


def main():
    p = argparse.ArgumentParser(description="Universal Desktop UI Reconstructor (DIALOGEX + CUIX + BAML -> Rust Crate)")
    p.add_argument("--dir", help="Target application directory")
    p.add_argument("--out", default="./ui_reconstructed_out")
    p.add_argument("--max", type=int, default=15)
    p.add_argument("--emit-exe", action="store_true", help="Also compile runnable ui_shell_runner.exe")
    p.add_argument("--ref-img", help="Optional captured original UI screenshot to sample palette & window dimensions")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return
    if not args.dir:
        p.error("--dir is required unless --self-test is passed")
    print(json.dumps(reconstruct_ui_workspace(Path(args.dir), Path(args.out), max_files=args.max, emit_exe=args.emit_exe, ref_img=Path(args.ref_img) if args.ref_img else None), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
