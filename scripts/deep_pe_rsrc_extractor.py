"""Deep PE .rsrc Binary Extractor (Zero external dependencies, pure Python).
Parses Windows PE32/PE32+ section headers and .rsrc resource tree to directly extract:
  - RT_DIALOG / DIALOGEX binary templates (exact DLU x, y, w, h, DPI*1.5 px, font, style, controls)
  - RT_VERSION (VS_FIXEDFILEINFO exact file/product version)
Bridges REA binary inspection directly with Win32/egui DLU pixel parity.
"""
import argparse
import hashlib
import json
from urllib.parse import quote
import struct
from pathlib import Path

RT_CURSOR = 1
RT_BITMAP = 2
RT_ICON = 3
RT_MENU = 4
RT_DIALOG = 5
RT_STRING = 6
RT_ACCELERATOR = 9
RT_RCDATA = 10
RT_GROUP_CURSOR = 12
RT_GROUP_ICON = 14
RT_VERSION = 16
RT_HTML = 23
RT_MANIFEST = 24
RT_TOOLBAR = 241


def parse_pe_exports(data: bytes, pe_off: int, rva_to_raw) -> list[str]:
    """Parse PE32/PE32+ Export Directory Table (crucial for .arx/.crx/.dbx/.dll)."""
    magic = read_u16(data, pe_off + 24)
    is_pe64 = (magic == 0x20B)
    dd_off = pe_off + 24 + (112 if is_pe64 else 96)
    if dd_off + 8 > len(data):
        return []
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)  # DataDirectory[0] = Export
    if exp_rva == 0 or exp_sz == 0:
        return []
    exp_raw = rva_to_raw(exp_rva)
    if exp_raw is None or exp_raw + 40 > len(data):
        return []
    num_names = struct.unpack_from("<I", data, exp_raw + 24)[0]
    names_rva = struct.unpack_from("<I", data, exp_raw + 32)[0]
    names_raw = rva_to_raw(names_rva)
    if names_raw is None:
        return []
    exports = []
    for i in range(min(num_names, 2000)):
        if names_raw + (i + 1) * 4 > len(data):
            break
        str_rva = struct.unpack_from("<I", data, names_raw + i * 4)[0]
        str_raw = rva_to_raw(str_rva)
        if str_raw is not None:
            end = data.find(b"\x00", str_raw, min(len(data), str_raw + 260))
            if end > str_raw:
                exports.append(data[str_raw:end].decode("ascii", errors="replace"))
    return exports


def parse_menu_blob(blob: bytes, res_id: str) -> dict | None:
    if len(blob) < 4:
        return None
    ver, hdr_sz = struct.unpack_from("<HH", blob, 0)
    off = 4 + hdr_sz
    items = []
    if ver == 0:
        while off + 4 <= len(blob):
            flags = read_u16(blob, off)
            off += 2
            is_popup = bool(flags & 0x0010)
            is_end = bool(flags & 0x0080)
            cmd_id = 0
            if not is_popup:
                if off + 2 > len(blob):
                    break
                cmd_id = read_u16(blob, off)
                off += 2
            end = off
            while end + 1 < len(blob):
                ch = read_u16(blob, end)
                end += 2
                if ch == 0:
                    break
            txt = blob[off:end - 2].decode("utf-16-le", errors="replace")
            off = end
            items.append({"id": cmd_id, "popup": is_popup, "text": txt})
            if len(items) > 5000:
                break
    return {"resource_id": res_id, "item_count": len(items), "items": items}


def parse_accel_blob(blob: bytes, res_id: str) -> dict:
    entries = []
    for off in range(0, len(blob) - 7, 8):
        f_virt, key, cmd, _ = struct.unpack_from("<HHHH", blob, off)
        mods = []
        if f_virt & 0x08:
            mods.append("Ctrl")
        if f_virt & 0x10:
            mods.append("Alt")
        if f_virt & 0x04:
            mods.append("Shift")
        key_str = chr(key) if (f_virt & 0x01 == 0 and 32 <= key <= 126) else f"VK_{key:#x}"
        entries.append({"shortcut": "+".join(mods + [key_str]), "cmd_id": cmd})
        if f_virt & 0x80:
            break
    return {"resource_id": res_id, "count": len(entries), "entries": entries}


def parse_pe_imports(data: bytes, pe_off: int, rva_to_raw) -> list[dict]:
    """Parse PE32/PE32+ Import Directory Table (DLL names + imported API functions)."""
    magic = read_u16(data, pe_off + 24)
    is_pe64 = (magic == 0x20B)
    dd_off = pe_off + 24 + (112 if is_pe64 else 96)
    if dd_off + 16 > len(data):
        return []
    imp_rva, imp_sz = struct.unpack_from("<II", data, dd_off + 8)  # DataDirectory[1] = Import
    if imp_rva == 0 or imp_sz == 0:
        return []
    imp_raw = rva_to_raw(imp_rva)
    if imp_raw is None:
        return []

    def read_cstr(raw_off: int) -> str:
        end = data.find(b"\x00", raw_off, min(len(data), raw_off + 260))
        return data[raw_off:end].decode("ascii", errors="replace") if end > raw_off else ""

    imports = []
    pos = imp_raw
    while pos + 20 <= len(data):
        ilt_rva, ts, fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, pos)
        if ilt_rva == 0 and name_rva == 0:
            break
        name_raw = rva_to_raw(name_rva)
        dll_name = read_cstr(name_raw) if name_raw is not None else f"rva:0x{name_rva:x}"
        thunk_rva = ilt_rva or iat_rva
        thunk_raw = rva_to_raw(thunk_rva)
        funcs = []
        if thunk_raw is not None:
            step = 8 if is_pe64 else 4
            ord_flag = (1 << 63) if is_pe64 else (1 << 31)
            tpos = thunk_raw
            for _ in range(512):
                if tpos + step > len(data):
                    break
                val = struct.unpack_from("<Q" if is_pe64 else "<I", data, tpos)[0]
                if val == 0:
                    break
                if val & ord_flag:
                    funcs.append(f"Ordinal#{val & 0xFFFF}")
                else:
                    hint_raw = rva_to_raw(val & 0x7FFFFFFF)
                    if hint_raw is not None and hint_raw + 2 < len(data):
                        funcs.append(read_cstr(hint_raw + 2))
                tpos += step
        imports.append({"dll": dll_name, "api_count": len(funcs), "apis": funcs})
        pos += 20
    return imports


def parse_version_blob(blob: bytes) -> str | None:
    idx = blob.find(b"\xbd\x04\xef\xfe")  # VS_FIXEDFILEINFO signature 0xFEEF04BD
    if idx < 0 or idx + 20 > len(blob):
        return None
    ms, ls = struct.unpack_from("<II", blob, idx + 8)
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def parse_string_table(blob: bytes, block_id: int) -> list[dict]:
    entries = []
    off = 0
    base_id = (block_id - 1) * 16
    for i in range(16):
        if off + 2 > len(blob):
            break
        slen = read_u16(blob, off)
        off += 2
        if slen > 0 and off + slen * 2 <= len(blob):
            txt = blob[off:off + slen * 2].decode("utf-16-le", errors="replace")
            entries.append({"id": base_id + i, "text": txt})
        off += slen * 2
    return entries


def parse_registry_script(blob: bytes, resource_id: str) -> dict:
    """Decode MFC REGISTRY resources as lossless text plus line inventory."""
    text = None
    encoding = None
    for candidate in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            text = blob.decode(candidate, errors="strict")
            encoding = candidate
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise UnicodeDecodeError("registry-resource", blob, 0, len(blob), "unsupported text encoding")
    lines = text.splitlines()
    statements = []
    depth = 0
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith(";"):
            continue
        opens, closes = stripped.count("{"), stripped.count("}")
        before = depth
        depth = max(0, depth + opens - closes)
        statements.append({"line": number, "depth": before, "text": line})
    return {"resource_id": resource_id, "encoding": encoding, "line_count": len(lines),
            "statement_count": len(statements), "statements": statements, "text": text}


def read_u16(b: bytes, off: int) -> int:
    return struct.unpack_from("<H", b, off)[0]


def read_i16(b: bytes, off: int) -> int:
    return struct.unpack_from("<h", b, off)[0]


def read_u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def dump_all_resources(pe_path: Path, out_dir: Path | None) -> dict:
    """Index every bounded resource leaf; optionally write the raw payloads."""
    data = pe_path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"Not a PE file: {pe_path}")
    pe_off = read_u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")
    num_sec = read_u16(data, pe_off + 6)
    opt_size = read_u16(data, pe_off + 20)
    sec_off = pe_off + 24 + opt_size
    sections = []
    rsrc = None
    for i in range(num_sec):
        off = sec_off + i * 40
        name = data[off:off + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, max(vsize, rsize), rptr, rsize))
        if name == ".rsrc":
            rsrc = (vaddr, rptr, rsize)
    if not rsrc:
        return {"status": "no_rsrc", "source_sha256": hashlib.sha256(data).hexdigest(), "resources": []}
    rsrc_va, rsrc_raw, rsrc_size = rsrc

    def rva_to_raw(rva: int) -> int | None:
        for va, size, raw, raw_size in sections:
            if va <= rva < va + size:
                pos = raw + rva - va
                return pos if pos < raw + raw_size else None
        return None

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
    resources = []
    errors = []

    def decode_id(raw: int) -> str:
        if raw & 0x80000000:
            off = rsrc_raw + (raw & 0x7FFFFFFF)
            if off + 2 > len(data):
                raise ValueError("resource name offset out of bounds")
            units = read_u16(data, off)
            end = off + 2 + units * 2
            if end > len(data):
                raise ValueError("resource name length out of bounds")
            return data[off + 2:end].decode("utf-16-le", errors="strict")
        return f"#{raw}"

    def walk(relative: int, path: list[str], depth: int) -> None:
        absolute = rsrc_raw + relative
        if depth > 8 or relative < 0 or absolute + 16 > min(len(data), rsrc_raw + rsrc_size):
            errors.append({"path": path, "error": "directory_out_of_bounds_or_depth"})
            return
        named, ids = struct.unpack_from("<HH", data, absolute + 12)
        count = named + ids
        if absolute + 16 + count * 8 > min(len(data), rsrc_raw + rsrc_size):
            errors.append({"path": path, "error": "entry_table_out_of_bounds"})
            return
        for idx in range(count):
            ent = absolute + 16 + idx * 8
            name_raw, target = struct.unpack_from("<II", data, ent)
            try:
                label = decode_id(name_raw)
            except (ValueError, UnicodeDecodeError) as exc:
                errors.append({"path": path, "error": str(exc)})
                continue
            child_path = path + [label]
            relative_target = target & 0x7FFFFFFF
            if target & 0x80000000:
                walk(relative_target, child_path, depth + 1)
                continue
            entry = rsrc_raw + relative_target
            if entry + 16 > min(len(data), rsrc_raw + rsrc_size):
                errors.append({"path": child_path, "error": "data_entry_out_of_bounds"})
                continue
            rva, size, codepage, _ = struct.unpack_from("<IIII", data, entry)
            raw = rva_to_raw(rva)
            if raw is None or raw + size > len(data):
                errors.append({"path": child_path, "error": "resource_payload_out_of_bounds"})
                continue
            blob = data[raw:raw + size]
            # PE names are arbitrary UTF-16; percent-encode to avoid Windows
            # reserved characters, device names, traversal and path collisions.
            target_path = None
            if out_dir is not None:
                safe_parts = []
                for part in child_path:
                    encoded = quote(part, safe="-_.")
                    suffix = hashlib.sha256(part.encode("utf-8")).hexdigest()[:10]
                    safe_parts.append(f"{encoded[:100]}~{suffix}")
                rel_out = Path(*safe_parts)
                target_path = out_dir / rel_out
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_bytes(blob)
            resources.append({"resource_path": child_path, "file": str(target_path) if target_path else None, "size": size,
                              "codepage": codepage, "sha256": hashlib.sha256(blob).hexdigest()})

    walk(0, [], 0)
    return {"status": "complete" if not errors else "partial", "source_sha256": hashlib.sha256(data).hexdigest(),
            "resource_count": len(resources), "errors": errors, "resources": resources}


def read_sz_or_ord(b: bytes, off: int) -> tuple[str, int]:
    first = read_u16(b, off)
    if first == 0xFFFF:
        return f"#{read_u16(b, off + 2)}", off + 4
    if first == 0x0000:
        return "", off + 2
    end = off
    while end + 1 < len(b):
        ch = read_u16(b, end)
        end += 2
        if ch == 0:
            break
    txt = b[off:end - 2].decode("utf-16-le", errors="replace")
    return txt, end


def align4(off: int) -> int:
    return (off + 3) & ~3


_WIN32_CLASS_ORDINALS: dict[str, str] = {
    "#128": "Button",
    "#129": "Edit",
    "#130": "Static",
    "#131": "ListBox",
    "#132": "ScrollBar",
    "#133": "ComboBox",
}


def _dlu_scale_for_font(font_info: dict | None) -> tuple[float, float]:
    """Compute Win32 DLU-to-px96 (scale_x, scale_y) from DIALOGEX font face & point size."""
    if not font_info:
        return (1.5, 1.625)
    face = str(font_info.get("face") or "").strip().lower()
    pt = int(font_info.get("size_pt") or 8)
    ratio = max(0.5, pt / 8.0)
    if "segoe ui" in face:
        return (round(1.55 * ratio, 4), round(1.66 * ratio, 4))
    if "jhenghei" in face or "微軟正黑體" in face or "yahei" in face:
        return (round(1.55 * ratio, 4), round(1.68 * ratio, 4))
    if "mingliu" in face or "細明體" in face or "simsun" in face:
        return (round(1.5 * (pt / 9.0), 4), round(1.5 * (pt / 9.0), 4))
    # Default MS Shell Dlg / MS Shell Dlg 2 / MS Sans Serif 8pt -> avgW=6, avgH=13 -> (1.5, 1.625)
    return (round(1.5 * ratio, 4), round(1.625 * ratio, 4))


def parse_dialog_blob(blob: bytes, res_id: str) -> dict | None:
    if len(blob) < 26:
        return None
    sig = read_u32(blob, 0)
    is_ex = (sig == 0xFFFF0001)
    try:
        if is_ex:
            # DLGTEMPLATEEX: dlgVer(2), signature(2), helpID(4), exStyle(4), style(4), cDlgItems(2), x,y,cx,cy(8)
            help_id = read_u32(blob, 4)
            ex_style = read_u32(blob, 8)
            style = read_u32(blob, 12)
            c_items = read_u16(blob, 16)
            x, y, cx, cy = read_i16(blob, 18), read_i16(blob, 20), read_i16(blob, 22), read_i16(blob, 24)
            off = 26
            menu, off = read_sz_or_ord(blob, off)
            cls, off = read_sz_or_ord(blob, off)
            title, off = read_sz_or_ord(blob, off)
            font_info = None
            if style & 0x40:  # DS_SETFONT
                pt = read_u16(blob, off)
                weight = read_u16(blob, off + 2)
                italic = bool(blob[off + 4])
                charset = int(blob[off + 5])
                off += 6  # pointsize(2) + weight(2) + italic(1) + charset(1)
                face, off = read_sz_or_ord(blob, off)
                font_info = {
                    "size_pt": pt,
                    "weight": weight,
                    "italic": italic,
                    "charset": charset,
                    "face": face,
                }
        else:
            # Standard DLGTEMPLATE: style(4), dwExtendedStyle(4), cdit(2), x,y,cx,cy(8)
            help_id = 0
            style = read_u32(blob, 0)
            ex_style = read_u32(blob, 4)
            c_items = read_u16(blob, 8)
            x, y, cx, cy = read_i16(blob, 10), read_i16(blob, 12), read_i16(blob, 14), read_i16(blob, 16)
            off = 18
            menu, off = read_sz_or_ord(blob, off)
            cls, off = read_sz_or_ord(blob, off)
            title, off = read_sz_or_ord(blob, off)
            font_info = None
            if style & 0x40:
                pt = read_u16(blob, off)
                off += 2
                face, off = read_sz_or_ord(blob, off)
                font_info = {
                    "size_pt": pt,
                    "weight": 400,
                    "italic": False,
                    "charset": 1,
                    "face": face,
                }

        sx, sy = _dlu_scale_for_font(font_info)
        controls = []
        for _ in range(c_items):
            off = align4(off)
            if is_ex:
                if off + 24 > len(blob):
                    break
                c_help_id = read_u32(blob, off)
                c_ex_style = read_u32(blob, off + 4)
                c_style = read_u32(blob, off + 8)
                ix, iy, icx, icy = read_i16(blob, off + 12), read_i16(blob, off + 14), read_i16(blob, off + 16), read_i16(blob, off + 18)
                cid = read_u32(blob, off + 20)
                off += 24
            else:
                if off + 18 > len(blob):
                    break
                c_help_id = 0
                c_style = read_u32(blob, off)
                c_ex_style = read_u32(blob, off + 4)
                ix, iy, icx, icy = read_i16(blob, off + 8), read_i16(blob, off + 10), read_i16(blob, off + 12), read_i16(blob, off + 14)
                cid = read_u16(blob, off + 16)
                off += 18
            wcls, off = read_sz_or_ord(blob, off)
            wcls = _WIN32_CLASS_ORDINALS.get(wcls, wcls)
            wtitle, off = read_sz_or_ord(blob, off)
            extra = read_u16(blob, off) if off + 2 <= len(blob) else 0
            off += 2 + extra
            controls.append({
                "id": cid,
                "help_id": c_help_id,
                "class": wcls,
                "style": c_style,
                "ex_style": c_ex_style,
                "text": wtitle,
                "dlu_xywh": [ix, iy, icx, icy],
                "px96_xywh": [round(ix * sx, 1), round(iy * sy, 1), round(icx * sx, 1), round(icy * sy, 1)],
            })

        return {
            "resource_id": res_id,
            "template_type": "DIALOGEX" if is_ex else "DIALOG",
            "help_id": help_id,
            "style": style,
            "ex_style": ex_style,
            "title": title,
            "dlu_xywh": [x, y, cx, cy],
            "dlu_scale_xy": [sx, sy],
            "px96_xywh": [round(x * sx, 1), round(y * sy, 1), round(cx * sx, 1), round(cy * sy, 1)],
            "font": font_info,
            "control_count": len(controls),
            "controls": controls,
        }
    except (struct.error, IndexError):
        return None


def extract_pe_resources(pe_path: Path, filter_title: str | None = None, dump_icons_dir: Path | None = None) -> dict:
    data = pe_path.read_bytes()
    source_sha256 = hashlib.sha256(data).hexdigest()
    if data[:2] != b"MZ":
        raise ValueError(f"Not a PE file: {pe_path}")
    pe_off = read_u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")
    num_sec = read_u16(data, pe_off + 6)
    opt_size = read_u16(data, pe_off + 20)
    sec_off = pe_off + 24 + opt_size

    sections = []
    rsrc_sec = None
    for i in range(num_sec):
        s = sec_off + i * 40
        name = data[s:s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, s + 8)
        sections.append((vaddr, vsize, rptr, rsize, name))
        if name == ".rsrc":
            rsrc_sec = (vaddr, vsize, rptr, rsize)

    def rva_to_raw(rva: int) -> int | None:
        for va, vs, rp, rs, _ in sections:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    imports = parse_pe_imports(data, pe_off, rva_to_raw)
    exports = parse_pe_exports(data, pe_off, rva_to_raw)

    if not rsrc_sec:
        return {
            "file": str(pe_path),
            "versions": [],
            "import_dll_count": len(imports),
            "export_count": len(exports),
            "exports_sample": exports[:40],
            "imports": imports,
            "dialog_count": 0,
            "menu_count": 0,
            "accel_count": 0,
            "string_count": 0,
            "icon_groups": 0,
            "extra_rsrc_counts": {},
            "toolbars": [],
            "exported_icons": [],
            "dialogs": [],
            "note": "No .rsrc section found",
        }

    rsrc_va, _, rsrc_raw, _ = rsrc_sec

    dialogs = []
    menus = []
    accels = []
    strings = []
    versions = []
    toolbars = []
    registry_resources = []
    extra_rsrc_counts: dict[str, int] = {}
    resource_tree_audit = {
        "directory_nodes": 0,
        "entries_seen": 0,
        "data_entries": 0,
        "data_entries_invalid": 0,
        "unsupported_root_types": {},
        "leaf_entries_by_type": {},
        "leaf_entries": [],
    }
    raw_icons: dict[tuple[int, str], bytes] = {}
    group_icons: list[tuple[str, str, str, bytes]] = []

    def walk_dir(dir_off: int, level: int, path_ids: list[str], root_type: int | str | None = None, block_num: int = 0):
        if rsrc_raw + dir_off + 16 > len(data):
            return
        resource_tree_audit["directory_nodes"] += 1
        n_named = read_u16(data, rsrc_raw + dir_off + 12)
        n_id = read_u16(data, rsrc_raw + dir_off + 14)
        total = n_named + n_id
        resource_tree_audit["entries_seen"] += total
        for idx in range(total):
            ent_off = rsrc_raw + dir_off + 16 + idx * 8
            if ent_off + 8 > len(data):
                break
            name_or_id, off_to_data = struct.unpack_from("<II", data, ent_off)
            if name_or_id & 0x80000000:
                str_off = rsrc_raw + (name_or_id & 0x7FFFFFFF)
                slen = read_u16(data, str_off)
                label = data[str_off + 2:str_off + 2 + slen * 2].decode("utf-16-le", errors="replace")
            else:
                label = f"#{name_or_id}"

            if level == 0:
                cur_type = label if (name_or_id & 0x80000000) else name_or_id
            else:
                cur_type = root_type
            cur_block = name_or_id if (level == 1 and cur_type in (RT_STRING, RT_ICON)) else block_num

            if level == 0 and cur_type not in (
                RT_CURSOR, RT_BITMAP, RT_ICON, RT_MENU, RT_DIALOG, RT_STRING, RT_ACCELERATOR,
                RT_RCDATA, RT_GROUP_CURSOR, RT_GROUP_ICON, RT_VERSION, RT_HTML, RT_MANIFEST, RT_TOOLBAR,
                "AFX_DIALOG_LAYOUT", "REGISTRY", "AVI",
            ):
                key = str(cur_type)
                unsupported = resource_tree_audit["unsupported_root_types"]
                unsupported[key] = unsupported.get(key, 0) + 1

            if off_to_data & 0x80000000:
                walk_dir(off_to_data & 0x7FFFFFFF, level + 1, path_ids + [label], cur_type, cur_block)
            else:
                entry_raw = rsrc_raw + off_to_data
                resource_tree_audit["data_entries"] += 1
                if entry_raw + 16 > len(data):
                    resource_tree_audit["data_entries_invalid"] += 1
                    continue
                data_rva, data_sz = struct.unpack_from("<II", data, entry_raw)
                blob_raw = rva_to_raw(data_rva)
                if blob_raw is not None and blob_raw + data_sz <= len(data):
                    blob = data[blob_raw:blob_raw + data_sz]
                    res_path = "/".join(path_ids + [label])
                    type_key = str(cur_type)
                    leaf_counts = resource_tree_audit["leaf_entries_by_type"]
                    leaf_counts[type_key] = leaf_counts.get(type_key, 0) + 1
                    resource_tree_audit["leaf_entries"].append({
                        "resource_path": path_ids + [label],
                        "size": len(blob),
                        "sha256": hashlib.sha256(blob).hexdigest(),
                    })
                    if cur_type == RT_DIALOG:
                        parsed = parse_dialog_blob(blob, res_path)
                        if parsed and (not filter_title or filter_title.lower() in parsed["title"].lower()):
                            dialogs.append(parsed)
                    elif cur_type == RT_MENU:
                        m = parse_menu_blob(blob, res_path)
                        if m:
                            menus.append(m)
                    elif cur_type == RT_ACCELERATOR:
                        accels.append(parse_accel_blob(blob, res_path))
                    elif cur_type == RT_STRING:
                        strings.extend(parse_string_table(blob, cur_block))
                    elif cur_type == RT_VERSION:
                        ver = parse_version_blob(blob)
                        if ver:
                            versions.append(ver)
                    elif cur_type == "REGISTRY":
                        registry_resources.append(parse_registry_script(blob, res_path))
                    elif cur_type == RT_ICON:
                        raw_icons[(cur_block, label)] = blob
                    elif cur_type == RT_GROUP_ICON:
                        group_icons.append(("_".join(path_ids[1:2]) or "icon", res_path, label, blob))
                    elif cur_type == RT_TOOLBAR:
                        extra_rsrc_counts["RT_TOOLBAR"] = extra_rsrc_counts.get("RT_TOOLBAR", 0) + 1
                        if len(blob) >= 8:
                            tb_ver, tb_w, tb_h, tb_cnt = struct.unpack_from("<HHHH", blob, 0)
                            if tb_ver == 1 and tb_cnt <= 256 and 8 + tb_cnt * 2 <= len(blob):
                                cmd_ids = [struct.unpack_from("<H", blob, 8 + i * 2)[0] for i in range(tb_cnt)]
                                toolbars.append({"resource_id": res_path, "w": tb_w, "h": tb_h, "cmd_ids": [c for c in cmd_ids if c != 0]})
                    else:
                        tmap = {
                            RT_CURSOR: "RT_CURSOR", RT_BITMAP: "RT_BITMAP", RT_RCDATA: "RT_RCDATA",
                            RT_GROUP_CURSOR: "RT_GROUP_CURSOR", RT_HTML: "RT_HTML", RT_MANIFEST: "RT_MANIFEST",
                        }
                        tkey = tmap.get(cur_type, str(cur_type))
                        extra_rsrc_counts[tkey] = extra_rsrc_counts.get(tkey, 0) + 1
                else:
                    resource_tree_audit["data_entries_invalid"] += 1

    walk_dir(0, 0, [])

    exported_icons = []
    exported_icon_records = []
    unexported_icon_groups = []
    if dump_icons_dir and group_icons:
        dump_icons_dir.mkdir(parents=True, exist_ok=True)
        for idx, (gname, resource_path, language, gblob) in enumerate(group_icons):
            if len(gblob) < 6:
                unexported_icon_groups.append({"resource_path": resource_path, "reason": "truncated_group_icon_header"})
                continue
            _, _, count = struct.unpack_from("<HHH", gblob, 0)
            ico_entries = []
            image_resource_ids = []
            image_resource_payloads = []
            missing_icon_resource_ids = []
            offset = 6 + count * 16
            valid = True
            for e in range(count):
                e_off = 6 + e * 14
                if e_off + 14 > len(gblob):
                    valid = False
                    break
                w_b, h_b, cols, res, planes, bpp, sz, icon_id = struct.unpack_from("<BBBBHHIH", gblob, e_off)
                icon_bytes = raw_icons.get((icon_id, language))
                if not icon_bytes:
                    missing_icon_resource_ids.append(icon_id)
                    continue
                ico_entries.append((struct.pack("<BBBBHHII", w_b, h_b, cols, res, planes, bpp, len(icon_bytes), offset), icon_bytes))
                image_resource_ids.append(icon_id)
                image_resource_payloads.append({
                    "resource_id": f"#{icon_id}",
                    "language": language,
                    "size": len(icon_bytes),
                    "sha256": hashlib.sha256(icon_bytes).hexdigest(),
                })
                offset += len(icon_bytes)
            if valid and ico_entries and not missing_icon_resource_ids:
                safe_name = gname.replace("#", "id_").replace("/", "_")
                out_ico = dump_icons_dir / f"{safe_name}_{idx}.ico"
                ico_data = (
                    struct.pack("<HHH", 0, 1, len(ico_entries))
                    + b"".join(header for header, _ in ico_entries)
                    + b"".join(icon_data for _, icon_data in ico_entries)
                )
                out_ico.write_bytes(ico_data)
                exported_icons.append(str(out_ico))
                exported_icon_records.append({
                    "resource_path": resource_path,
                    "language": language,
                    "file": str(out_ico),
                    "size": len(ico_data),
                    "sha256": hashlib.sha256(ico_data).hexdigest(),
                    "image_count": len(ico_entries),
                    "image_resource_ids": image_resource_ids,
                    "image_resource_payloads": image_resource_payloads,
                })
            else:
                unexported_icon_groups.append({
                    "resource_path": resource_path,
                    "reason": "missing_language_matched_icon_payload" if missing_icon_resource_ids else "invalid_or_empty_group_icon_entries",
                    "missing_icon_resource_ids": missing_icon_resource_ids,
                })

    return {
        "file": str(pe_path),
        "source_sha256": source_sha256,
        "versions": sorted(set(versions)),
        "import_dll_count": len(imports),
        "export_count": len(exports),
        "exports_sample": exports[:40],
        "imports": imports,
        "dialog_count": len(dialogs),
        "menu_count": len(menus),
        "accel_count": len(accels),
        "string_count": len(strings),
        "icon_groups": len(group_icons),
        "extra_rsrc_counts": extra_rsrc_counts,
        "resource_tree_audit": resource_tree_audit,
        "parsed_resource_types": sorted(resource_tree_audit["leaf_entries_by_type"].keys()),
        "unparsed_resource_types": sorted(
            key for key in resource_tree_audit["leaf_entries_by_type"]
            if key not in {str(RT_CURSOR), str(RT_BITMAP), str(RT_ICON), str(RT_MENU), str(RT_DIALOG),
                           str(RT_STRING), str(RT_ACCELERATOR), str(RT_RCDATA), str(RT_GROUP_CURSOR),
                           str(RT_GROUP_ICON), str(RT_VERSION), str(RT_HTML), str(RT_MANIFEST), str(RT_TOOLBAR), "REGISTRY"}
        ),
        "toolbars": toolbars,
        "registry_resource_count": len(registry_resources),
        "registry_resources": registry_resources,
        "exported_icons": exported_icons,
        "exported_icon_records": exported_icon_records,
        "unexported_icon_groups": unexported_icon_groups,
        "menus": menus,
        "accels": accels,
        "dialogs": dialogs,
        "strings": strings,
        "strings_sample": strings[:40],
    }


def main():
    p = argparse.ArgumentParser(description="Deep PE .rsrc & IAT Binary Extractor")
    p.add_argument("--pe", required=True, help="Target .exe or .dll file")
    p.add_argument("--filter", default=None, help="Optional dialog title substring filter")
    p.add_argument("--dump-icons", default=None, help="Optional directory to export .ico files")
    p.add_argument("--out", default=None, help="Optional JSON output file")
    p.add_argument("--dump-resources", default=None, help="Optional directory to dump every raw PE resource leaf")
    args = p.parse_args()

    res = extract_pe_resources(Path(args.pe), filter_title=args.filter, dump_icons_dir=Path(args.dump_icons) if args.dump_icons else None)
    if args.dump_resources:
        dumped = dump_all_resources(Path(args.pe), Path(args.dump_resources))
        res["raw_resource_dump"] = dumped
    payload = json.dumps(res, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(payload, encoding="utf-8")
        print(f"Extracted {res['dialog_count']} dialogs, {res['import_dll_count']} import DLLs, {len(res['exported_icons'])} icons -> {args.out}")
    else:
        print(payload)


if __name__ == "__main__":
    main()
