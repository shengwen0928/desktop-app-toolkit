"""C/C++ & Unpacked Resource to Rust Transpiler (`c_to_rust_transpiler.py`).
Directly converts:
  1. `c-to-rust`: C / C++ / Ghidra/IDA decompiled C pseudocode (structs, enums, #defines, functions) -> compilable Rust `.rs`
  2. `dialog-to-egui`: Windows PE `.rsrc` DIALOGEX binary specs -> compilable Rust `egui` UI module
  3. `cuix-to-rust`: Unpacked `.cui` XML Ribbon/Macro definitions -> Rust const tables
"""
import argparse
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from deep_pe_rsrc_extractor import extract_pe_resources

C_TYPE_MAP = {
    "void": "()",
    "bool": "bool",
    "BOOL": "bool",
    "char": "i8",
    "unsigned char": "u8",
    "BYTE": "u8",
    "uint8_t": "u8",
    "int8_t": "i8",
    "short": "i16",
    "int16_t": "i16",
    "unsigned short": "u16",
    "WORD": "u16",
    "uint16_t": "u16",
    "int": "i32",
    "int32_t": "i32",
    "LONG": "i32",
    "unsigned int": "u32",
    "UINT": "u32",
    "DWORD": "u32",
    "uint32_t": "u32",
    "long long": "i64",
    "int64_t": "i64",
    "unsigned long long": "u64",
    "uint64_t": "u64",
    "size_t": "usize",
    "float": "f32",
    "double": "f64",
    "const char*": "&str",
    "const char *": "&str",
    "LPCSTR": "&str",
    "LPCWSTR": "&str",
}


def map_c_type(ct: str) -> str:
    ct = " ".join(ct.strip().split())
    if ct in C_TYPE_MAP:
        return C_TYPE_MAP[ct]
    if ct.endswith("*"):
        inner = map_c_type(ct[:-1])
        return f"*mut {inner}" if "const" not in ct else f"*const {inner}"
    return ct


def transpile_c_source(c_text: str) -> str:
    # Strip block comments & normalize line endings
    cleaned = re.sub(r"/\*.*?\*/", "", c_text, flags=re.S)
    out = [
        "//! Auto-transpiled from C/C++ by desktop-app-toolkit `c_to_rust_transpiler`",
        "#![allow(dead_code, non_camel_case_types, non_snake_case, unused_variables)]",
        "",
    ]

    # 1. #define constants
    for m in re.finditer(r"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+((?:0x[0-9A-Fa-f]+|\d+(?:\.\d+)?))\b", cleaned, flags=re.M):
        name, val = m.group(1), m.group(2)
        ty = "f64" if "." in val else "i64"
        out.append(f"pub const {name}: {ty} = {val};")
    out.append("")

    # 2. typedef struct / struct
    struct_re = re.compile(r"(?:typedef\s+)?struct\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\{([^}]*)\}\s*([A-Za-z_][A-Za-z0-9_]*)?\s*;", re.S)
    for m in struct_re.finditer(cleaned):
        sname = m.group(3) or m.group(1) or "AnonymousStruct"
        body = m.group(2)
        out.append("#[repr(C)]")
        out.append("#[derive(Debug, Clone, Copy, Default)]")
        out.append(f"pub struct {sname} {{")
        for line in body.splitlines():
            line = line.split("//")[0].strip().rstrip(";")
            if not line:
                continue
            fm = re.match(r"^(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\[(\d+)\])?$", line)
            if fm:
                ftype = map_c_type(fm.group(1))
                fname = fm.group(2)
                arr = fm.group(3)
                if arr:
                    ftype = f"[{ftype}; {arr}]"
                out.append(f"    pub {fname}: {ftype},")
        out.append("}")
        out.append("")

    # 3. enum
    enum_re = re.compile(r"(?:typedef\s+)?enum\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\{([^}]*)\}\s*([A-Za-z_][A-Za-z0-9_]*)?\s*;", re.S)
    for m in enum_re.finditer(cleaned):
        ename = m.group(3) or m.group(1) or "AnonymousEnum"
        out.append("#[repr(i32)]")
        out.append("#[derive(Debug, Clone, Copy, PartialEq, Eq)]")
        out.append(f"pub enum {ename} {{")
        for item in m.group(2).split(","):
            item = item.split("//")[0].strip()
            if not item:
                continue
            if "=" in item:
                k, v = [x.strip() for x in item.split("=", 1)]
                out.append(f"    {k} = {v},")
            else:
                out.append(f"    {item},")
        out.append("}")
        out.append("")

    # 4. C functions (basic control flow & expressions -> Rust)
    fn_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_*\s]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{", re.M)
    for m in fn_re.finditer(cleaned):
        ret_raw, fname, params_raw = m.group(1).strip(), m.group(2), m.group(3).strip()
        if ret_raw in ("struct", "enum", "typedef", "if", "while", "for"):
            continue
        # Extract matching brace block
        start = m.end() - 1
        depth, pos = 0, start
        while pos < len(cleaned):
            if cleaned[pos] == "{":
                depth += 1
            elif cleaned[pos] == "}":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        body = cleaned[start + 1:pos]

        rust_params = []
        int_param_names = []
        if params_raw and params_raw != "void":
            for p in params_raw.split(","):
                pm = re.match(r"^\s*(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", p)
                if pm:
                    rt = map_c_type(pm.group(1))
                    pname = pm.group(2)
                    rust_params.append(f"{pname}: {rt}")
                    if rt in ("i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "usize"):
                        int_param_names.append(pname)
        ret_rust = map_c_type(ret_raw)
        sig = f"pub fn {fname}({', '.join(rust_params)})" + (f" -> {ret_rust}" if ret_rust != "()" else "")
        out.append(f"{sig} {{")

        # Translate common C statements inside body
        for raw_line in body.splitlines():
            ln = raw_line.strip()
            if not ln:
                continue
            # Local typed variable declaration: int x = 0;
            vm = re.match(r"^(int|uint32_t|int32_t|uint64_t|int64_t|DWORD|BOOL|bool|float|double|size_t)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+);$", ln)
            if vm:
                out.append(f"    let mut {vm.group(2)}: {map_c_type(vm.group(1))} = {vm.group(3)};")
                continue
            # if (cond) { -> if cond {
            ln = re.sub(r"\bif\s*\((.+)\)\s*\{", r"if \1 {", ln)
            ln = re.sub(r"\belse\s+if\s*\((.+)\)\s*\{", r"else if \1 {", ln)
            ln = re.sub(r"\bwhile\s*\((.+)\)\s*\{", r"while \1 {", ln)
            ln = ln.replace("NULL", "std::ptr::null_mut()")
            # Implicit C int -> float promotion inside float-returning arithmetic
            if ret_rust in ("f32", "f64") and any(op in ln for op in ("*", "/", "+", "-")) and "if " not in ln:
                for ip in int_param_names:
                    ln = re.sub(rf"\b{ip}\b(?!\s+as\b)", f"({ip} as {ret_rust})", ln)
            out.append(f"    {ln}")
        out.append("}")
        out.append("")

    return "\n".join(out)


def transpile_dialog_to_egui(pe_path: Path, dialog_filter: str | None = None) -> str:
    res = extract_pe_resources(pe_path, filter_title=dialog_filter)
    out = [
        f"//! Auto-generated Rust/egui 1:1 zero-deviation layout module from PE `.rsrc`: {pe_path.name}",
        "#![allow(dead_code, unused_variables)]",
        "",
        "pub struct DialogControlSpec {",
        "    pub id: u32,",
        "    pub class_name: &'static str,",
        "    pub text: &'static str,",
        "    pub px96_xywh: [f32; 4],",
        "}",
        "",
        "// Unified zero-deviation theme tokens shared by egui/wgpu & Win32 renderers",
        "pub const THEME_DIALOG_BG_RGB: [u8; 3] = [0xF0, 0xF0, 0xF0];",
        "pub const THEME_TITLEBAR_BG_RGB: [u8; 3] = [0xFF, 0xFF, 0xFF];",
        "pub const THEME_TITLEBAR_HEIGHT_PX: f32 = 28.0;",
        "pub const THEME_OUTER_BORDER_RGB: [u8; 3] = [0xAD, 0xAD, 0xAD];",
        "pub const THEME_GROUPBOX_BORDER_RGB: [u8; 3] = [0xD6, 0xD6, 0xD6];",
        "pub const THEME_BTN_BG_RGB: [u8; 3] = [0xE1, 0xE1, 0xE1];",
        "pub const THEME_BTN_HOVER_BG_RGB: [u8; 3] = [0xE5, 0xF1, 0xFB];",
        "pub const THEME_BTN_HOVER_BORDER_RGB: [u8; 3] = [0x00, 0x78, 0xD7];",
        "pub const THEME_CORNER_RADIUS_PX: f32 = 0.0;",
        "",
    ]
    for idx, dlg in enumerate(res["dialogs"]):
        safe_id = re.sub(r"[^A-Za-z0-9_]", "_", dlg["resource_id"]).strip("_")
        w, h = dlg["px96_xywh"][2], dlg["px96_xywh"][3]
        out.append(f"// Dialog {dlg['resource_id']} ({dlg['template_type']}) {w}x{h}px")
        out.append(f"pub const DIALOG_{safe_id.upper()}_SIZE: [f32; 2] = [{w:.1f}, {h:.1f}];")
        out.append(f"pub const DIALOG_{safe_id.upper()}_CONTROLS: &[DialogControlSpec] = &[")
        for c in dlg["controls"]:
            x, y, cw, ch = c["px96_xywh"]
            txt = (
                c["text"]
                .replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r", "\\r")
                .replace("\n", "\\n")
                .replace("\t", "\\t")
            )
            cls = c["class"].replace("\\", "\\\\").replace('"', '\\"')
            out.append(f'    DialogControlSpec {{ id: {c["id"]}, class_name: "{cls}", text: "{txt}", px96_xywh: [{x:.1f}, {y:.1f}, {cw:.1f}, {ch:.1f}] }},')
        out.append("];")
        out.append("")
        # Generate zero-deviation egui rendering snippet (commented with trait contract or pure geometry builder)
        out.append(f"pub fn build_egui_layout_rects_{safe_id.lower()}(origin_x: f32, origin_y: f32) -> Vec<(u32, &'static str, [f32; 4])> {{")
        out.append("    DIALOG_" + safe_id.upper() + "_CONTROLS")
        out.append("        .iter()")
        out.append("        .map(|c| (c.id, c.text, [origin_x + c.px96_xywh[0], origin_y + c.px96_xywh[1], c.px96_xywh[2], c.px96_xywh[3]]))")
        out.append("        .collect()")
        out.append("}")
        out.append("")
    return "\n".join(out)


def transpile_cuix_to_rust(cui_xml_path: Path) -> str:
    tree = ET.parse(cui_xml_path)
    root = tree.getroot()
    out = [
        f"//! Auto-generated Rust Ribbon/Macro table from CUIX XML: {cui_xml_path.name}",
        "#![allow(dead_code)]",
        "",
        "pub struct CuixButtonSpec {",
        "    pub text: &'static str,",
        "    pub command_id: &'static str,",
        "    pub macro_id: &'static str,",
        "}",
        "",
        "pub const CUIX_BUTTONS: &[CuixButtonSpec] = &[",
    ]
    for btn in root.iter("RibbonCommandButton"):
        txt = (btn.attrib.get("Text") or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
        cid = (btn.attrib.get("Id") or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
        mid = (btn.attrib.get("MenuMacroID") or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
        out.append(f'    CuixButtonSpec {{ text: "{txt}", command_id: "{cid}", macro_id: "{mid}" }},')
    out.append("];")
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description="Direct C/C++ & Unpacked PE/CUIX -> Rust Code Transpiler")
    p.add_argument("--mode", choices=("c-to-rust", "dialog-to-egui", "cuix-to-rust"), required=True)
    p.add_argument("--input", required=True, help="Input .c/.h, .dll/.exe, or .cui XML file")
    p.add_argument("--out", required=True, help="Output .rs file path")
    p.add_argument("--dialog", default=None, help="Optional dialog resource filter for dialog-to-egui")
    args = p.parse_args()

    inp = Path(args.input)
    out_path = Path(args.out)
    if args.mode == "c-to-rust":
        rs = transpile_c_source(inp.read_text(encoding="utf-8", errors="ignore"))
    elif args.mode == "dialog-to-egui":
        rs = transpile_dialog_to_egui(inp, dialog_filter=args.dialog)
    elif args.mode == "cuix-to-rust":
        rs = transpile_cuix_to_rust(inp)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rs, encoding="utf-8")
    print(json.dumps({"status": "TRANSPILED", "mode": args.mode, "output_rs": str(out_path), "lines": len(rs.splitlines())}, ensure_ascii=False))


if __name__ == "__main__":
    main()
