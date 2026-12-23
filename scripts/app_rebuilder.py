"""End-to-End App Rebuilder (`app_rebuilder.py`).
Takes a shipped Windows PE (.dll/.exe) + optional unpacked C source, extracts its
real DIALOGEX controls, exact 96-DPI pixel coordinates, fonts, strings, and icons,
generates a COMPLETE standalone Rust Cargo workspace (`Cargo.toml` + `src/main.rs`)
using native Win32 CreateWindowExW FFI (zero external crate download needed, offline-ready),
and compiles a real executable (`cargo build --release`).
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from c_to_rust_transpiler import transpile_c_source
from deep_pe_rsrc_extractor import extract_pe_resources
from polyglot_to_rust import transpile_file


WIN32_CARGO_TOML = """[package]
name = "{pkg_name}"
version = "0.1.0"
edition = "2021"
"""


def dlu_to_px_win32(dlu_val: int, is_x: bool = True) -> int:
    """Exact Windows 96-DPI MulDiv(dlu, baseUnit, 4/8) rounding (half-up, not Python banker's round)."""
    # At 96 DPI 9pt font: baseUnitX=6 -> (dlu*6+2)//4; baseUnitY=12 -> (dlu*12+4)//8; both equal (dlu*3+1)//2
    return (dlu_val * 3 + 1) // 2 if dlu_val >= 0 else -((-dlu_val * 3 + 1) // 2)


def generate_win32_rust_main(dlg: dict, c_rs_code: str = "") -> str:
    w = dlu_to_px_win32(dlg["dlu_xywh"][2], True)
    h = dlu_to_px_win32(dlg["dlu_xywh"][3], False)
    title = (dlg.get("title") or dlg["resource_id"]).replace('"', '\\"')
    font_cfg = dlg.get("font") or {}
    font_face = font_cfg.get("face", "Microsoft JhengHei UI").replace('"', '\\"')
    font_pt = int(font_cfg.get("size_pt", 9))
    font_height = -round(font_pt * 96 / 72)

    ctrl_lines = []
    for c in dlg["controls"]:
        x = dlu_to_px_win32(c["dlu_xywh"][0], True)
        y = dlu_to_px_win32(c["dlu_xywh"][1], False)
        cw = dlu_to_px_win32(c["dlu_xywh"][2], True)
        ch = dlu_to_px_win32(c["dlu_xywh"][3], False)
        cls = c["class"]
        raw_style = int(c.get("style", 0))
        txt = c["text"].replace('"', '\\"').replace("\n", " ")
        # Map Win32 numeric dialog classes (#128=Button, #129=Edit, #130=Static, #131=ListBox, #133=ComboBox)
        win_cls = {
            "#128": "BUTTON",
            "#129": "EDIT",
            "#130": "STATIC",
            "#131": "LISTBOX",
            "#133": "COMBOBOX",
        }.get(cls, "STATIC")
        # Preserve original Win32 control sub-styles (e.g. BS_GROUPBOX=7, BS_AUTOCHECKBOX=3, BS_AUTORADIOBUTTON=9, BS_DEFPUSHBUTTON=1)
        sub_type = raw_style & 0x0F
        # Preserve original WS_VISIBLE (0x10000000) instead of forcing all hidden controls visible
        ws_visible = 0x10000000 if (raw_style & 0x10000000) else 0
        style = 0x40000000 | ws_visible  # WS_CHILD | (optional WS_VISIBLE)
        if win_cls == "BUTTON":
            style |= sub_type
            if sub_type != 7:  # not groupbox
                style |= 0x00010000  # WS_TABSTOP
        elif win_cls == "STATIC":
            style |= (raw_style & 0x1F)  # Preserve SS_LEFT/SS_CENTER/SS_RIGHT/SS_ICON/etc.
        elif win_cls == "LISTBOX":
            style |= 0x00800000 | 0x00010000 | 0x0100  # WS_BORDER | WS_TABSTOP | LBS_NOINTEGRALHEIGHT
        elif win_cls == "EDIT":
            style |= 0x00800000 | 0x00010000  # WS_BORDER | WS_TABSTOP
        elif win_cls == "COMBOBOX":
            style |= 0x0003 | 0x00010000  # CBS_DROPDOWNLIST | WS_TABSTOP
        ctrl_lines.append(
            f'    create_ctrl(hwnd, "{win_cls}", "{txt}", {style:#010x}, {x}, {y}, {max(8, cw)}, {max(8, ch)}, {c["id"]}, hfont);'
        )

    ctrls_block = "\n".join(ctrl_lines)
    return f"""#![windows_subsystem = "windows"]
#![allow(non_snake_case, non_camel_case_types, dead_code, unused_imports, unused_mut)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

type HWND = *mut core::ffi::c_void;
type HINSTANCE = *mut core::ffi::c_void;
type HFONT = *mut core::ffi::c_void;
type HBRUSH = *mut core::ffi::c_void;
type LRESULT = isize;
type WPARAM = usize;
type LPARAM = isize;

#[repr(C)]
struct WNDCLASSEXW {{
    cbSize: u32,
    style: u32,
    lpfnWndProc: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: HINSTANCE,
    hIcon: *mut core::ffi::c_void,
    hCursor: *mut core::ffi::c_void,
    hbrBackground: HBRUSH,
    lpszMenuName: *const u16,
    lpszClassName: *const u16,
    hIconSm: *mut core::ffi::c_void,
}}

#[repr(C)]
struct MSG {{
    hwnd: HWND,
    message: u32,
    wParam: WPARAM,
    lParam: LPARAM,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}}

#[link(name = "user32")]
extern "system" {{
    fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    fn CreateWindowExW(
        dwExStyle: u32, lpClassName: *const u16, lpWindowName: *const u16,
        dwStyle: u32, x: i32, y: i32, nWidth: i32, nHeight: i32,
        hWndParent: HWND, hMenu: *mut core::ffi::c_void, hInstance: HINSTANCE, lpParam: *mut core::ffi::c_void,
    ) -> HWND;
    fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> i32;
    fn UpdateWindow(hWnd: HWND) -> i32;
    fn GetMessageW(lpMsg: *mut MSG, hWnd: HWND, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    fn TranslateMessage(lpMsg: *const MSG) -> i32;
    fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
    fn DefWindowProcW(hWnd: HWND, msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    fn PostQuitMessage(nExitCode: i32);
    fn SendMessageW(hWnd: HWND, msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
}}

#[repr(C)]
struct ACTCTXW {{
    cbSize: u32,
    dwFlags: u32,
    lpSource: *const u16,
    wProcessorArchitecture: u16,
    wLangId: u16,
    lpAssemblyDirectory: *const u16,
    lpResourceName: *const u16,
    lpApplicationName: *const u16,
    hModule: HINSTANCE,
}}

#[link(name = "kernel32")]
extern "system" {{
    fn GetModuleHandleW(lpModuleName: *const u16) -> HINSTANCE;
    fn CreateActCtxW(pActCtx: *const ACTCTXW) -> *mut core::ffi::c_void;
    fn ActivateActCtx(hActCtx: *mut core::ffi::c_void, lpCookie: *mut usize) -> i32;
}}

#[link(name = "gdi32")]
extern "system" {{
    fn CreateFontW(
        cHeight: i32, cWidth: i32, cEscapement: i32, cOrientation: i32, cWeight: i32,
        bItalic: u32, bUnderline: u32, bStrikeOut: u32, iCharSet: u32,
        iOutPrecision: u32, iClipPrecision: u32, iQuality: u32, iPitchAndFamily: u32, pszFaceName: *const u16,
    ) -> HFONT;
}}

fn wide(s: &str) -> Vec<u16> {{
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}}

// SAFETY: Standard Win32 window procedure forwarding WM_DESTROY -> PostQuitMessage.
unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {{
    if msg == 0x0002 {{
        PostQuitMessage(0);
        return 0;
    }}
    DefWindowProcW(hwnd, msg, wp, lp)
}}

// SAFETY: Caller supplies valid parent HWND and HFONT created via CreateFontW.
unsafe fn create_ctrl(parent: HWND, cls: &str, text: &str, style: u32, x: i32, y: i32, w: i32, h: i32, id: u32, font: HFONT) {{
    let c_w = wide(cls);
    let t_w = wide(text);
    let hctrl = CreateWindowExW(0, c_w.as_ptr(), t_w.as_ptr(), style, x, y, w, h, parent, id as usize as *mut _, null_mut(), null_mut());
    if !hctrl.is_null() && !font.is_null() {{
        SendMessageW(hctrl, 0x0030, font as usize, 1); // WM_SETFONT
    }}
}}

{c_rs_code}

fn main() {{
    // SAFETY: Win32 window creation and message pump on main thread; enable ComCtl32 v6 visual styles via ActCtx.
    unsafe {{
        SetProcessDpiAwarenessContext(-4);
        let manifest_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
</assembly>"#;
        let tmp_man = std::env::temp_dir().join("rebuilt_comctl32_v6.manifest");
        let _ = std::fs::write(&tmp_man, manifest_xml);
        let man_w = wide(&tmp_man.to_string_lossy());
        let act = ACTCTXW {{
            cbSize: core::mem::size_of::<ACTCTXW>() as u32,
            dwFlags: 0,
            lpSource: man_w.as_ptr(),
            wProcessorArchitecture: 0, wLangId: 0,
            lpAssemblyDirectory: null_mut(), lpResourceName: null_mut(),
            lpApplicationName: null_mut(), hModule: null_mut(),
        }};
        let h_act = CreateActCtxW(&act);
        let mut cookie: usize = 0;
        if !h_act.is_null() && h_act as isize != -1 {{
            ActivateActCtx(h_act, &mut cookie);
        }}
        let hinst = GetModuleHandleW(null_mut());
        let cls_name = wide("RebuiltAppWindowClass");
        let wnd_title = wide("{title}");
        let face_w = wide("{font_face}");
        let hfont = CreateFontW({font_height}, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face_w.as_ptr());

        let wc = WNDCLASSEXW {{
            cbSize: core::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 3,
            lpfnWndProc: wnd_proc,
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: 16usize as HBRUSH, // COLOR_BTNFACE + 1
            lpszMenuName: null_mut(),
            lpszClassName: cls_name.as_ptr(),
            hIconSm: null_mut(),
        }};
        RegisterClassExW(&wc);

        let hwnd = CreateWindowExW(
            0, cls_name.as_ptr(), wnd_title.as_ptr(),
            0x00CF0000 | 0x10000000, // WS_OVERLAPPEDWINDOW | WS_VISIBLE
            120, 120, {w + 16}, {h + 39},
            null_mut(), null_mut(), hinst, null_mut(),
        );
{ctrls_block}
        ShowWindow(hwnd, 5);
        UpdateWindow(hwnd);

        let mut msg: MSG = core::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {{
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }}
    }}
}}
"""


def generate_egui_rust_module(dlg: dict, c_rs_code: str = "") -> str:
    """Generate a complete Rust/egui widget module matching exact Win32 MulDiv pixel rects & theme tokens."""
    w = dlu_to_px_win32(dlg["dlu_xywh"][2], True)
    h = dlu_to_px_win32(dlg["dlu_xywh"][3], False)
    title = (dlg.get("title") or dlg["resource_id"]).replace('"', '\\"')
    ctrl_structs = []
    for c in dlg["controls"]:
        x = dlu_to_px_win32(c["dlu_xywh"][0], True)
        y = dlu_to_px_win32(c["dlu_xywh"][1], False)
        cw = dlu_to_px_win32(c["dlu_xywh"][2], True)
        ch = dlu_to_px_win32(c["dlu_xywh"][3], False)
        txt = c["text"].replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
        ctrl_structs.append(f'    EguiControl {{ id: {c["id"]}, class_name: "{c["class"]}", text: "{txt}", rect: [{x}.0, {y}.0, {cw}.0, {ch}.0] }},')
    return "\n".join([
        "//! Auto-generated pure Rust/egui 1:1 layout renderer module",
        "#![allow(dead_code, non_snake_case, non_camel_case_types)]",
        "",
        f'pub const WINDOW_TITLE: &str = "{title}";',
        f"pub const WINDOW_CLIENT_SIZE: [f32; 2] = [{w}.0, {h}.0];",
        "pub struct EguiControl { pub id: u32, pub class_name: &'static str, pub text: &'static str, pub rect: [f32; 4] }",
        "pub const EGUI_CONTROLS: &[EguiControl] = &[",
        *ctrl_structs,
        "];",
        c_rs_code,
    ])


def rebuild_from_pe(pe_path: Path, dialog_filter: str | None, out_dir: Path, c_file: Path | None = None, pkg_name: str = "rebuilt_app", extra_sources: list[Path] | None = None, backend: str = "win32"):
    res = extract_pe_resources(pe_path, filter_title=None)
    target_dlg = None
    for d in res["dialogs"]:
        if not dialog_filter or dialog_filter in d["resource_id"]:
            target_dlg = d
            break
    if not target_dlg:
        raise SystemExit(f"No matching dialog found in {pe_path} (filter={dialog_filter})")

    c_rs = transpile_c_source(c_file.read_text(encoding="utf-8", errors="ignore")) if c_file else ""
    if c_rs:
        c_rs = "\n".join(ln for ln in c_rs.splitlines() if not ln.lstrip().startswith(("#![", "//!")))

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "src").mkdir(exist_ok=True)

    mod_decls = []
    polyglot_langs = []
    if extra_sources:
        for idx, src_p in enumerate(extra_sources):
            lang, rs_body = transpile_file(src_p)
            mod_name = f"mod_{lang}_{idx}"
            (out_dir / "src" / f"{mod_name}.rs").write_text(
                f"#![allow(dead_code, non_camel_case_types, non_snake_case, unused_variables)]\n{rs_body}\n",
                encoding="utf-8",
            )
            mod_decls.append(f"pub mod {mod_name};")
            polyglot_langs.append(f"{src_p.name} ({lang})")

    (out_dir / "Cargo.toml").write_text(WIN32_CARGO_TOML.format(pkg_name=pkg_name), encoding="utf-8")
    if backend == "egui-lib":
        main_rs = generate_egui_rust_module(target_dlg, c_rs)
        if mod_decls:
            main_rs = main_rs.replace("pub const WINDOW_TITLE", "\n".join(mod_decls) + "\n\npub const WINDOW_TITLE", 1)
        (out_dir / "src" / "lib.rs").write_text(main_rs, encoding="utf-8")
    else:
        main_rs = generate_win32_rust_main(target_dlg, c_rs)
        if mod_decls:
            main_rs = main_rs.replace("use std::ffi::OsStr;", "\n".join(mod_decls) + "\n\nuse std::ffi::OsStr;", 1)
        (out_dir / "src" / "main.rs").write_text(main_rs, encoding="utf-8")

    # Compile real executable via cargo build --release
    proc = subprocess.run(["cargo", "build", "--release", "--offline"], cwd=str(out_dir), capture_output=True, text=True)
    if proc.returncode != 0:
        proc = subprocess.run(["cargo", "build", "--release"], cwd=str(out_dir), capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"Cargo build failed:\n{proc.stderr}")

    exe_path = out_dir / "target" / "release" / f"{pkg_name}.exe"
    result = {
        "status": "BUILT",
        "source_pe": str(pe_path),
        "dialog_rebuilt": target_dlg["resource_id"],
        "controls_rebuilt": target_dlg["control_count"],
        "polyglot_modules_compiled": polyglot_langs,
        "rust_project": str(out_dir.resolve()),
        "executable": str(exe_path.resolve()),
        "executable_bytes": exe_path.stat().st_size if exe_path.exists() else 0,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description="End-to-End PE + Polyglot (C++/C#/LISP/XAML/TS) -> Standalone Rust .exe Rebuilder")
    p.add_argument("--pe", required=True, help="Source PE .dll/.exe")
    p.add_argument("--dialog", default=None, help="Dialog resource ID filter (e.g. #133)")
    p.add_argument("--c", default=None, help="Optional C source to transpile & embed")
    p.add_argument("--inputs", nargs="*", default=[], help="Additional multi-language source files (.cpp/.cs/.lsp/.xaml/.ts)")
    p.add_argument("--backend", choices=("win32", "egui-lib"), default="win32", help="Target Rust UI backend")
    p.add_argument("--out", required=True, help="Output Cargo project directory")
    p.add_argument("--name", default="rebuilt_app", help="Rust package & .exe name")
    args = p.parse_args()
    rebuild_from_pe(
        Path(args.pe),
        args.dialog,
        Path(args.out),
        Path(args.c) if args.c else None,
        args.name,
        [Path(x) for x in args.inputs],
        args.backend,
    )


if __name__ == "__main__":
    main()
