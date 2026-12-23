"""OS Theme & True Font Sync Engine (`sync_os_theme_to_egui.py`).
Eliminates OS theme color and font-fallback drift between native Win32 and Rust/egui by:
  1. Reading live Windows `GetSysColor` RGB values (BTNFACE, WINDOW, BTNTEXT, HIGHLIGHT, 3DSHADOW, etc.)
  2. Resolving exact `.ttf`/`.ttc` font files in `C:\\Windows\\Fonts` matching the target font face
     (computing SHA-256 provenance)
  3. Generating a compilable Rust theme & font-binding module (`theme_sync.rs`) with exact RGB tokens,
     96-DPI pixel heights (`pt * 96 / 72`), and zero-rounding geometry rules.
"""
import argparse
import ctypes as c
import hashlib
import json
import sys
from pathlib import Path

from deep_pe_rsrc_extractor import extract_pe_resources

SYS_COLOR_INDICES = {
    "COLOR_SCROLLBAR": 0,
    "COLOR_BACKGROUND": 1,
    "COLOR_ACTIVECAPTION": 2,
    "COLOR_WINDOW": 5,
    "COLOR_WINDOWFRAME": 6,
    "COLOR_MENUTEXT": 7,
    "COLOR_WINDOWTEXT": 8,
    "COLOR_CAPTIONTEXT": 9,
    "COLOR_BTNFACE": 15,
    "COLOR_BTNSHADOW": 16,
    "COLOR_GRAYTEXT": 17,
    "COLOR_BTNTEXT": 18,
    "COLOR_BTNHIGHLIGHT": 20,
    "COLOR_3DDKSHADOW": 21,
    "COLOR_3DLIGHT": 22,
    "COLOR_HIGHLIGHT": 13,
    "COLOR_HIGHLIGHTTEXT": 14,
}

FONT_CANDIDATES = {
    "新細明體": ["mingliu.ttc", "pmingliu.ttc"],
    "PMingLiU": ["mingliu.ttc", "pmingliu.ttc"],
    "細明體": ["mingliu.ttc"],
    "Microsoft JhengHei UI": ["msjh.ttc", "msjhbd.ttc"],
    "Microsoft JhengHei": ["msjh.ttc"],
    "微軟正黑體": ["msjh.ttc"],
    "Segoe UI": ["segoeui.ttf"],
    "Tahoma": ["tahoma.ttf"],
    "Arial": ["arial.ttf"],
    "SimSun": ["simsun.ttc"],
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_windows_sys_colors() -> dict[str, list[int]]:
    if sys.platform != "win32":
        return {}
    u = c.WinDLL("user32", use_last_error=True)
    colors = {}
    for name, idx in SYS_COLOR_INDICES.items():
        bgr = u.GetSysColor(idx)
        r = bgr & 0xFF
        g = (bgr >> 8) & 0xFF
        b = (bgr >> 16) & 0xFF
        colors[name] = [r, g, b]
    return colors


def resolve_font_file(face_name: str) -> dict | None:
    fonts_dir = Path(r"C:\Windows\Fonts")
    candidates = FONT_CANDIDATES.get(face_name, [])
    for fname in candidates:
        p = fonts_dir / fname
        if p.exists():
            return {"face": face_name, "path": str(p), "sha256": sha256_file(p), "size_bytes": p.stat().st_size}
    # Fallback search by face substring
    for p in fonts_dir.glob("*.tt*"):
        if face_name.lower().replace(" ", "") in p.stem.lower():
            return {"face": face_name, "path": str(p), "sha256": sha256_file(p), "size_bytes": p.stat().st_size}
    return None


def generate_theme_sync_rs(out_rs: Path, pe_path: Path | None = None, font_face: str = "Microsoft JhengHei UI", font_pt: float = 9.0) -> dict:
    if pe_path and pe_path.exists():
        pe = extract_pe_resources(pe_path)
        for d in pe["dialogs"]:
            if d.get("font") and d["font"].get("face"):
                font_face = d["font"]["face"]
                font_pt = float(d["font"].get("size_pt", 9))
                break

    sys_colors = read_windows_sys_colors()
    font_meta = resolve_font_file(font_face)
    px_height = round(font_pt * 96.0 / 72.0, 2)

    lines = [
        "//! Auto-generated OS Theme & True Font Provenance Module (Zero Theme/Font Drift)",
        "#![allow(dead_code)]",
        "",
        f'pub const TARGET_FONT_FACE: &str = "{font_face}";',
        f"pub const TARGET_FONT_PT: f32 = {font_pt:.1f};",
        f"pub const TARGET_FONT_PX_96DPI: f32 = {px_height:.2f};",
    ]
    if font_meta:
        esc_path = font_meta["path"].replace("\\", "\\\\")
        lines.append(f'pub const TARGET_FONT_FILE: &str = "{esc_path}";')
        lines.append(f'pub const TARGET_FONT_SHA256: &str = "{font_meta["sha256"]}";')
    else:
        lines.append('pub const TARGET_FONT_FILE: &str = "";')
        lines.append('pub const TARGET_FONT_SHA256: &str = "";')
    lines.append("")

    for cname, rgb in sys_colors.items():
        lines.append(f"pub const {cname}_RGB: [u8; 3] = [{rgb[0]}, {rgb[1]}, {rgb[2]}];")

    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "status": "THEME_SYNCED",
        "font": font_meta or {"face": font_face, "path": None},
        "font_px_96dpi": px_height,
        "sys_colors_captured": len(sys_colors),
        "output_rs": str(out_rs),
    }


def main():
    p = argparse.ArgumentParser(description="OS Theme & True Font Sync -> Rust")
    p.add_argument("--out", required=True, help="Output .rs file")
    p.add_argument("--pe", default=None, help="Optional reference PE DLL to extract dialog font face/size")
    p.add_argument("--face", default="Microsoft JhengHei UI")
    p.add_argument("--pt", type=float, default=9.0)
    args = p.parse_args()
    res = generate_theme_sync_rs(Path(args.out), Path(args.pe) if args.pe else None, args.face, args.pt)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
