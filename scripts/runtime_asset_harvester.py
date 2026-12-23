"""Runtime Asset & Encrypted Resource Harvester (`runtime_asset_harvester.py`).
Captures decrypted colors, brushes, and dynamically assembled menu items at
runtime using `frida` Win32 GDI/User32 API hooks (no static decryption key
needed) or rendered palette image quantization, and emits JSON + compilable
Rust constant tables.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from PIL import Image

FRIDA_AGENT_JS = r"""
const seenColors = new Set();
const seenMenus = [];
const hooked = new Set();

function rgbFromColorRef(val) {
  const c = val.toInt32() >>> 0;
  if ((c & 0xFF000000) !== 0 && (c >>> 24) !== 0) return null;
  const r = c & 0xFF;
  const g = (c >>> 8) & 0xFF;
  const b = (c >>> 16) & 0xFF;
  return { r, g, b, hex: '#' + [r, g, b].map(x => x.toString(16).padStart(2, '0').toUpperCase()).join('') };
}

function findExport(modName, fnName) {
  const m = Process.findModuleByName(modName);
  return m ? m.findExportByName(fnName) : null;
}

function hookColorFn(mod, name) {
  const key = mod + '!' + name;
  if (hooked.has(key)) return;
  const addr = findExport(mod, name);
  if (!addr) return;
  hooked.add(key);
  Interceptor.attach(addr, {
    onEnter(args) {
      const idx = name === 'CreateSolidBrush' ? 0 : 1;
      const rgb = rgbFromColorRef(args[idx]);
      if (rgb && !seenColors.has(rgb.hex)) {
        seenColors.add(rgb.hex);
        send({ kind: 'color', api: name, ...rgb });
      }
    }
  });
}

function tryInstallHooks() {
  hookColorFn('gdi32.dll', 'CreateSolidBrush');
  hookColorFn('gdi32.dll', 'SetTextColor');
  hookColorFn('gdi32.dll', 'SetBkColor');
  if (!hooked.has('gdiplus.dll!GdipCreateSolidFill')) {
    const gdipFill = findExport('gdiplus.dll', 'GdipCreateSolidFill');
    if (gdipFill) {
      hooked.add('gdiplus.dll!GdipCreateSolidFill');
      Interceptor.attach(gdipFill, {
        onEnter(args) {
          const argb = args[0].toInt32() >>> 0;
          const r = (argb >>> 16) & 0xFF;
          const g = (argb >>> 8) & 0xFF;
          const b = argb & 0xFF;
          const hex = '#' + [r, g, b].map(x => x.toString(16).padStart(2, '0').toUpperCase()).join('');
          if (!seenColors.has(hex)) {
            seenColors.add(hex);
            send({ kind: 'color', api: 'GdipCreateSolidFill', r, g, b, hex });
          }
        }
      });
    }
  }
  if (!hooked.has('user32.dll!AppendMenuW')) {
    const appendMenuW = findExport('user32.dll', 'AppendMenuW');
    if (appendMenuW) {
      hooked.add('user32.dll!AppendMenuW');
      Interceptor.attach(appendMenuW, {
        onEnter(args) {
          const flags = args[1].toInt32();
          const id = args[2].toInt32();
          if ((flags & 0x0800) === 0 && !args[3].isNull()) {
            const text = args[3].readUtf16String();
            if (text && seenMenus.length < 500) {
              seenMenus.push({ id, text });
              send({ kind: 'menu', api: 'AppendMenuW', id, text });
            }
          }
        }
      });
    }
  }
  if (!hooked.has('gdi32.dll!CreateFontIndirectW')) {
    const cf = findExport('gdi32.dll', 'CreateFontIndirectW');
    if (cf) {
      hooked.add('gdi32.dll!CreateFontIndirectW');
      Interceptor.attach(cf, {
        onEnter(args) {
          if (!args[0].isNull()) {
            const h = args[0].readS32();
            const w = args[0].add(16).readS32();
            const face = args[0].add(28).readUtf16String(32);
            if (face) send({ kind: 'font', face, height: h, weight: w });
          }
        }
      });
    }
  }
}

tryInstallHooks();
['LoadLibraryW', 'LoadLibraryExW', 'LoadLibraryA'].forEach(fn => {
  const addr = findExport('kernel32.dll', fn) || findExport('kernelbase.dll', fn);
  if (addr) {
    Interceptor.attach(addr, {
      onLeave() { tryInstallHooks(); }
    });
  }
});

rpc.exports = {
  scanMemoryColors() {
    const found = [];
    const seen = new Set();
    const ranges = Process.enumerateRanges('rw-').concat(Process.enumerateRanges('r--'));
    for (const r of ranges) {
      if (r.size > 16 * 1024 * 1024) continue;
      try {
        const matches = Memory.scanSync(r.base, r.size, '23');
        for (const m of matches) {
          if (found.length >= 4000) break;
          let s = null;
          try { s = m.address.readUtf8String(7); } catch (_) { continue; }
          if (s && /^#[0-9A-Fa-f]{6}$/.test(s)) {
            const hex = s.toUpperCase();
            if (!seen.has(hex)) {
              seen.add(hex);
              const rv = parseInt(hex.slice(1, 3), 16);
              const gv = parseInt(hex.slice(3, 5), 16);
              const bv = parseInt(hex.slice(5, 7), 16);
              found.push({ kind: 'color', api: 'MemoryScan', r: rv, g: gv, b: bv, hex });
            }
          }
        }
      } catch (_) {}
      if (found.length >= 4000) break;
    }
    return found;
  }
};
"""


def emit_rust_assets(colors: list[dict], menus: list[dict], fonts: list[dict] | None = None) -> str:
    color_rows = "\n".join(
        f'    ("{c.get("name", c["hex"])}", [{c["r"]}, {c["g"]}, {c["b"]}]),'
        for c in colors
    )
    menu_rows = "\n".join(
        f'    ({m["id"]}, "{m["text"].replace(chr(34), "")}"),'
        for m in menus
    )
    font_rows = "\n".join(
        f'    ("{f["face"].replace(chr(34), "")}", {f["height"]}, {f["weight"]}),'
        for f in (fonts or [])
    )
    return f"""#![allow(dead_code)]

pub const HARVESTED_COLORS: &[(&str, [u8; 3])] = &[
{color_rows}
];

pub const HARVESTED_MENUS: &[(i32, &str)] = &[
{menu_rows}
];

pub const HARVESTED_FONTS: &[(&str, i32, i32)] = &[
{font_rows}
];
"""


def harvest_with_frida(exe_path: Path | None, pid: int | None, duration: float, out_dir: Path, spawn_args: list[str] | None = None, scan_memory: bool = False) -> dict:
    import frida

    colors: list[dict] = []
    seen_hex: set[str] = set()
    menus: list[dict] = []
    fonts: list[dict] = []
    seen_fonts: set[tuple[str, int, int]] = set()
    spawned_pid = None

    device = frida.get_local_device()
    if exe_path is not None:
        argv = [str(exe_path)] + (spawn_args or [])
        spawned_pid = device.spawn(argv)
        session = device.attach(spawned_pid)
    elif pid is not None:
        session = device.attach(pid)
    else:
        raise ValueError("Provide --exe or --pid")

    def on_message(msg, data):
        if msg.get("type") == "send":
            p = msg.get("payload", {})
            if p.get("kind") == "color" and p["hex"] not in seen_hex:
                seen_hex.add(p["hex"])
                colors.append(p)
            elif p.get("kind") == "menu":
                menus.append({"id": p["id"], "text": p["text"]})
            elif p.get("kind") == "font":
                fk = (p["face"], p["height"], p["weight"])
                if fk not in seen_fonts:
                    seen_fonts.add(fk)
                    fonts.append(p)

    script = session.create_script(FRIDA_AGENT_JS)
    script.on("message", on_message)
    script.load()
    if spawned_pid is not None:
        device.resume(spawned_pid)

    time.sleep(max(0.3, duration))
    if scan_memory:
        try:
            for c in script.exports_sync.scan_memory_colors():
                if c["hex"] not in seen_hex:
                    seen_hex.add(c["hex"])
                    colors.append(c)
        except Exception:
            pass
    try:
        script.unload()
        session.detach()
    except Exception:
        pass
    if spawned_pid is not None:
        try:
            device.kill(spawned_pid)
        except Exception:
            pass

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "harvested_assets.json").write_text(
        json.dumps({"colors": colors, "menus": menus, "fonts": fonts}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "harvested_assets.rs").write_text(emit_rust_assets(colors, menus, fonts), encoding="utf-8")
    return {"colors_harvested": len(colors), "menus_harvested": len(menus), "fonts_harvested": len(fonts), "colors": colors, "menus": menus, "fonts": fonts}


def harvest_from_palette_image(image_path: Path, out_dir: Path, max_colors: int = 64) -> dict:
    im = Image.open(image_path).convert("RGB")
    im_small = im.resize((min(256, im.width), min(256, im.height)))
    counts = im_small.getcolors(maxcolors=65536) or []
    counts.sort(key=lambda x: x[0], reverse=True)
    colors = [
        {"r": r, "g": g, "b": b, "hex": f"#{r:02X}{g:02X}{b:02X}", "pixels": cnt}
        for cnt, (r, g, b) in counts[:max_colors]
    ]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "harvested_assets.json").write_text(
        json.dumps({"colors": colors, "menus": []}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "harvested_assets.rs").write_text(emit_rust_assets(colors, []), encoding="utf-8")
    return {"colors_harvested": len(colors), "menus_harvested": 0, "colors": colors[:10]}


def run_self_test() -> dict:
    """Spawn a child Python process calling gdi32!CreateSolidBrush & user32!AppendMenuW,
    harvest them live via Frida hooks, and compile the emitted Rust constant table."""
    child_code = (
        "import ctypes, time\n"
        "g = ctypes.WinDLL('gdi32'); u = ctypes.WinDLL('user32')\n"
        "hmenu = u.CreatePopupMenu()\n"
        "u.AppendMenuW(hmenu, 0, 1001, 'DynamicItemAlpha')\n"
        "b1 = g.CreateSolidBrush(0x00FF901E)\n"  # RGB(0x1E, 0x90, 0xFF) -> #1E90FF
        "b2 = g.CreateSolidBrush(0x007280FA)\n"  # RGB(0xFA, 0x80, 0x72) -> #FA8072
        "secret_buf = b'UNRENDERED_PALETTE=#44CC88'\n"
        "time.sleep(1.5)\n"
        "g.DeleteObject(b1); g.DeleteObject(b2); u.DestroyMenu(hmenu); len(secret_buf)\n"
    )
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        child_py = td_p / "child_gdi.py"
        child_py.write_text(child_code, encoding="utf-8")
        out_dir = td_p / "out"
        res = harvest_with_frida(Path(sys.executable), None, 0.7, out_dir, spawn_args=[str(child_py)], scan_memory=True)
        hexes = {c["hex"] for c in res["colors"]}
        menu_texts = {m["text"] for m in res["menus"]}
        if "#1E90FF" not in hexes or "#FA8072" not in hexes or "#44CC88" not in hexes:
            raise AssertionError(f"Expected #1E90FF, #FA8072, #44CC88 from Frida GDI+MemScan, got {hexes}")
        if "DynamicItemAlpha" not in menu_texts:
            raise AssertionError(f"Expected DynamicItemAlpha from Frida AppendMenuW hook, got {menu_texts}")
        subprocess.run(
            ["rustc", "--crate-type", "lib", str(out_dir / "harvested_assets.rs"), "-o", str(out_dir / "harvested_assets.rlib")],
            check=True,
        )
    return {
        "self_test": "PASSED",
        "frida_colors_captured": sorted(hexes),
        "frida_menus_captured": sorted(menu_texts),
        "rustc_compiled": True,
    }


def main():
    p = argparse.ArgumentParser(description="Runtime GDI/Menu Harvester via Frida + Palette Quantizer")
    p.add_argument("--exe", help="Executable to spawn and hook")
    p.add_argument("--pid", type=int, help="Running PID to attach and hook")
    p.add_argument("--image", help="Fallback rendered palette image to extract RGB table")
    p.add_argument("--duration", type=float, default=2.5, help="Capture seconds")
    p.add_argument("--scan-memory", action="store_true", help="Also scan readable memory ranges for unrendered #RRGGBB palettes")
    p.add_argument("--out", help="Output directory")
    p.add_argument("--self-test", action="store_true", help="Live Frida GDI/Menu hook + rustc test")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return

    out_dir = Path(args.out or "./runtime_harvest_out")
    if args.image:
        res = harvest_from_palette_image(Path(args.image), out_dir)
    elif args.exe or args.pid:
        res = harvest_with_frida(Path(args.exe) if args.exe else None, args.pid, args.duration, out_dir, scan_memory=args.scan_memory)
    else:
        p.error("Provide --exe, --pid, --image, or --self-test")
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
