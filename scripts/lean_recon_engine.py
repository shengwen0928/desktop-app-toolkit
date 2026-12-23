"""Lean Fast-Path Binary & Bundle Recon Engine (`lean_recon_engine.py`).

Fuses `aicodeking/leanrea` fast-path methodology into `desktop-app-toolkit`:
  - Routes targets immediately by magic bytes (PE/ELF/Mach-O/WASM/ZIP/APK/SQLite/Hermes/ASAR).
  - Extracts compiler & toolchain fingerprints (Rust `/rustc/<sha>`, Go buildinfo,
    .NET CLR `BSJB`, Electron/V8, Qt, Flutter snapshot hash) in a single pass.
  - Performs bounded string & capability import slicing without context bloat.
  - Supports `--needle <str>` context window slicing across binary/text targets.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import tempfile
import zipfile
from pathlib import Path

import pefile


MAGIC_SIGS: list[tuple[bytes, str]] = [
    (b"MZ", "PE/COFF"),
    (b"\x7fELF", "ELF"),
    (b"\xfe\xed\xfa\xce", "Mach-O-32"),
    (b"\xfe\xed\xfa\xcf", "Mach-O-64"),
    (b"\xcf\xfa\xed\xfe", "Mach-O-64-LE"),
    (b"\xca\xfe\xba\xbe", "Mach-O-Fat/JavaClass"),
    (b"\x00asm", "WASM"),
    (b"SQLite format 3\x00", "SQLite3"),
    (b"PK\x03\x04", "ZIP/APK/DOCX"),
    (b"\xc6\x1f\xbc\x03", "Hermes-Bytecode"),
]


def detect_magic(head: bytes) -> str:
    for sig, label in MAGIC_SIGS:
        if head.startswith(sig):
            return label
    if len(head) >= 16 and head[:4] == b"\x04\x00\x00\x00":
        return "Electron-ASAR"
    return "Text/Unknown"


def detect_toolchains(raw: bytes) -> list[str]:
    tags: list[str] = []
    if b"/rustc/" in raw or b"rust_eh_personality" in raw or b".rustc" in raw:
        m = re.search(rb"/rustc/([0-9a-f]{7,40})", raw)
        tags.append(f"Rust({m.group(1).decode('ascii', errors='ignore')[:12]})" if m else "Rust")
    if b"Go buildinf:" in raw or b"__go_buildinfo" in raw or b"runtime.main" in raw:
        tags.append("Go")
    if b"BSJB" in raw or b"mscoree.dll" in raw:
        tags.append(".NET/CLR")
    if b"electron" in raw.lower() or b"ipcMain" in raw or b"contextBridge" in raw:
        tags.append("Electron/JS")
    if b"Qt5Core" in raw or b"Qt6Core" in raw:
        tags.append("Qt")
    if b"libflutter" in raw or b"\xf5\xf5\xdc\xdc" in raw:
        tags.append("Flutter/Dart")
    return tags or ["Native-C/C++"]


def slice_needle(raw: bytes, needle: str, window: int = 120, max_hits: int = 15) -> list[str]:
    nb = needle.encode("utf-8", errors="ignore")
    hits: list[str] = []
    pos = 0
    while len(hits) < max_hits:
        idx = raw.find(nb, pos)
        if idx < 0:
            break
        lo = max(0, idx - window)
        hi = min(len(raw), idx + len(nb) + window)
        snippet = raw[lo:hi].decode("utf-8", errors="replace")
        snippet = re.sub(r"[\x00-\x1f]+", " ", snippet).strip()
        hits.append(f"@{hex(idx)}: {snippet}")
        pos = idx + max(1, len(nb))
    return hits


def lean_recon(target: Path, needle: str | None = None, max_strings: int = 40) -> dict:
    if target.is_dir():
        exts: dict[str, int] = {}
        ipc_hits: list[str] = []
        for fp in target.rglob("*"):
            if fp.is_file():
                exts[fp.suffix.lower() or "<none>"] = exts.get(fp.suffix.lower() or "<none>", 0) + 1
                if fp.suffix.lower() in (".js", ".ts", ".mjs", ".cjs", ".json") and len(ipc_hits) < 20:
                    try:
                        txt = fp.read_text(encoding="utf-8", errors="ignore")
                        for m in re.finditer(r"(ipcMain\.\w+|contextBridge\.exposeIn\w+|['\"][a-z]+:[a-z0-9:-]+['\"])", txt):
                            ipc_hits.append(f"{fp.name}: {m.group(0)}")
                            if len(ipc_hits) >= 20:
                                break
                    except Exception:
                        pass
        return {
            "target": str(target),
            "kind": "Directory",
            "top_extensions": sorted(exts.items(), key=lambda kv: -kv[1])[:15],
            "electron_ipc_surfaces": ipc_hits,
        }

    raw = target.read_bytes()
    magic = detect_magic(raw[:64])
    toolchains = detect_toolchains(raw[:2_000_000])
    out: dict = {
        "target": str(target),
        "size_bytes": len(raw),
        "magic": magic,
        "toolchains": toolchains,
    }

    if magic == "PE/COFF":
        try:
            pe = pefile.PE(data=raw, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            ])
            exports = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                exports = [
                    (e.name.decode("ascii", errors="replace") if e.name else f"ord_{e.ordinal}")
                    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols[:30]
                ]
            imports = {}
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for ent in pe.DIRECTORY_ENTRY_IMPORT[:15]:
                    dll_n = ent.dll.decode("ascii", errors="replace")
                    imports[dll_n] = len(ent.imports)
            pe.close()
            out["pe_exports_sample"] = exports
            out["pe_import_dll_counts"] = imports
        except Exception as exc:
            out["pe_error"] = str(exc)
    elif magic == "SQLite3":
        conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        out["sqlite_tables"] = tables[:30]
    elif magic == "ZIP/APK/DOCX":
        with zipfile.ZipFile(target, "r") as zf:
            out["zip_entries_sample"] = zf.namelist()[:30]

    # Fast ASCII string inventory (filtered, bounded)
    strs = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{6,80}", raw[:1_000_000])]
    out["strings_sample"] = strs[:max_strings]
    if needle:
        out["needle_slices"] = slice_needle(raw, needle)
    return out


def recover_algorithm_symbols(data: bytes) -> list[str]:
    """Identify stripped crypto/hash/compression routines via canonical magic constants
    (fused from `P4nda0s/reverse-skills` rev-symbol)."""
    sigs = (
        ("MD5_INIT", b"\x01\x23\x45\x67"),
        ("CRC32_POLY", b"\x20\x83\xb8\xed"),
        ("TEA_XTEA_DELTA", b"\xb9\x79\x37\x9e"),
        ("SHA256_H0", b"\x67\xe6\x09\x6a"),
        ("AES_SBOX", b"\x63\x7c\x77\x7b"),
        ("BASE64_TABLE", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    )
    return [name for name, pat in sigs if pat in data]


def run_self_test(work_dir: Path) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    db_p = work_dir / "probe.sqlite"
    conn = sqlite3.connect(str(db_p))
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'LEAN_NEEDLE_OK')")
    conn.commit()
    conn.close()
    r_db = lean_recon(db_p)
    if "items" not in r_db.get("sqlite_tables", []):
        raise AssertionError(f"SQLite lean_recon failed: {r_db}")

    js_dir = work_dir / "electron_bundle"
    (js_dir / ".webpack").mkdir(parents=True)
    (js_dir / ".webpack" / "main.js").write_text("ipcMain.handle('app:open-doc', () => 1); contextBridge.exposeInMainWorld('api', {});", encoding="utf-8")
    r_dir = lean_recon(js_dir)
    if not r_dir.get("electron_ipc_surfaces"):
        raise AssertionError(f"Electron dot-folder lean_recon failed: {r_dir}")

    rs_p = work_dir / "probe.rs"
    exe_p = work_dir / "probe_lean.exe"
    rs_p.write_text('fn main() { println!("LEANREA_MARKER_777"); }\n', encoding="utf-8")
    import subprocess
    subprocess.run(["rustc", str(rs_p), "-o", str(exe_p)], check=True)
    r_pe = lean_recon(exe_p, needle="LEANREA_MARKER_777")
    if r_pe["magic"] != "PE/COFF" or not any("Rust" in t for t in r_pe["toolchains"]) or not r_pe.get("needle_slices"):
        raise AssertionError(f"PE/Rust lean_recon failed: {r_pe}")
    algos = recover_algorithm_symbols(b"\x01\x23\x45\x67\xb9\x79\x37\x9e\x63\x7c\x77\x7b")
    if algos != ["MD5_INIT", "TEA_XTEA_DELTA", "AES_SBOX"]:
        raise AssertionError(f"Algorithm symbol recovery mismatch: {algos}")

    return {
        "self_test": "PASSED",
        "sqlite_tables": r_db["sqlite_tables"],
        "electron_ipc_surfaces": r_dir["electron_ipc_surfaces"],
        "pe_magic": r_pe["magic"],
        "pe_toolchains": r_pe["toolchains"],
        "needle_slices_found": len(r_pe["needle_slices"]),
        "algorithm_symbols_detected": algos,
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Lean Fast-Path Binary & Bundle Recon Engine")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--target", type=Path, help="Target file or directory")
    p.add_argument("--needle", help="Optional string needle to slice with surrounding context")
    args = p.parse_args()

    if args.self_test:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return

    if not args.target:
        p.error("--target is required unless --self-test is passed")
    print(json.dumps(lean_recon(args.target, needle=args.needle), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
