"""Smart Unpack & Route Engine (Fuses unpacktools Magic-Byte ID + reverse-skill ToolDiscovery + REA 7.1 + android-re).
Inspects true file magic bytes (ignoring deceptive extensions), routes to the right analyzer,
and automatically dispatches extraction/inspection when --run is passed.
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import zipfile
from pathlib import Path

MAGIC_RULES = [
    (0, b"MZ", "PE_WINDOWS_BINARY", "Windows PE (.exe/.dll/.sys) -> rea open-binary / inspect_pe_resources / BAML"),
    (0, b"\x7fELF", "ELF_BINARY", "Linux/Android ELF (.so/bin) -> rea open-binary / check >10KB obfuscated funcs"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE_MSI_COMPOUND", "MSI Installer or OLE2 -> msiexec /a extract or rea inspect_artifact"),
    (0, b"PK\x03\x04", "ZIP_CONTAINER", "ZIP-based container (APK/XAPK/CUIX/VSIX/DOCX) -> inspect inner manifest"),
    (0, b"dex\n", "ANDROID_DEX", "Android Dalvik Executable -> jadx / Fernflower decompile"),
    (0, b"UnityFS", "UNITY_ASSET_BUNDLE", "Unity AssetBundle -> AssetStudio / UnityPy extract"),
    (0, b"\xaf\x1b\xb1\xfa", "UNITY_IL2CPP_META", "Unity IL2CPP global-metadata.dat -> rea inspect_il2cpp_metadata"),
    (0, b"RPA-3.", "RENPY_ARCHIVE", "Ren'Py RPA archive -> unrpa / unrpyc"),
    (0, b"SQLite format 3\x00", "SQLITE_DB", "SQLite 3 Database -> rea inspect_sqlite_database"),
    (0, b"\xca\xfe\xba\xbe", "MACHO_OR_JAVA_CLASS", "Mach-O Fat or Java Class -> inspect_macho / Fernflower"),
    (0, b"MicroStation Resource File", "MICROSTATION_RSC", "Bentley MicroStation DGN Resource Archive"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def identify_target(path: Path) -> dict:
    with path.open("rb") as f:
        head = f.read(64)

    detected_kind = "UNKNOWN_BINARY"
    route_hint = "Inspect entropy and strings via rea inspect_byte_entropy"
    for offset, sig, kind, hint in MAGIC_RULES:
        if head[offset:offset + len(sig)] == sig:
            detected_kind = kind
            route_hint = hint
            break

    sub_kind = None
    zip_members = []
    if detected_kind == "ZIP_CONTAINER":
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                zip_members = names[:20]
                if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
                    sub_kind = "ANDROID_APK"
                    route_hint = "APK detected (Static-First): jadx + Retrofit/OkHttp scan + rea inspect_apk_signature"
                elif any(n.lower().endswith(".cui") or n == "Header.xml" for n in names):
                    sub_kind = "XML_RIBBON_CUIX"
                    route_hint = "CUIX Ribbon archive -> unzip + audit_cuix_icons.py"
                elif "extension.vsixmanifest" in names:
                    sub_kind = "VSIX_EXTENSION"
                    route_hint = "VSIX -> rea inspect_vsix_package"
        except zipfile.BadZipFile:
            sub_kind = "CORRUPT_OR_ENCRYPTED_ZIP"

    # Electron ASAR header check (4-byte pickle size + json)
    if detected_kind == "UNKNOWN_BINARY" and len(head) >= 16 and b'"files"' in head[:64]:
        detected_kind = "ELECTRON_ASAR"
        route_hint = "Electron ASAR -> rea analyze_javascript_application"

    return {
        "file": str(path.resolve()),
        "extension": path.suffix,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "magic_hex": head[:16].hex(" "),
        "detected_kind": sub_kind or detected_kind,
        "route_recommendation": route_hint,
        "zip_preview": zip_members if zip_members else None,
        "available_tools": {
            "rea": shutil.which("rea") is not None,
            "jadx": shutil.which("jadx") is not None,
            "python": shutil.which("python") is not None,
        },
    }


def dispatch_rea(path: Path, kind: str) -> dict | None:
    rea_bin = shutil.which("rea")
    if not rea_bin:
        return {"error": "rea CLI not found on PATH"}
    cmd = None
    if kind == "PE_WINDOWS_BINARY":
        cmd = [rea_bin, "inspect-pe-imports", str(path), "--json"]
    elif kind == "ANDROID_APK":
        cmd = [rea_bin, "inspect-apk-signature", str(path), "--json"]
    elif kind == "UNITY_IL2CPP_META":
        cmd = [rea_bin, "inspect-il2cpp-metadata", str(path), "--json"]
    elif kind == "SQLITE_DB":
        cmd = [rea_bin, "inspect-sqlite-database", str(path), "--json"]
    elif kind == "ELECTRON_ASAR":
        cmd = [rea_bin, "analyze-javascript-application", str(path), "--json"]
    if not cmd:
        return None
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return {"command": " ".join(cmd), "returncode": proc.returncode, "stdout_preview": proc.stdout[:1000]}


def main():
    p = argparse.ArgumentParser(description="Smart Magic-Byte Identifier & Reverse-Engineering Router")
    p.add_argument("--target", required=True, help="Target file path")
    p.add_argument("--run", action="store_true", help="Auto-dispatch static inspection via rea CLI when supported")
    args = p.parse_args()

    target = Path(args.target)
    if not target.is_file():
        raise SystemExit(f"Target file not found: {target}")

    info = identify_target(target)
    if args.run:
        info["auto_dispatch"] = dispatch_rea(target, info["detected_kind"])
    print(json.dumps(info, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
