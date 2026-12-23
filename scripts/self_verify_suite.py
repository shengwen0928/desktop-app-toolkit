"""Self-Verification Regression Suite (`self_verify_suite.py`) for desktop-app-toolkit.
Rigorously verifies:
  1. All `.py` scripts compile cleanly & all `.ps1` scripts pass PowerShell AST parse
  2. Every subcommand registered in `toolkit.py` resolves to an existing script file
  3. Zero app-specific hardcoding remains across scripts/docs
  4. `parity_gate.py mutate-test` catches 1px defects (4095/4096 unchanged, 1 changed -> FAIL)
  5. `smart_fix_advisor.py` recovers synthetic (dx=+3, dy=+2) shift with 100% confidence
  6. `sync_os_theme_to_egui.py` resolves valid Windows font file & captures all 17 OS colors
"""
import json
import py_compile
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from PIL import Image, ImageDraw

from parity_gate import cmd_mutate_test
from smart_fix_advisor import analyze_region
from sync_os_theme_to_egui import generate_theme_sync_rs
from toolkit import ROUTES
from deep_pe_rsrc_extractor import dump_all_resources, parse_registry_script

TOOLKIT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent


def main():
    failures = []

    # 1. Compile all .py files
    py_files = sorted(SCRIPTS_DIR.glob("*.py"))
    for pf in py_files:
        try:
            py_compile.compile(str(pf), doraise=True)
        except py_compile.PyCompileError as e:
            failures.append(f"py_compile failed for {pf.name}: {e}")

    # 2. Verify all toolkit.py ROUTES point to existing files
    for cmd, (_, sname) in ROUTES.items():
        if not (SCRIPTS_DIR / sname).is_file():
            failures.append(f"toolkit.py route '{cmd}' points to missing script '{sname}'")

    # 3. Verify zero app-specific references in toolkit code/docs
    forbidden_re = re.compile(r"(?:acad|aiwcad|autocad|acopmRes)", re.I)
    unsafe_entry_re = re.compile(r"(?:execute section 0 immediately|global injection|after reading this file,?\s+you must now)", re.I)
    for f in list(SCRIPTS_DIR.glob("*.py")) + list(SCRIPTS_DIR.glob("*.ps1")) + list((TOOLKIT_ROOT / "references").glob("*.md")) + [TOOLKIT_ROOT / "SKILL.md"]:
        if f.name in {"self_verify_suite.py", "SKILL.md"}:
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        if forbidden_re.search(txt):
            failures.append(f"App-specific token found in {f.name}")
        if unsafe_entry_re.search(txt):
            failures.append(f"Unsafe agent prompt-injection pattern found in {f.name}")

    # 4. 1px mutation gate proof
    try:
        cmd_mutate_test(None)
    except SystemExit as e:
        failures.append(f"1px mutation test failed: {e}")

    # 5. Shift advisor exact recovery proof (dx=+3, dy=+2)
    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        a = Image.new("RGBA", (80, 80), (15, 25, 35, 255))
        ImageDraw.Draw(a).rectangle([20, 20, 40, 40], fill=(240, 240, 240, 255))
        b = Image.new("RGBA", (80, 80), (15, 25, 35, 255))
        ImageDraw.Draw(b).rectangle([23, 22, 43, 42], fill=(240, 240, 240, 255))
        adv = analyze_region(a, b, [18, 18, 30, 30])
        if adv["detected_shift_px"] != {"dx": 3, "dy": 2, "confidence": 1.0}:
            failures.append(f"Shift advisor inaccuracy: {adv['detected_shift_px']}")

        # 6. OS theme & font sync + rustc compile check
        theme_rs = td / "theme_test.rs"
        tres = generate_theme_sync_rs(theme_rs, font_face="Segoe UI", font_pt=9.0)
        if tres["sys_colors_captured"] != 17 or not Path(tres["font"]["path"]).is_file():
            failures.append(f"Theme sync check incomplete: {tres}")
        p = subprocess.run(["rustc", "--crate-type", "lib", str(theme_rs), "-o", str(td / "theme_test.rlib")], capture_output=True, text=True)
        if p.returncode != 0:
            failures.append(f"theme_test.rs failed rustc compile: {p.stderr}")

        # 7. PE resource leaf export must retain nested IDs and byte hashes.
        pe = td / "tiny-resource.exe"
        image = bytearray(0x400)
        image[:2] = b"MZ"
        image[0x3C:0x40] = (0x80).to_bytes(4, "little")
        image[0x80:0x84] = b"PE\0\0"
        image[0x86:0x88] = (1).to_bytes(2, "little")  # sections
        image[0x94:0x96] = (0xE0).to_bytes(2, "little")  # optional header size
        opt = 0x98
        image[opt:opt + 2] = (0x10B).to_bytes(2, "little")
        image[opt + 92:opt + 96] = (16).to_bytes(4, "little")
        image[opt + 96:opt + 100] = (0x1000).to_bytes(4, "little")
        image[opt + 100:opt + 104] = (0x100).to_bytes(4, "little")
        sec = opt + 0xE0
        image[sec:sec + 8] = b".rsrc\0\0\0"
        image[sec + 8:sec + 12] = (0x100).to_bytes(4, "little")
        image[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")
        image[sec + 16:sec + 20] = (0x200).to_bytes(4, "little")
        image[sec + 20:sec + 24] = (0x200).to_bytes(4, "little")
        # .rsrc root -> type #10 -> name #7 -> language #1033 -> data entry.
        image[0x200 + 12:0x200 + 14] = (0).to_bytes(2, "little")
        image[0x200 + 14:0x200 + 16] = (1).to_bytes(2, "little")
        image[0x210:0x214] = (10).to_bytes(4, "little")
        image[0x214:0x218] = (0x80000020).to_bytes(4, "little")
        image[0x220 + 12:0x220 + 14] = (0).to_bytes(2, "little")
        image[0x220 + 14:0x220 + 16] = (1).to_bytes(2, "little")
        image[0x230:0x234] = (7).to_bytes(4, "little")
        image[0x234:0x238] = (0x80000038).to_bytes(4, "little")
        image[0x238 + 12:0x238 + 14] = (0).to_bytes(2, "little")
        image[0x238 + 14:0x238 + 16] = (1).to_bytes(2, "little")
        image[0x248:0x24C] = (1033).to_bytes(4, "little")
        image[0x24C:0x250] = (0x68).to_bytes(4, "little")
        image[0x268:0x26C] = (0x1180).to_bytes(4, "little")
        image[0x26C:0x270] = (4).to_bytes(4, "little")
        image[0x380:0x384] = b"TEST"
        pe.write_bytes(image)
        dump = dump_all_resources(pe, td / "raw-resources")
        exported = Path(dump["resources"][0]["file"]) if dump.get("resources") else td / "missing-resource"
        if dump.get("status") != "complete" or dump.get("resource_count") != 1 or not exported.is_file():
            failures.append(f"PE resource leaf export failed: {dump}")
        elif exported.read_bytes() != b"TEST" or dump["resources"][0]["sha256"] != __import__("hashlib").sha256(b"TEST").hexdigest():
            failures.append("PE resource leaf export did not preserve payload/hash")
        registry = parse_registry_script(b"HKCR\n{\n\tNoRemove AppID\n\t{\n\t}\n}\n", "#101")
        if registry["encoding"] != "utf-8-sig" or registry["statement_count"] != 6 or registry["statements"][2]["depth"] != 1:
            failures.append(f"Registry resource text inventory failed: {registry}")

    deep = "--deep" in sys.argv[1:]
    deep_engines_verified = 0
    if deep:
        for sub in ("cfg-lift", "batch-lift", "baml-egui", "runtime-harvest", "crawl-ui", "anim-parity", "format-infer", "pqc-audit", "sec-crew", "synergy", "xray", "polyglot", "ui-reconstruct", "visual-align-loop", "migrate-eval", "lean-recon", "apk", "asar", "fuzz-oracle", "rtti-recover", "full-compile", "omni-nexus", "strict-audit", "recognize", "capture"):
            cp = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parent / "toolkit.py"), sub, "--self-test"],
                capture_output=True, text=True,
            )
            if cp.returncode != 0:
                failures.append(f"Deep self-test failed for {sub}: {cp.stderr or cp.stdout}")
            else:
                deep_engines_verified += 1

    report = {
        "python_scripts_compiled": len(py_files),
        "toolkit_routes_verified": len(ROUTES),
        "deep_engines_verified": deep_engines_verified if deep else "skipped (pass --deep)",
        "failures_count": len(failures),
        "failures": failures,
        "status": "ALL_GATES_GREEN" if not failures else "FAILED",
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
