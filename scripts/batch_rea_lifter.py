"""Batch Native PE Function Lifter & Replay Manifest Generator (`batch_rea_lifter.py`).
Scans all native PE binaries (.dll/.exe/.arx/.crx/.dbx) in a directory, inspects Export Address
Tables via `binary_to_rust_bridge`, classifies functions into:
  - `exact_x86_lifted` (immediately compiled to safe Rust)
  - `pe_export_forwarder` (forwarded dependency mapping)
  - `needs_rea_decompile` (complex native procedures queued for REA/Ghidra + `replay --dll` verification)
Outputs a unified Rust crate + `native_lift_ledger.json` (Evidence Ledger).
"""
import argparse
import concurrent.futures
import ctypes
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from x86_64_cfg_rust_lifter import FLAT_MEM_CTX_RS, extract_pdata_functions, lift_pe_exports


def batch_lift_dir(target_dir: Path, out_dir: Path, max_files: int = 100, with_ctx: bool = False) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    rs_dir = out_dir / "rust_native"
    rs_dir.mkdir(parents=True, exist_ok=True)
    if with_ctx:
        (rs_dir / "native_mem_ctx.rs").write_text("#![allow(dead_code)]\n\n" + FLAT_MEM_CTX_RS + "\n", encoding="utf-8")

    bins = []
    for ext in ("*.dll", "*.arx", "*.crx", "*.dbx", "*.exe"):
        bins.extend(sorted(target_dir.rglob(ext)))
    bins = bins[:max_files]

    stats = {"files_discovered": len(bins), "files_scanned": 0, "files_failed": 0, "pdata_failed": 0, "errors": [], "total_exports": 0, "exact_x86_lifted": 0, "forwarders": 0, "data_vtables": 0, "queued_for_rea": 0}
    ledger = []
    mod_names = []

    for bf in bins:
        try:
            res = lift_pe_exports(bf, max_exports=100, with_ctx=with_ctx)
        except Exception as exc:
            stats["files_failed"] += 1
            stats["errors"].append({"file": str(bf), "stage": "export_parse", "error": f"{type(exc).__name__}: {exc}"})
            continue
        exports = res.get("exports", [])
        stats["files_scanned"] += 1
        if not exports:
            continue

        safe_mod = re.sub(r"[^A-Za-z0-9_]", "_", bf.stem.lower())
        if safe_mod[0].isdigit():
            safe_mod = "n_" + safe_mod
        lines = [
            f"//! Auto-lifted native exports from {bf.name}",
            "#![allow(dead_code, non_snake_case, unused_variables, unused_parens, unused_mut, unused_assignments)]",
            "",
        ]
        if with_ctx:
            lines.append("use crate::native_mem_ctx::NativeMemCtx;")
            lines.extend(res.get("iat_decls", []))
        lines.extend(res.get("globals_decls", []))
        file_counts = {"exact": 0, "fwd": 0, "rea": 0}
        seen_names: set[str] = set()

        for idx_e, e in enumerate(exports):
            stats["total_exports"] += 1
            sname = e["safe_name"]
            if sname in seen_names:
                sname = f"{sname}_{idx_e}"
            seen_names.add(sname)
            if e["status"] == "cfg_lifted_rust" and e["rust_code"]:
                stats["exact_x86_lifted"] += 1
                file_counts["exact"] += 1
                code = e["rust_code"].replace("#[no_mangle]\n", "")
                code = re.sub(rf"\bfn\s+{re.escape(e['safe_name'])}(?=\s*[<(])", f"fn {sname}", code, count=1)
                lines.append(code)
            elif e["status"] == "pe_export_forwarder":
                stats["forwarders"] += 1
                file_counts["fwd"] += 1
                lines.append(f"// forwarder: {e['name']} -> {e.get('forwarder')}")
            elif e["status"] == "pe_export_data":
                stats["data_vtables"] += 1
                slots = ", ".join(e.get("vtable_slots", [])[:4])
                lines.append(f"// data_or_vtable: {e['name']} slots=[{slots}]")
            else:
                stats["queued_for_rea"] += 1
                file_counts["rea"] += 1
                lines.append(f"// needs_rea_decompile ({e.get('reason')}): {e['name']}")
        if include_pdata > 0:
            try:
                pd = extract_pdata_functions(bf, max_funcs=include_pdata, with_ctx=True)
                existing_g = {int(g.split("G_")[1].split(":")[0], 16) for g in res.get("globals_decls", []) if "G_" in g}
                for g_va in pd.get("globals", []):
                    if g_va not in existing_g:
                        lines.insert(5, f"pub static G_{g_va:X}: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);")
                        existing_g.add(g_va)
                for pf in pd.get("functions", []):
                    p_name = pf["name"]
                    if p_name not in seen_names:
                        seen_names.add(p_name)
                        stats["exact_x86_lifted"] += 1
                        file_counts["exact"] += 1
                        lines.append(f"pub fn {p_name}(ctx: &crate::native_mem_ctx::FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{ {pf['rust_code']} }}")
            except Exception as exc:
                stats["pdata_failed"] += 1
                stats["errors"].append({"file": str(bf), "stage": "pdata_lift", "error": f"{type(exc).__name__}: {exc}"})

        (rs_dir / f"{safe_mod}.rs").write_text("\n".join(lines) + "\n", encoding="utf-8")
        mod_names.append(safe_mod)
        ledger.append({"file": str(bf.relative_to(target_dir)), "exports": len(exports), **file_counts})

    lib_lines = ["//! Batch-lifted native Rust crate", "#![allow(dead_code, non_snake_case)]", ""]
    if with_ctx:
        lib_lines.append("pub mod native_mem_ctx;")
    for mn in sorted(set(mod_names)):
        lib_lines.append(f"pub mod {mn};")
    (rs_dir / "lib.rs").write_text("\n".join(lib_lines) + "\n", encoding="utf-8")
    (out_dir / "native_lift_ledger.json").write_text(json.dumps({"stats": stats, "modules": ledger}, indent=2, ensure_ascii=False), encoding="utf-8")
    return {**stats, "rust_crate_lib": str((rs_dir / "lib.rs").resolve()), "ledger": str((out_dir / "native_lift_ledger.json").resolve())}


def emit_symbiotic_workspace(target_dir: Path, out_dir: Path, max_files: int = 50, max_exports: int = 100, emit_exe: bool = False, include_pdata: int = 0, progress_path: Path | None = None) -> dict:
    """Transpile a directory of interdependent PEs into a single Cargo Workspace where
    Module A's IAT calls to Module B are automatically wired to Module B's lifted Rust functions."""
    out_dir.mkdir(parents=True, exist_ok=True)
    rs_dir = out_dir / "rust_native"
    rs_dir.mkdir(parents=True, exist_ok=True)
    (rs_dir / "native_mem_ctx.rs").write_text("#![allow(dead_code)]\n\n" + FLAT_MEM_CTX_RS + "\n", encoding="utf-8")

    bins = []
    for ext in ("*.dll", "*.arx", "*.crx", "*.dbx", "*.exe"):
        bins.extend(sorted(target_dir.rglob(ext)))
    if max_files > 0:
        bins = bins[:max_files]
    eff_exports = 100000 if max_exports <= 0 else max_exports

    stats = {"files_discovered": len(bins), "files_scanned": 0, "files_failed": 0, "pdata_failed": 0, "errors": [], "total_exports": 0, "exact_x86_lifted": 0, "forwarders": 0, "data_vtables": 0, "queued_for_rea": 0}
    ledger = []
    mod_names = []
    export_map: dict[tuple[str, str], tuple[str, str]] = {}
    mod_iats: list[tuple[str, list[tuple[int, str]]]] = []
    mod_shims: list[tuple[str, str, str, int]] = []
    seen_mods: set[str] = set()
    processed_files = 0

    def save_progress(current_file: str, state: str, current_export: int | None = None,
                      total_exports: int | None = None, export_name: str | None = None) -> None:
        if progress_path is None:
            return
        payload = {"schema": "native-lift-progress-v1", "target_dir": str(target_dir.resolve()),
                   "files_discovered": len(bins), "files_processed": processed_files,
                   "current_file": current_file, "state": state, "current_export": current_export,
                   "total_exports_in_file": total_exports, "export_name": export_name, "stats": stats}
        progress_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = progress_path.with_suffix(progress_path.suffix + ".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporary, progress_path)

    for bf in bins:
        try:
            res = lift_pe_exports(
                bf, max_exports=eff_exports, with_ctx=True,
                progress_callback=lambda index, total, name: save_progress(
                    str(bf), "lifting_exports", index, total, name
                ),
            )
        except Exception as exc:
            stats["files_failed"] += 1
            stats["errors"].append({"file": str(bf), "stage": "export_parse", "error": f"{type(exc).__name__}: {exc}"})
            processed_files += 1
            save_progress(str(bf), "file_failed")
            continue
        exports = res.get("exports", [])
        stats["files_scanned"] += 1
        if not exports:
            processed_files += 1
            save_progress(str(bf), "no_exports")
            continue

        safe_mod = re.sub(r"[^A-Za-z0-9_]", "_", bf.stem.lower())
        if safe_mod[0].isdigit():
            safe_mod = "n_" + safe_mod
        if safe_mod in seen_mods:
            ext_tag = re.sub(r"[^A-Za-z0-9_]", "", bf.suffix.lower())
            cand_mod = f"{safe_mod}_{ext_tag}" if ext_tag else f"{safe_mod}_{len(seen_mods)}"
            while cand_mod in seen_mods:
                cand_mod = f"{safe_mod}_{len(seen_mods)}"
            safe_mod = cand_mod
        seen_mods.add(safe_mod)
        ib = int(res.get("image_base", "0x180000000"), 16)
        mod_iats.append((safe_mod, res.get("iat_pairs", [])))

        lines = [
            f"//! Auto-lifted native exports from {bf.name}",
            "#![allow(dead_code, non_snake_case, unused_variables, unused_parens, unused_mut, unused_assignments)]",
            "",
            "use crate::native_mem_ctx::NativeMemCtx;",
            *res.get("iat_decls", []),
            *res.get("globals_decls", []),
        ]
        file_counts = {"exact": 0, "fwd": 0, "rea": 0}
        seen_names: set[str] = set()

        for idx_e, e in enumerate(exports):
            stats["total_exports"] += 1
            sname = e["safe_name"]
            if sname in seen_names:
                sname = f"{sname}_{idx_e}"
            seen_names.add(sname)
            if e.get("status") == "cfg_lifted_rust" and e.get("rust_code"):
                stats["exact_x86_lifted"] += 1
                file_counts["exact"] += 1
                code = e["rust_code"].replace("#[no_mangle]\n", "")
                code = re.sub(rf"\bfn\s+{re.escape(e['safe_name'])}(?=\s*[<(])", f"fn {sname}", code, count=1)
                lines.append(code)
                if re.search(rf"\bfn\s+{re.escape(sname)}\s*[<(]", code):
                    export_map[(bf.name.lower(), e["name"])] = (safe_mod, sname)
                    va = ib + int(e["rva"], 16)
                    mod_shims.append((safe_mod, e["safe_name"], sname, va))
            elif e.get("status") == "pe_export_forwarder":
                stats["forwarders"] += 1
                file_counts["fwd"] += 1
                lines.append(f"// forwarder: {e['name']} -> {e.get('forwarder')}")
            elif e.get("status") == "pe_export_data":
                stats["data_vtables"] += 1
                slots = ", ".join(e.get("vtable_slots", [])[:4])
                lines.append(f"// data_or_vtable: {e['name']} slots=[{slots}]")
            else:
                stats["queued_for_rea"] += 1
                file_counts["rea"] += 1
                lines.append(f"// needs_rea_decompile ({e.get('reason')}): {e['name']}")
        if include_pdata > 0:
            try:
                pd = extract_pdata_functions(bf, max_funcs=include_pdata, with_ctx=True)
                existing_g = {int(g.split("G_")[1].split(":")[0], 16) for g in res.get("globals_decls", []) if "G_" in g}
                for g_va in pd.get("globals", []):
                    if g_va not in existing_g:
                        lines.insert(5, f"pub static G_{g_va:X}: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);")
                        existing_g.add(g_va)
                for pf in pd.get("functions", []):
                    p_name = pf["name"]
                    if p_name not in seen_names:
                        seen_names.add(p_name)
                        stats["exact_x86_lifted"] += 1
                        file_counts["exact"] += 1
                        lines.append(f"pub fn {p_name}(ctx: &crate::native_mem_ctx::FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{ {pf['rust_code']} }}")
            except Exception as exc:
                stats["pdata_failed"] += 1
                stats["errors"].append({"file": str(bf), "stage": "pdata_lift", "error": f"{type(exc).__name__}: {exc}"})

        (rs_dir / f"{safe_mod}.rs").write_text("\n".join(lines) + "\n", encoding="utf-8")
        mod_names.append(safe_mod)
        ledger.append({"file": str(bf.relative_to(target_dir)), "exports": len(exports), **file_counts})
        processed_files += 1
        save_progress(str(bf), "processed")

    lib_lines = ["//! Batch-lifted native Rust crate", "#![allow(dead_code, non_snake_case)]", "", "pub mod native_mem_ctx;"]
    for mn in sorted(set(mod_names)):
        lib_lines.append(f"pub mod {mn};")
    lib_rs = rs_dir / "lib.rs"
    lib_rs.write_text("\n".join(lib_lines) + "\n", encoding="utf-8")
    (out_dir / "native_lift_ledger.json").write_text(json.dumps({"stats": stats, "modules": ledger}, indent=2, ensure_ascii=False), encoding="utf-8")
    base = {**stats, "rust_crate_lib": str(lib_rs.resolve()), "ledger": str((out_dir / "native_lift_ledger.json").resolve())}

    # Append _shim_<fn> helpers per module
    per_mod_shims: dict[str, list[str]] = {}
    emitted_shims: set[tuple[str, str]] = set()
    for smod, orig_sn, uniq_sn, _va in mod_shims:
        if (smod, uniq_sn) in emitted_shims:
            continue
        emitted_shims.add((smod, uniq_sn))
        per_mod_shims.setdefault(smod, []).append(
            f"pub fn _shim_{uniq_sn}(ctx: &crate::native_mem_ctx::FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{ {uniq_sn}(ctx, a0, a1, a2, a3) }}"
        )
    for smod, shims in per_mod_shims.items():
        mod_rs = rs_dir / f"{smod}.rs"
        if mod_rs.exists():
            mod_rs.write_text(mod_rs.read_text(encoding="utf-8") + "\n" + "\n".join(shims) + "\n", encoding="utf-8")

    # Wire cross-DLL symbiotic bindings + external IAT fallbacks
    wire_lines = []
    cross_links = 0
    for smod, iats in mod_iats:
        ext_rows = ", ".join(f'({hex(va)}i64, "{sym.replace(chr(34), "")}")' for va, sym in iats[:256])
        if ext_rows:
            wire_lines.append(f"    ctx.bind_iat_symbols(&[{ext_rows}]);")
            wire_lines.append(f"    #[cfg(windows)] ctx.bind_iat_dynamic(&[{ext_rows}]);")
        for va, sym in iats:
            if "!" in sym:
                dll_n, fn_n = sym.split("!", 1)
                tgt = export_map.get((dll_n.lower(), fn_n))
                if tgt:
                    t_mod, t_fn = tgt
                    wire_lines.append(f"    ctx.register_vfn({hex(va)}i64, crate::{t_mod}::_shim_{t_fn});")
                    cross_links += 1
    for smod, _orig_sn, uniq_sn, va in mod_shims:
        wire_lines.append(f"    ctx.register_vfn({hex(va)}i64, crate::{smod}::_shim_{uniq_sn});")

    (rs_dir / "workspace_runtime.rs").write_text(
        "#![allow(dead_code, unused_variables)]\n\n"
        "pub fn init_symbiotic_workspace(ctx: &mut crate::native_mem_ctx::FlatMemCtx) {\n"
        + "\n".join(wire_lines)
        + "\n}\n",
        encoding="utf-8",
    )
    lib_rs = rs_dir / "lib.rs"
    lib_rs.write_text(lib_rs.read_text(encoding="utf-8") + "pub mod workspace_runtime;\n", encoding="utf-8")
    (out_dir / "Cargo.toml").write_text(
        '[package]\nname = "symbiotic_lifted_workspace"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\npath = "rust_native/lib.rs"\ncrate-type = ["rlib", "cdylib"]\n\n'
        '[lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\nrust_2018_idioms = { level = "warn", priority = -1 }\n\n'
        '[lints.clippy]\nunwrap_used = "warn"\nundocumented_unsafe_blocks = "warn"\nwildcard_imports = "warn"\ndbg_macro = "warn"\ntodo = "warn"\n',
        encoding="utf-8",
    )
    if len(mod_shims) <= 40 or len(per_mod_shims) <= 40:
        cp = subprocess.run(["rustc", "--crate-type", "lib", "--crate-name", "symbiotic_lifted_workspace", str(lib_rs), "-o", str(out_dir / "libsymbiotic_lifted_workspace.rlib")], capture_output=True, text=True)
        return {
            **base,
            "workspace_cargo_toml": str((out_dir / "Cargo.toml").resolve()),
            "cross_dll_symbiotic_links": cross_links,
            "workspace_rustc_compiled": cp.returncode == 0,
            "rustc_stderr": cp.stderr[-600:] if cp.returncode != 0 else "",
        }

    # Chunked parallel compilation for large multi-hundred-DLL workspaces (>40 modules)
    chunks_dir = out_dir / "chunks"
    chunks_dir.mkdir(parents=True, exist_ok=True)
    ctx_rlib = chunks_dir / "libnative_mem_ctx.rlib"
    subprocess.run(
        ["rustc", "--crate-type", "lib", "--crate-name", "native_mem_ctx", str(rs_dir / "native_mem_ctx.rs"), "-o", str(ctx_rlib)],
        check=True,
        capture_output=True,
        text=True,
    )
    all_mods = sorted({m for m, _, _, _ in mod_shims} | {m for m, _ in mod_iats if (rs_dir / f"{m}.rs").exists()})
    chunk_size = 8
    mod_to_chunk: dict[str, str] = {}
    chunk_jobs: list[tuple[str, Path, Path]] = []
    for ci in range(0, len(all_mods), chunk_size):
        cname = f"ws_chunk_{ci // chunk_size}"
        c_mods = all_mods[ci:ci + chunk_size]
        for m in c_mods:
            mod_to_chunk[m] = cname
            mp = rs_dir / f"{m}.rs"
            txt = mp.read_text(encoding="utf-8").replace("crate::native_mem_ctx", "native_mem_ctx")
            mp.write_text(txt, encoding="utf-8")
        c_lib = chunks_dir / f"{cname}.rs"
        c_lib.write_text(
            "#![allow(dead_code, non_snake_case)]\nextern crate native_mem_ctx;\n"
            + "\n".join(f'#[path = "{(rs_dir / (m + ".rs")).as_posix()}"] pub mod {m};' for m in c_mods)
            + "\n",
            encoding="utf-8",
        )
        chunk_jobs.append((cname, c_lib, chunks_dir / f"lib{cname}.rlib"))

    def _build_chunk(job: tuple[str, Path, Path]) -> tuple[str, bool, str]:
        cname, c_lib, c_rlib = job
        if c_rlib.exists() and c_rlib.stat().st_size > 0:
            return cname, True, ""
        cp_c = subprocess.run(
            ["rustc", "-C", "debuginfo=0", "--crate-type", "lib", "--crate-name", cname, "--extern", f"native_mem_ctx={ctx_rlib}", str(c_lib), "-o", str(c_rlib)],
            capture_output=True,
            text=True,
        )
        return cname, cp_c.returncode == 0, (cp_c.stderr[-300:] if cp_c.returncode != 0 else "")

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        chunk_results = list(pool.map(_build_chunk, chunk_jobs))
    failed_chunks = [r for r in chunk_results if not r[1]]

    # Rewrite workspace_runtime to link chunk crates cleanly
    rt_txt = (rs_dir / "workspace_runtime.rs").read_text(encoding="utf-8").replace("crate::native_mem_ctx", "native_mem_ctx")
    for m, cname in mod_to_chunk.items():
        rt_txt = rt_txt.replace(f"crate::{m}::", f"{cname}::{m}::")
    rt_entry = chunks_dir / "ws_runtime_entry.rs"
    extern_decls = "\n".join(f"extern crate {cname};" for cname, _, _ in chunk_jobs)
    rt_entry.write_text(
        f"#![allow(dead_code, unused_variables)]\npub extern crate native_mem_ctx;\n{extern_decls}\n"
        + rt_txt.replace("#![allow(dead_code, unused_variables)]\n\n", ""),
        encoding="utf-8",
    )
    extern_flags = ["--extern", f"native_mem_ctx={ctx_rlib}"]
    for cname, _, c_rlib in chunk_jobs:
        if c_rlib.exists():
            extern_flags.extend(["--extern", f"{cname}={c_rlib}"])
    cp_rt = subprocess.run(
        ["rustc", "--crate-type", "lib", "--crate-name", "symbiotic_lifted_workspace", *extern_flags, str(rt_entry), "-o", str(out_dir / "libsymbiotic_lifted_workspace.rlib")],
        capture_output=True,
        text=True,
    )
    app_exe_ok = False
    app_exe = out_dir / "symbiotic_app.exe"
    if emit_exe and len(failed_chunks) == 0 and cp_rt.returncode == 0:
        app_rs = out_dir / "symbiotic_app.rs"
        app_rs.write_text(
            'extern crate symbiotic_lifted_workspace;\n'
            'use symbiotic_lifted_workspace::native_mem_ctx::FlatMemCtx;\n'
            'use symbiotic_lifted_workspace::init_symbiotic_workspace;\n'
            'fn main() {\n'
            '    let mut ctx = FlatMemCtx::new();\n'
            '    init_symbiotic_workspace(&mut ctx);\n'
            f'    println!("SYMBIOTIC_APP_OK cross_links={cross_links} modules={len(mod_names)}");\n'
            '}\n',
            encoding="utf-8",
        )
        cp_app = subprocess.run(
            ["rustc", str(app_rs), "--extern", f"symbiotic_lifted_workspace={out_dir / 'libsymbiotic_lifted_workspace.rlib'}", "-L", str(chunks_dir), "-o", str(app_exe)],
            capture_output=True, text=True,
        )
        app_exe_ok = (cp_app.returncode == 0 and app_exe.is_file())
    return {
        **base,
        "workspace_cargo_toml": str((out_dir / "Cargo.toml").resolve()),
        "cross_dll_symbiotic_links": cross_links,
        "chunked_parallel_build": True,
        "chunks_total": len(chunk_jobs),
        "chunks_compiled": len(chunk_jobs) - len(failed_chunks),
        "workspace_rustc_compiled": (len(failed_chunks) == 0 and cp_rt.returncode == 0),
        "symbiotic_app_exe": str(app_exe) if app_exe_ok else None,
        "rustc_stderr": (failed_chunks[0][2] if failed_chunks else (cp_rt.stderr[-600:] if cp_rt.returncode != 0 else "")),
    }


def run_self_test(work_dir: Path) -> dict:
    """Build two real interdependent DLLs (provider + consumer importing provider!fn_prov_calc),
    transpile both into one symbiotic workspace, and verify cross-DLL pure-Rust call."""
    app_dir = work_dir / "app"
    out_dir = work_dir / "out"
    app_dir.mkdir(parents=True, exist_ok=True)

    prov_rs = work_dir / "prov.rs"
    prov_dll = app_dir / "mod_prov.dll"
    prov_rs.write_text('#[no_mangle] pub extern "C" fn fn_prov_calc(a: i64, b: i64) -> i64 { a.wrapping_mul(7).wrapping_add(b) }\n', encoding="utf-8")
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(prov_rs), "-o", str(prov_dll)], check=True)

    cons_rs = work_dir / "cons.rs"
    cons_dll = app_dir / "mod_cons.dll"
    cons_rs.write_text(
        '#[link(name = "mod_prov.dll")]\nextern "C" { fn fn_prov_calc(a: i64, b: i64) -> i64; }\n'
        '#[no_mangle] pub extern "C" fn fn_cons_entry(x: i64) -> i64 { unsafe { fn_prov_calc(x, 11) }.wrapping_add(5) }\n',
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", "-L", str(app_dir), str(cons_rs), "-o", str(cons_dll)], check=True)

    progress_file = work_dir / "native-progress.json"
    ws = emit_symbiotic_workspace(app_dir, out_dir, max_files=10, progress_path=progress_file)
    if not ws["workspace_rustc_compiled"] or ws["cross_dll_symbiotic_links"] < 1:
        raise AssertionError(f"Symbiotic workspace self-test failed: {ws}")
    progress = json.loads(progress_file.read_text(encoding="utf-8"))
    if progress.get("files_processed") != 2 or progress.get("state") != "processed":
        raise AssertionError(f"Native lift progress checkpoint failed: {progress}")

    runner_rs = work_dir / "ws_runner.rs"
    runner_exe = work_dir / "ws_runner.exe"
    runner_rs.write_text(
        'extern crate symbiotic_lifted_workspace;\n'
        'use symbiotic_lifted_workspace::native_mem_ctx::FlatMemCtx;\n'
        'use symbiotic_lifted_workspace::workspace_runtime::init_symbiotic_workspace;\n'
        'use symbiotic_lifted_workspace::mod_cons::fn_cons_entry;\n'
        'fn main() {\n'
        '    let mut ctx = FlatMemCtx::new();\n'
        '    init_symbiotic_workspace(&mut ctx);\n'
        '    assert_eq!(fn_cons_entry(&ctx, 10, 0, 0, 0), 86);\n'
        '    println!("SYMBIOTIC_WS_OK");\n'
        '}\n',
        encoding="utf-8",
    )
    subprocess.run(
        ["rustc", str(runner_rs), "--extern", f"symbiotic_lifted_workspace={out_dir / 'libsymbiotic_lifted_workspace.rlib'}", "-o", str(runner_exe)],
        check=True,
    )
    cp_run = subprocess.run([str(runner_exe)], capture_output=True, text=True, check=True)
    if "SYMBIOTIC_WS_OK" not in cp_run.stdout:
        raise AssertionError(f"Symbiotic runner failed: {cp_run.stdout}")
    bad_dir = work_dir / "bad_pe"
    bad_dir.mkdir()
    (bad_dir / "broken.dll").write_bytes(b"not a PE")
    bad_report = batch_lift_dir(bad_dir, work_dir / "bad_out", max_files=10)
    if bad_report["files_discovered"] != 1 or bad_report["files_failed"] != 1 or not bad_report["errors"]:
        raise AssertionError(f"Malformed PE failure was not recorded: {bad_report}")
    return {"self_test": "PASSED", **ws, "progress_checkpoint": progress, "malformed_input_audit": {"discovered": bad_report["files_discovered"], "failed": bad_report["files_failed"], "error_stage": bad_report["errors"][0]["stage"]}}


def main():
    p = argparse.ArgumentParser(description="Batch Native PE Function Lifter & Symbiotic Workspace Builder")
    p.add_argument("--dir")
    p.add_argument("--out")
    p.add_argument("--max", type=int, default=100)
    p.add_argument("--max-exports", type=int, default=100, help="Max exports per PE (0 = unlimited)")
    p.add_argument("--emit-exe", action="store_true", help="Also compile runnable symbiotic_app.exe")
    p.add_argument("--include-pdata", type=int, default=0, help="Also lift up to N unexported .pdata RUNTIME_FUNCTIONs per PE")
    p.add_argument("--with-ctx", action="store_true", help="Enable NativeMemCtx COM/struct/loop lifting across all DLLs")
    p.add_argument("--emit-workspace", action="store_true", help="Link interdependent DLLs into one symbiotic Rust workspace")
    p.add_argument("--progress-json", help="Atomically update per-file progress JSON during workspace emission")
    p.add_argument("--self-test", action="store_true", help="Verify cross-DLL symbiotic workspace lifting")
    args = p.parse_args()
    if args.self_test:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return
    if not (args.dir and args.out):
        p.error("--dir and --out are required unless --self-test is passed")
    if args.emit_workspace:
        print(json.dumps(emit_symbiotic_workspace(Path(args.dir), Path(args.out), args.max, max_exports=args.max_exports, emit_exe=args.emit_exe, include_pdata=args.include_pdata, progress_path=Path(args.progress_json) if args.progress_json else None), indent=2, ensure_ascii=False))
    else:
        print(json.dumps(batch_lift_dir(Path(args.dir), Path(args.out), args.max, with_ctx=args.with_ctx), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
