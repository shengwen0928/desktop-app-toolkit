"""MSVC C++ RTTI Class & Rust Trait Reconstructor (`cpp_rtti_reconstructor.py`).

Scans any Windows PE32+ binary for MSVC RTTI TypeDescriptors (`.?AV...@@`, `.?AU...@@`)
and mangled C++ export tables (`??0`, `??1`, `??_7`, `?Method@Class@@...`), reconstructing
a structured class-to-methods map and generating an idiomatic, compilable Safe Rust
`pub trait <Class>Vtable` + `pub struct <Class>` module.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

import pefile


RTTI_TYPE_RE = re.compile(rb"\.\?A[VU]([A-Za-z0-9_@?$<>]+)@@")
MSVC_CTOR_RE = re.compile(r"^\?\?([01])([A-Za-z0-9_]+)@@")
MSVC_VFT_RE = re.compile(r"^\?\?_7([A-Za-z0-9_]+)@@")
MSVC_METHOD_RE = re.compile(r"^\?([A-Za-z0-9_]+)@([A-Za-z0-9_]+)@@")


def _safe_rust_ident(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not s or s[0].isdigit():
        s = "C_" + s
    if s in {"type", "match", "loop", "fn", "mod", "pub", "struct", "trait", "impl", "ref", "in", "as", "self", "Self"}:
        s += "_"
    return s


def recover_cpp_rtti(pe_path: Path, max_classes: int = 80) -> dict:
    raw = pe_path.read_bytes()
    rtti_classes: dict[str, dict] = {}

    for m in RTTI_TYPE_RE.finditer(raw):
        parts = [p for p in m.group(1).decode("ascii", errors="ignore").split("@") if p]
        if not parts:
            continue
        cls_name = "::".join(reversed(parts))
        leaf = parts[0]
        entry = rtti_classes.setdefault(leaf, {
            "full_name": cls_name,
            "has_rtti": True,
            "has_vftable": False,
            "constructors": 0,
            "destructors": 0,
            "methods": [],
        })
        entry["has_rtti"] = True

    try:
        pe = pefile.PE(data=raw, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if not exp.name:
                    continue
                nm = exp.name.decode("ascii", errors="ignore")
                m_v = MSVC_VFT_RE.match(nm)
                if m_v:
                    c = rtti_classes.setdefault(m_v.group(1), {"full_name": m_v.group(1), "has_rtti": False, "has_vftable": True, "constructors": 0, "destructors": 0, "methods": []})
                    c["has_vftable"] = True
                    continue
                m_c = MSVC_CTOR_RE.match(nm)
                if m_c:
                    c = rtti_classes.setdefault(m_c.group(2), {"full_name": m_c.group(2), "has_rtti": False, "has_vftable": False, "constructors": 0, "destructors": 0, "methods": []})
                    if m_c.group(1) == "0":
                        c["constructors"] += 1
                    else:
                        c["destructors"] += 1
                    continue
                m_m = MSVC_METHOD_RE.match(nm)
                if m_m:
                    meth, cls = m_m.group(1), m_m.group(2)
                    c = rtti_classes.setdefault(cls, {"full_name": cls, "has_rtti": False, "has_vftable": False, "constructors": 0, "destructors": 0, "methods": []})
                    if meth not in c["methods"]:
                        c["methods"].append(meth)
        pe.close()
    except Exception:
        pass

    ordered = sorted(
        rtti_classes.items(),
        key=lambda kv: (-(len(kv[1]["methods"]) + (5 if kv[1]["has_vftable"] else 0) + kv[1]["constructors"]), kv[0]),
    )[:max_classes]

    return {
        "pe": str(pe_path),
        "total_classes_recovered": len(rtti_classes),
        "vftable_classes_count": sum(1 for _, v in rtti_classes.items() if v["has_vftable"]),
        "classes": {k: v for k, v in ordered},
    }


def emit_rust_rtti_traits(rtti_report: dict) -> str:
    blocks = [
        "//! Auto-reconstructed C++ RTTI Classes & Vtable Traits",
        "#![allow(dead_code, non_snake_case, non_camel_case_types)]",
        "",
    ]
    seen_structs: set[str] = set()
    for leaf, info in rtti_report.get("classes", {}).items():
        sname = _safe_rust_ident(leaf)
        if sname in seen_structs:
            continue
        seen_structs.add(sname)
        methods = info.get("methods", [])[:20]
        seen_m: set[str] = set()
        m_lines = []
        for m in methods:
            mn = _safe_rust_ident(m)
            if mn in seen_m:
                continue
            seen_m.add(mn)
            m_lines.append(f"    /// Reconstructed method `{info['full_name']}::{m}`\n    fn {mn}(&mut self, a1: i64, a2: i64, a3: i64) -> i64;")
        blocks.append(
            f"/// Reconstructed C++ class `{info['full_name']}` (rtti={info['has_rtti']}, vftable={info['has_vftable']}).\n"
            f"#[derive(Debug, Default, Clone)]\n"
            f"pub struct {sname} {{\n    pub vtbl_ptr: i64,\n    pub fields: [i64; 8],\n}}\n\n"
            f"pub trait {sname}Vtable {{\n"
            + ("\n".join(m_lines) if m_lines else "    fn vcall_slot0(&mut self) -> i64 { 0 }")
            + "\n}\n"
        )
    return "\n".join(blocks) + "\n"


def recover_repr_c_struct_from_accesses(struct_name: str, src_or_accesses: str | list[tuple[int, int]]) -> str:
    """Reconstruct a `#[repr(C)]` Rust struct with exact padding gaps from C/ASM memory access patterns
    (fused from `P4nda0s/reverse-skills` rev-struct)."""
    if isinstance(src_or_accesses, str):
        width_map = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8}
        accesses: list[tuple[int, int]] = []
        for m in re.finditer(r"\*\(_?(BYTE|WORD|DWORD|QWORD)\s*\*\)\s*\([^+]+\+\s*(0x[0-9a-fA-F]+|\d+)\)", src_or_accesses):
            off = int(m.group(2), 0)
            accesses.append((off, width_map[m.group(1)]))
        for m in re.finditer(r"\[(?:r[a-z0-9]+|e[a-z0-9]+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]", src_or_accesses):
            off = int(m.group(1), 0)
            accesses.append((off, 8))
    else:
        accesses = list(src_or_accesses)

    layout: dict[int, int] = {}
    for off, sz in accesses:
        if off >= 0 and sz in (1, 2, 4, 8):
            layout[off] = max(layout.get(off, 0), sz)

    rust_ty = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}
    fields: list[str] = []
    cursor = 0
    for off in sorted(layout):
        if off < cursor:
            continue
        if off > cursor:
            fields.append(f"    pub _pad_{cursor:#x}: [u8; {off - cursor}],")
        sz = layout[off]
        fields.append(f"    pub f_{off:#x}: {rust_ty[sz]},")
        cursor = off + sz
    if not fields:
        fields.append("    pub _opaque: [u8; 8],")
    safe_name = re.sub(r"[^A-Za-z0-9_]", "_", struct_name)
    return "#[repr(C)]\n#[derive(Debug, Clone, Copy)]\npub struct " + safe_name + " {\n" + "\n".join(fields) + "\n}\n"


def run_self_test(work_dir: Path) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    probe_rs = work_dir / "rtti_probe.rs"
    probe_dll = work_dir / "rtti_probe.dll"
    # Embed synthetic MSVC RTTI markers + mangled C++ export names in a real compiled PE
    probe_rs.write_text(
        """
#[no_mangle]
pub static RTTI_DEMO: &[u8] = b".?AVVectorEngine@@\\0.?AURenderNode@Scene@@\\0";
#[export_name = "??0VectorEngine@@QEAA@XZ"]
pub extern "C" fn ctor_vec() -> i64 { 1 }
#[export_name = "??_7VectorEngine@@6B@"]
pub static VFT_VEC: [i64; 2] = [0x1000, 0x2000];
#[export_name = "?ComputeNorm@VectorEngine@@QEAAHNN@Z"]
pub extern "C" fn compute_norm(a: i64) -> i64 { a }
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", str(probe_rs), "-o", str(probe_dll)], check=True)
    rep = recover_cpp_rtti(probe_dll, max_classes=20)
    if "VectorEngine" not in rep["classes"] or not rep["classes"]["VectorEngine"]["has_vftable"] or "ComputeNorm" not in rep["classes"]["VectorEngine"]["methods"]:
        raise AssertionError(f"RTTI recovery failed: {rep}")
    rs_out = work_dir / "rtti_traits.rs"
    struct_src = recover_repr_c_struct_from_accesses(
        "RecoveredNode",
        "*(_DWORD *)(a1 + 0x0); *(_QWORD *)(a1 + 0x8); *(_BYTE *)(a1 + 0x10);",
    )
    rs_out.write_text(emit_rust_rtti_traits(rep) + "\n" + struct_src, encoding="utf-8")
    subprocess.run(["rustc", "--crate-type", "lib", str(rs_out), "-o", str(work_dir / "rtti_traits.rlib")], check=True)
    return {"self_test": "PASSED", "rustc_compiled": True, "rev_struct_recovered": True, **rep}


def main() -> None:
    p = argparse.ArgumentParser(description="MSVC C++ RTTI Class & Rust Trait Reconstructor")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--pe", type=Path, help="Target PE32+ DLL/EXE")
    p.add_argument("--out", type=Path, help="Optional output Rust file for reconstructed traits")
    p.add_argument("--max", type=int, default=80)
    args = p.parse_args()

    if args.self_test:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return
    if not args.pe:
        p.error("--pe is required unless --self-test is passed")
    rep = recover_cpp_rtti(args.pe, max_classes=args.max)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(emit_rust_rtti_traits(rep), encoding="utf-8")
    print(json.dumps({k: v for k, v in rep.items() if k != "classes"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
