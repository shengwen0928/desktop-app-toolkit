#!/usr/bin/env python3
"""Generic Subsystem Behavior & Algorithm Slice Lifter (`algo-behavior-lifter`).

Slices any unpacked desktop/CAD application's native Ghidra + managed `.NET` IR
corpus into clean functional subsystem specifications (2D geometry, 3D solids &
rendering, dynamic blocks, annotations/tables, plotting, file I/O, scripting,
UI/ribbon) so pure-Rust implementations can lift behavior systematically without
blindly translating unsafe C++ memory layouts.

Outputs:
  1. Structured Subsystem Behavior Slice JSON (`algo_behavior_specs.json`).
  2. Optional `#![forbid(unsafe_code)]`, clippy-clean Rust specification module
     (`subsystem_specs.rs`) with typed domain enums and lookup APIs.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .cad_assets_to_rust import rust_str, sha256_bytes


DEFAULT_DOMAIN_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("Geometry2D", ("acge", "geom", "spline", "ellipse", "curve", "offset", "hatch", "region", "trim", "fillet")),
    ("Modeling3DSolids", ("acis", "solid", "surface", "mesh", "subd", "section", "parasolid", "pskernel", "brep", "3d", "loft", "sweep", "revolve")),
    ("DynamicBlocks", ("dynblk", "block", "bedit", "xref", "refedit", "attrib", "battman", "constraint", "param")),
    ("AnnotationTextTable", ("dim", "mtext", "text", "table", "mleader", "leader", "tolerance", "field", "anno", "spell", "libspel")),
    ("PlottingPia", ("plot", "pia", "pc3", "ctb", "stb", "publish", "pdf", "print", "page", "stamp")),
    ("FileIoExchange", ("acdb", "dwg", "dxf", "dgn", "dwf", "svg", "shx", "step", "iges", "jt", "sketchup", "inventor", "import", "export")),
    ("ScriptingLisp", ("lisp", "vlisp", "vlx", "fas", "fsl", "atlst", "vba", "script", "macro", "actrec")),
    ("RenderingShaders", ("ogs", "gs", "shader", "hlsl", "glsl", "fxo", "material", "light", "visual", "render", "directx", "d3d", "metal", "vulkan")),
    ("UiRibbonDialogs", ("adui", "acui", "cuix", "ribbon", "dialog", "palette", "wpf", "baml", "qt6", "menu", "toolbar", "viewcube", "navbar")),
]


def classify_domain(name: str) -> str:
    low = name.lower()
    for domain, keywords in DEFAULT_DOMAIN_RULES:
        if any(kw in low for kw in keywords):
            return domain
    return "CorePlatform"


_NATIVE_REC_RE = re.compile(
    r'NativeBinaryIr\s*\{[^}]*path:\s*"([^"]+)"[^}]*source_sha256:\s*"([^"]*)"[^}]*functions_total:\s*(\d+)[^}]*c_decompiled:\s*(\d+)[^}]*fallback_asm:\s*(\d+)'
)
_MANAGED_REC_RE = re.compile(
    r'ManagedAssemblySummary\s*\{\s*assembly:\s*"([^"]+)"[^}]*cs_files:\s*(\d+)[^}]*type_count:\s*(\d+)[^}]*method_count:\s*(\d+)'
)


def lift_from_code_ir(code_ir_src_dir: Path) -> dict[str, Any]:
    """Parse generated `native_ir.rs` and `managed_ir.rs` into domain-grouped subsystem slices."""
    native_by_domain: dict[str, list[dict[str, Any]]] = {}
    managed_by_domain: dict[str, list[dict[str, Any]]] = {}

    native_rs = code_ir_src_dir / "native_ir.rs"
    if native_rs.is_file():
        text = native_rs.read_text(encoding="utf-8", errors="replace")
        for m in _NATIVE_REC_RE.finditer(text):
            bname = m.group(1)
            dom = classify_domain(bname)
            native_by_domain.setdefault(dom, []).append({
                "binary_name": bname,
                "sha256": m.group(2),
                "functions_total": int(m.group(3)),
                "c_decompiled": int(m.group(4)),
                "fallback_asm": int(m.group(5)),
            })

    managed_rs = code_ir_src_dir / "managed_ir.rs"
    if managed_rs.is_file():
        text = managed_rs.read_text(encoding="utf-8", errors="replace")
        for m in _MANAGED_REC_RE.finditer(text):
            aname = m.group(1)
            dom = classify_domain(aname)
            managed_by_domain.setdefault(dom, []).append({
                "assembly_name": aname,
                "cs_files": int(m.group(2)),
                "type_count": int(m.group(3)),
                "method_count": int(m.group(4)),
            })

    all_domains = [d for d, _ in DEFAULT_DOMAIN_RULES] + ["CorePlatform"]
    slices: list[dict[str, Any]] = []
    for dom in all_domains:
        nats = sorted(native_by_domain.get(dom, []), key=lambda x: -x["functions_total"])
        mngs = sorted(managed_by_domain.get(dom, []), key=lambda x: -x["method_count"])
        slices.append({
            "domain": dom,
            "native_binary_count": len(nats),
            "native_functions_total": sum(x["functions_total"] for x in nats),
            "managed_assembly_count": len(mngs),
            "managed_types_total": sum(x["type_count"] for x in mngs),
            "managed_methods_total": sum(x["method_count"] for x in mngs),
            "top_native_binaries": [x["binary_name"] for x in nats[:12]],
            "top_managed_assemblies": [x["assembly_name"] for x in mngs[:12]],
        })

    return {
        "schema": "toolkit-algo-behavior-lifter-v1",
        "code_ir_src_dir": str(code_ir_src_dir),
        "summary": {
            "domain_count": len(slices),
            "total_native_binaries": sum(s["native_binary_count"] for s in slices),
            "total_native_functions": sum(s["native_functions_total"] for s in slices),
            "total_managed_assemblies": sum(s["managed_assembly_count"] for s in slices),
            "total_managed_methods": sum(s["managed_methods_total"] for s in slices),
        },
        "slices": slices,
    }


def emit_subsystem_specs_rs(report: dict[str, Any], out_rs: Path) -> dict[str, Any]:
    lines = [
        "//! Auto-generated Subsystem Behavior & Algorithm Slice Specification.",
        "//! Generated by `desktop-app-toolkit` (`algo_behavior_lifter.py`).",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum SubsystemDomain {",
    ]
    for s in report["slices"]:
        lines.append(f"    {s['domain']},")
    lines += [
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct SubsystemSliceSpec {",
        "    pub domain: SubsystemDomain,",
        "    pub native_binary_count: u32,",
        "    pub native_functions_total: u64,",
        "    pub managed_assembly_count: u32,",
        "    pub managed_types_total: u32,",
        "    pub managed_methods_total: u32,",
        "    pub top_native_binaries: &'static [&'static str],",
        "    pub top_managed_assemblies: &'static [&'static str],",
        "}",
        "",
    ]

    for idx, s in enumerate(report["slices"]):
        nats = ", ".join(rust_str(b) for b in s["top_native_binaries"])
        mngs = ", ".join(rust_str(a) for a in s["top_managed_assemblies"])
        lines.append(f"const TOP_NAT_{idx}: &[&str] = &[{nats}];")
        lines.append(f"const TOP_MNG_{idx}: &[&str] = &[{mngs}];")

    lines += ["", "pub const SUBSYSTEM_SLICES: &[SubsystemSliceSpec] = &["]
    for idx, s in enumerate(report["slices"]):
        lines.append(
            f"    SubsystemSliceSpec {{ domain: SubsystemDomain::{s['domain']}, "
            f"native_binary_count: {s['native_binary_count']}, "
            f"native_functions_total: {s['native_functions_total']}, "
            f"managed_assembly_count: {s['managed_assembly_count']}, "
            f"managed_types_total: {s['managed_types_total']}, "
            f"managed_methods_total: {s['managed_methods_total']}, "
            f"top_native_binaries: TOP_NAT_{idx}, "
            f"top_managed_assemblies: TOP_MNG_{idx} }},"
        )
    lines += [
        "];",
        "",
        "#[must_use]",
        "pub fn find_subsystem_slice(domain: SubsystemDomain) -> Option<&'static SubsystemSliceSpec> {",
        "    SUBSYSTEM_SLICES.iter().find(|s| s.domain == domain)",
        "}",
        "",
    ]

    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "slice_count": len(report["slices"]),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code-ir-src-dir", type=Path, required=True, help="Directory containing generated native_ir.rs & managed_ir.rs")
    parser.add_argument("--output-report", type=Path, required=True)
    parser.add_argument("--emit-rust", type=Path, default=None)
    args = parser.parse_args()

    rep = lift_from_code_ir(args.code_ir_src_dir.resolve(strict=True))
    if args.emit_rust is not None:
        rep["rust_emission"] = emit_subsystem_specs_rs(rep, args.emit_rust.resolve())
    args.output_report.parent.mkdir(parents=True, exist_ok=True)
    args.output_report.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(rep["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
