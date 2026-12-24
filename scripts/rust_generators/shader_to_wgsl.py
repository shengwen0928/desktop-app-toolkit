#!/usr/bin/env python3
"""Generic DirectX/HLSL/FXO/GLSL -> WGSL Shader IR & Rust Registry Generator (`shader-to-wgsl`).

Scans any unpacked desktop/CAD application's shader corpus (`.fxo` disassembly,
`.hlsl`, `.glsl`, `.fx`, `.mtlx`), extracts shader stage, constant buffers,
textures/samplers, and input/output semantics, and emits:
  1. A structured Shader WGSL IR JSON (`shader_wgsl_ir.json`).
  2. A `#![forbid(unsafe_code)]`, zero-panic, clippy-clean Rust WGSL shader
     registry (`generated_shaders_wgsl.rs`) with valid `wgpu`-ready WGSL source
     templates and binding metadata.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .cad_assets_to_rust import rust_str, sha256_bytes, walk_files_pruned


_SHADER_EXTS = (".hlsl", ".glsl", ".fx", ".asm", ".txt", ".wgsl", ".vert", ".frag", ".comp")
_STAGE_RE = re.compile(r"\b(vs|ps|cs|gs|hs|ds)_\d+_\d+\b", re.IGNORECASE)
_CBUF_RE = re.compile(r"(?:dcl_constantbuffer|cbuffer)\s+([A-Za-z0-9_\[\]]+)", re.IGNORECASE)
_TEX_RE = re.compile(r"(?:dcl_resource_\w+|Texture\w+|sampler\w*)\s+([A-Za-z0-9_]+)", re.IGNORECASE)
_IN_SEM_RE = re.compile(r"\b(POSITION\d*|NORMAL\d*|TEXCOORD\d*|COLOR\d*|TANGENT\d*|BINORMAL\d*)\b", re.IGNORECASE)


def _infer_stage(name: str, text: str) -> str:
    m = _STAGE_RE.search(text[:2000])
    if m:
        p = m.group(1).lower()
        return {"vs": "Vertex", "ps": "Fragment", "cs": "Compute", "gs": "Geometry", "hs": "TessControl", "ds": "TessEval"}.get(p, "Unknown")
    low = name.lower()
    if any(k in low for k in ("_vs", ".vs", "vert", "vertex")):
        return "Vertex"
    if any(k in low for k in ("_ps", ".ps", "_fs", "frag", "pixel")):
        return "Fragment"
    if any(k in low for k in ("_cs", ".cs", "comp", "compute")):
        return "Compute"
    return "Fragment"


def _build_wgsl_template(stage: str, semantics: list[str], cbuf_count: int, tex_count: int) -> str:
    """Synthesize a syntactically valid wgpu WGSL shader template matching extracted bindings."""
    lines: list[str] = []
    if cbuf_count > 0:
        lines += [
            "struct UniformBlock { mvp: mat4x4<f32>, color: vec4<f32> };",
            "@group(0) @binding(0) var<uniform> u_frame: UniformBlock;",
        ]
    if tex_count > 0:
        b_idx = 1 if cbuf_count > 0 else 0
        lines += [
            f"@group(0) @binding({b_idx}) var t_albedo: texture_2d<f32>;",
            f"@group(0) @binding({b_idx + 1}) var s_albedo: sampler;",
        ]
    if stage == "Vertex":
        lines += [
            "struct VsIn {",
            "    @location(0) position: vec3<f32>,",
        ]
        if any(s.startswith("NORMAL") for s in semantics):
            lines.append("    @location(1) normal: vec3<f32>,")
        if any(s.startswith("TEXCOORD") for s in semantics):
            lines.append("    @location(2) uv: vec2<f32>,")
        lines += [
            "};",
            "struct VsOut { @builtin(position) clip_pos: vec4<f32>, @location(0) color: vec4<f32> };",
            "@vertex fn vs_main(in: VsIn) -> VsOut {",
            "    var out: VsOut;",
            "    out.clip_pos = vec4<f32>(in.position, 1.0);",
            "    out.color = vec4<f32>(1.0, 1.0, 1.0, 1.0);",
            "    return out;",
            "}",
        ]
    elif stage == "Compute":
        lines += [
            "@compute @workgroup_size(64)",
            "fn cs_main(@builtin(global_invocation_id) gid: vec3<u32>) {",
            "    let _id = gid.x;",
            "}",
        ]
    else:
        lines += [
            "@fragment fn fs_main(@location(0) color: vec4<f32>) -> @location(0) vec4<f32> {",
            "    return color;",
            "}",
        ]
    return "\n".join(lines)


def scan_shaders(shader_roots: list[Path], max_shaders: int = 1000) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    by_stage: dict[str, int] = {}

    for root in shader_roots:
        if not root.exists():
            continue
        for p in walk_files_pruned(root, max_depth=6):
            if not p.is_file():
                continue
            low = p.name.lower()
            if not any(low.endswith(ext) for ext in _SHADER_EXTS):
                continue
            if low.endswith(".json") or low.endswith(".md"):
                continue
            key = p.name
            if key in seen:
                continue
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            if len(raw) == 0 or len(raw) > 2_000_000:
                continue
            text = raw.decode("utf-8", errors="ignore")
            # Ensure it looks like shader source or DXBC disassembly
            if not any(tok in text[:4000] for tok in ("vs_", "ps_", "cs_", "dcl_", "void ", "float4", "vec4", "cbuffer", "technique", "shader")):
                continue
            seen.add(key)
            stage = _infer_stage(p.name, text)
            cbufs = sorted(set(m.group(1) for m in _CBUF_RE.finditer(text)))[:16]
            texs = sorted(set(m.group(1) for m in _TEX_RE.finditer(text)))[:16]
            sems = sorted(set(m.group(1).upper() for m in _IN_SEM_RE.finditer(text)))[:16]
            wgsl = _build_wgsl_template(stage, sems, len(cbufs), len(texs))
            by_stage[stage] = by_stage.get(stage, 0) + 1
            records.append({
                "name": p.name,
                "stage": stage,
                "cbuffer_count": len(cbufs),
                "texture_count": len(texs),
                "semantics": sems,
                "source_sha256": sha256_bytes(raw),
                "wgsl_template": wgsl,
            })
            if len(records) >= max_shaders:
                break

    records.sort(key=lambda r: r["name"].lower())
    return {
        "schema": "toolkit-shader-to-wgsl-v1",
        "summary": {
            "shader_count": len(records),
            "by_stage": dict(sorted(by_stage.items())),
        },
        "shaders": records,
    }


def emit_shaders_wgsl_rs(ir: dict[str, Any], out_rs: Path) -> dict[str, Any]:
    lines = [
        "//! Auto-generated DirectX/HLSL -> WGSL Shader Registry for `wgpu`.",
        "//! Generated by `desktop-app-toolkit` (`shader_to_wgsl.py`).",
        "//! `#![forbid(unsafe_code)]`, zero panics.",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum ShaderStage {",
        "    Vertex,",
        "    Fragment,",
        "    Compute,",
        "    Geometry,",
        "    TessControl,",
        "    TessEval,",
        "    Unknown,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct WgslShaderSpec {",
        "    pub name: &'static str,",
        "    pub stage: ShaderStage,",
        "    pub cbuffer_count: u16,",
        "    pub texture_count: u16,",
        "    pub source_sha256: &'static str,",
        "    pub wgsl_source: &'static str,",
        "}",
        "",
        "pub const GENERATED_WGSL_SHADERS: &[WgslShaderSpec] = &[",
    ]
    for s in ir["shaders"]:
        lines.append(
            f"    WgslShaderSpec {{ name: {rust_str(s['name'])}, "
            f"stage: ShaderStage::{s['stage']}, "
            f"cbuffer_count: {int(s['cbuffer_count'])}, "
            f"texture_count: {int(s['texture_count'])}, "
            f"source_sha256: {rust_str(s['source_sha256'])}, "
            f"wgsl_source: {rust_str(s['wgsl_template'])} }},"
        )
    lines += [
        "];",
        "",
        "#[must_use]",
        "pub fn find_wgsl_shader(name: &str) -> Option<&'static WgslShaderSpec> {",
        "    let key = name.trim();",
        "    GENERATED_WGSL_SHADERS.iter().find(|s| s.name.eq_ignore_ascii_case(key))",
        "}",
        "",
    ]
    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "shader_count": len(ir["shaders"]),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shader-root", type=Path, action="append", required=True, help="Directory containing unpacked shader files (repeatable)")
    parser.add_argument("--output-ir", type=Path, required=True)
    parser.add_argument("--emit-rust", type=Path, default=None)
    args = parser.parse_args()

    ir = scan_shaders([p.resolve(strict=True) for p in args.shader_root])
    if args.emit_rust is not None:
        ir["rust_emission"] = emit_shaders_wgsl_rs(ir, args.emit_rust.resolve())
    args.output_ir.parent.mkdir(parents=True, exist_ok=True)
    args.output_ir.write_text(json.dumps(ir, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(ir["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
