"""Shader Gradient & Keyframe Animation Parity Engine (`shader_anim_parity_engine.py`).
Extracts pixel-exact RGBA gradient stops from custom-drawn Direct2D/DirectX/shader
surfaces and fits time-sliced animation keyframes against canonical easing curves
(linear, ease_in, ease_out, ease_in_out), emitting compilable Rust `egui` evaluators.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from PIL import Image, ImageChops


def extract_gradient_stops(im: Image.Image, roi_xywh: list[int] | None = None, axis: str = "x", samples: int = 8) -> list[dict]:
    rgba = im.convert("RGBA")
    if roi_xywh:
        x, y, w, h = roi_xywh
        rgba = rgba.crop((x, y, x + w, y + h))
    w, h = rgba.size
    px = rgba.load()
    stops = []
    for i in range(max(2, samples)):
        t = i / max(1, samples - 1)
        sx = min(w - 1, int(round(t * (w - 1)))) if axis == "x" else w // 2
        sy = h // 2 if axis == "x" else min(h - 1, int(round(t * (h - 1))))
        r, g, b, a = px[sx, sy]
        stops.append({"pos": round(t, 4), "rgba": [r, g, b, a]})
    return stops


def _ease_fn(name: str, t: float) -> float:
    if name == "linear":
        return t
    if name == "ease_in":
        return t * t
    if name == "ease_out":
        return 1.0 - (1.0 - t) * (1.0 - t)
    # ease_in_out (cubic)
    return 4 * t * t * t if t < 0.5 else 1.0 - pow(-2 * t + 2, 3) / 2.0


def fit_easing_curve(frames: list[Image.Image]) -> dict:
    if len(frames) < 3:
        return {"curve": "linear", "mse": 0.0, "progress": [0.0, 1.0]}

    f0 = frames[0].convert("RGB")
    f_end = frames[-1].convert("RGB")
    total_hist = ImageChops.difference(f0, f_end).histogram()
    total_l1 = max(1, sum((i % 256) * c for i, c in enumerate(total_hist)))

    observed = []
    for fk in frames:
        h = ImageChops.difference(f0, fk.convert("RGB")).histogram()
        l1 = sum((i % 256) * c for i, c in enumerate(h))
        observed.append(min(1.0, l1 / total_l1))

    best_curve = "linear"
    best_mse = float("inf")
    n = len(frames) - 1
    for cname in ("linear", "ease_in", "ease_out", "ease_in_out"):
        mse = sum((observed[i] - _ease_fn(cname, i / n)) ** 2 for i in range(len(frames))) / len(frames)
        if mse < best_mse:
            best_mse = mse
            best_curve = cname

    return {"curve": best_curve, "mse": round(best_mse, 6), "observed_progress": [round(x, 4) for x in observed]}


def emit_rust_shader_anim(stops: list[dict], curve: str, duration_ms: int = 300) -> str:
    stop_rows = "\n".join(
        f"    GradientStop {{ pos: {s['pos']:.4}f32, rgba: [{s['rgba'][0]}, {s['rgba'][1]}, {s['rgba'][2]}, {s['rgba'][3]}] }},"
        for s in stops
    )
    return f"""#![allow(dead_code)]

#[derive(Clone, Copy, Debug)]
pub struct GradientStop {{
    pub pos: f32,
    pub rgba: [u8; 4],
}}

pub const SHADER_GRADIENT_STOPS: &[GradientStop] = &[
{stop_rows}
];

pub const ANIM_DURATION_MS: u32 = {duration_ms};
pub const ANIM_CURVE: &str = "{curve}";

pub fn eval_ease(t_raw: f32) -> f32 {{
    let t = t_raw.clamp(0.0, 1.0);
    match ANIM_CURVE {{
        "ease_in" => t * t,
        "ease_out" => 1.0 - (1.0 - t) * (1.0 - t),
        "ease_in_out" => if t < 0.5 {{ 4.0 * t * t * t }} else {{ 1.0 - (-2.0 * t + 2.0).powi(3) / 2.0 }},
        _ => t,
    }}
}}

pub fn eval_gradient(t_raw: f32) -> [u8; 4] {{
    let t = t_raw.clamp(0.0, 1.0);
    if SHADER_GRADIENT_STOPS.is_empty() {{ return [0, 0, 0, 255]; }}
    let mut prev = SHADER_GRADIENT_STOPS[0];
    for &cur in SHADER_GRADIENT_STOPS {{
        if t <= cur.pos {{
            let span = (cur.pos - prev.pos).max(1e-5);
            let k = ((t - prev.pos) / span).clamp(0.0, 1.0);
            return [
                (prev.rgba[0] as f32 + (cur.rgba[0] as f32 - prev.rgba[0] as f32) * k) as u8,
                (prev.rgba[1] as f32 + (cur.rgba[1] as f32 - prev.rgba[1] as f32) * k) as u8,
                (prev.rgba[2] as f32 + (cur.rgba[2] as f32 - prev.rgba[2] as f32) * k) as u8,
                (prev.rgba[3] as f32 + (cur.rgba[3] as f32 - prev.rgba[3] as f32) * k) as u8,
            ];
        }}
        prev = cur;
    }}
    prev.rgba
}}
"""


def run_self_test() -> dict:
    # Synthesize 9 ease_in_out animated gradient frames
    frames = []
    w, h = 64, 32
    for i in range(9):
        k = _ease_fn("ease_in_out", i / 8.0)
        im = Image.new("RGBA", (w, h))
        px = im.load()
        for x in range(w):
            g_ratio = x / (w - 1)
            r = int(round(255 * k))
            g = int(round(200 * g_ratio))
            b = int(round(255 * (1.0 - k)))
            for y in range(h):
                px[x, y] = (r, g, b, 255)
        frames.append(im)

    fit = fit_easing_curve(frames)
    if fit["curve"] != "ease_in_out":
        raise AssertionError(f"Expected ease_in_out curve fit, got {fit}")
    stops = extract_gradient_stops(frames[-1], axis="x", samples=6)
    rs_src = emit_rust_shader_anim(stops, fit["curve"], duration_ms=300)

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        rs_file = td_p / "anim_shader_parity.rs"
        rs_file.write_text(rs_src, encoding="utf-8")
        subprocess.run(["rustc", "--crate-type", "lib", str(rs_file), "-o", str(td_p / "anim_shader.rlib")], check=True)

    return {
        "self_test": "PASSED",
        "fitted_curve": fit["curve"],
        "mse": fit["mse"],
        "gradient_stops": len(stops),
        "rustc_compiled": True,
    }


def main():
    p = argparse.ArgumentParser(description="Shader Gradient & Keyframe Animation Parity Engine")
    p.add_argument("--frames-dir", help="Directory of ordered PNG keyframes (e.g. f_00.png..)")
    p.add_argument("--out", help="Output directory for anim_shader_parity.rs & JSON")
    p.add_argument("--duration-ms", type=int, default=300)
    p.add_argument("--self-test", action="store_true", help="Synthesize ease_in_out gradient frames -> fit -> rustc")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return

    if not args.frames_dir:
        p.error("--frames-dir is required unless --self-test is passed")
    pngs = sorted(Path(args.frames_dir).glob("*.png"))
    if len(pngs) < 2:
        raise ValueError("Need at least 2 PNG frames")
    frames = [Image.open(p_i) for p_i in pngs]
    fit = fit_easing_curve(frames)
    stops = extract_gradient_stops(frames[-1], axis="x", samples=8)
    rs_src = emit_rust_shader_anim(stops, fit["curve"], duration_ms=args.duration_ms)
    out_dir = Path(args.out or "./anim_parity_out")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "anim_shader_parity.rs").write_text(rs_src, encoding="utf-8")
    rep = {"frames": len(frames), **fit, "stops": stops}
    (out_dir / "anim_parity_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
