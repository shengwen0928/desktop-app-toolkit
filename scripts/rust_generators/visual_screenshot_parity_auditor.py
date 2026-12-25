#!/usr/bin/env python3
"""Generic Visual Screenshot Parity Auditor (13th dimension).

Compares a reference application screenshot against a candidate screenshot:
global RGB / pixel-match / edge similarity plus a per-zone (horizontal band)
breakdown, worst-zone ranking and an optional amplified diff heatmap PNG.
Requires Pillow; uses numpy when available, else a pure-Pillow fallback.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from PIL import Image, ImageChops, ImageFilter, ImageStat
except ImportError:  # pragma: no cover
    Image = None  # type: ignore

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore

TOL = 12
DEFAULT_ZONES: Dict[str, List[float]] = {
    "titlebar": [0.00, 0.04],
    "ribbon": [0.04, 0.19],
    "canvas": [0.19, 0.90],
    "cmdline": [0.90, 0.96],
    "statusbar": [0.96, 1.00],
}


def load_zones(path: Optional[str]) -> Dict[str, List[float]]:
    if not path:
        return dict(DEFAULT_ZONES)
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    zones = raw.get("zones", raw) if isinstance(raw, dict) else {}
    out: Dict[str, List[float]] = {}
    for k, v in zones.items():
        if isinstance(v, (list, tuple)) and len(v) == 2:
            y0, y1 = max(0.0, float(v[0])), min(1.0, float(v[1]))
            if y1 > y0:
                out[str(k)] = [y0, y1]
    if not out:
        raise ValueError("zones JSON defines no valid [y0, y1] bands")
    return out


def _gray_edges_np(arr):
    g = arr.astype("float32") @ np.array([0.299, 0.587, 0.114], dtype="float32")
    gx = np.zeros_like(g)
    gy = np.zeros_like(g)
    gx[:, 1:-1] = g[:, 2:] - g[:, :-2]
    gy[1:-1, :] = g[2:, :] - g[:-2, :]
    return np.hypot(gx, gy)


def _edge_similarity(a: float, b: float, num: float, da: float, db: float) -> float:
    if da == 0 and db == 0:
        return 100.0
    if da == 0 or db == 0:
        return 0.0
    return max(0.0, 100.0 * num / math.sqrt(da * db))


MEDIAN_DELTA_THRESHOLD = 4.0
MEAN_DELTA_THRESHOLD = 6.0


def _hex(rgb) -> str:
    return "#%02x%02x%02x" % tuple(max(0, min(255, int(v))) for v in rgb)


def compute_np(ref: "Image.Image", cand: "Image.Image", zones):
    r = np.asarray(ref, dtype="int16")
    c = np.asarray(cand, dtype="int16")
    h = r.shape[0]
    diff = np.abs(r - c)

    def stats(sl):
        d = diff[sl]
        mad = float(d.mean())
        match = float((d.max(axis=2) <= TOL).mean() * 100.0)
        rm = r[sl].reshape(-1, 3).mean(axis=0)
        cm = c[sl].reshape(-1, 3).mean(axis=0)
        rmed = np.median(r[sl].reshape(-1, 3), axis=0)
        cmed = np.median(c[sl].reshape(-1, 3), axis=0)
        return mad, match, rm, cm, rmed, cmed

    mad, match = stats(slice(None))[:2]
    er, ec = _gray_edges_np(r), _gray_edges_np(c)
    num = float((er * ec).sum())
    edge = _edge_similarity(0, 0, num, float((er * er).sum()), float((ec * ec).sum()))
    zr = {}
    for name, (y0, y1) in zones.items():
        a, b = int(round(y0 * h)), int(round(y1 * h))
        if b <= a:
            continue
        zr[name] = stats(slice(a, b))
    return mad, match, edge, zr


def compute_pil(ref, cand, zones):
    w, h = ref.size

    def stats(box):
        rc, cc = ref.crop(box), cand.crop(box)
        d = ImageChops.difference(rc, cc)
        mad = sum(ImageStat.Stat(d).mean) / 3.0
        mx = ImageChops.lighter(ImageChops.lighter(*[d.getchannel(i) for i in (0, 1)]), d.getchannel(2))
        hist = mx.histogram()
        match = 100.0 * sum(hist[: TOL + 1]) / max(1, sum(hist))
        return (mad, match, ImageStat.Stat(rc).mean[:3], ImageStat.Stat(cc).mean[:3],
                ImageStat.Stat(rc).median[:3], ImageStat.Stat(cc).median[:3])

    mad, match = stats((0, 0, w, h))[:2]
    gr = ref.convert("L").filter(ImageFilter.FIND_EDGES)
    gc = cand.convert("L").filter(ImageFilter.FIND_EDGES)
    pr, pc = list(gr.getdata()), list(gc.getdata())
    num = float(sum(a * b for a, b in zip(pr, pc)))
    edge = _edge_similarity(0, 0, num, float(sum(a * a for a in pr)), float(sum(b * b for b in pc)))
    zr = {}
    for name, (y0, y1) in zones.items():
        a, b = int(round(y0 * h)), int(round(y1 * h))
        if b <= a:
            continue
        zr[name] = stats((0, a, w, b))
    return mad, match, edge, zr


SHIFT_GAIN_THRESHOLD = 2.0


def alignment_diagnostics(ref, cand, zones, max_shift_px: int) -> Dict[str, Any]:
    """Per-zone vertical shift search. dy > 0 means the candidate content sits dy px lower."""
    if np is None or max_shift_px <= 0:
        return {}
    er = _gray_edges_np(np.asarray(ref, dtype="int16"))
    ec = _gray_edges_np(np.asarray(cand, dtype="int16"))
    h = er.shape[0]
    out: Dict[str, Any] = {}
    for name, (y0, y1) in zones.items():
        a, b = int(round(y0 * h)), int(round(y1 * h))
        if b <= a:
            continue

        def sim(dy: int) -> Optional[float]:
            # ref row y corresponds to candidate row y + dy; both stay inside the band
            lo, hi = max(a, a - dy), min(b, b - dy)
            if hi - lo < max(4, (b - a) // 2):
                return None
            r, c = er[lo:hi], ec[lo + dy:hi + dy]
            return _edge_similarity(0, 0, float((r * c).sum()), float((r * r).sum()), float((c * c).sum()))

        base = sim(0)
        if base is None:
            continue
        best_dy, best = 0, base
        for dy in range(-max_shift_px, max_shift_px + 1):
            s = sim(dy)
            if s is not None and s > best + 1e-9:
                best_dy, best = dy, s
        out[name] = {
            "best_dy_px": best_dy,
            "base_edge_similarity_pct": round(base, 4),
            "best_edge_similarity_pct": round(best, 4),
            "edge_gain_pct": round(best - base, 4),
        }
    return out


def alignment_suggestions(diag: Dict[str, Any]) -> List[Dict[str, Any]]:
    sugg = []
    for name, d in diag.items():
        if d["best_dy_px"] != 0 and d["edge_gain_pct"] >= SHIFT_GAIN_THRESHOLD:
            dy = d["best_dy_px"]
            sugg.append({
                "zone": name, "best_dy_px": dy, "edge_gain_pct": d["edge_gain_pct"],
                "recommendation": (f"Move {name} content {abs(dy)}px {'up' if dy > 0 else 'down'} "
                                   f"(candidate is {abs(dy)}px {'lower' if dy > 0 else 'higher'} than reference); "
                                   f"edge similarity {d['base_edge_similarity_pct']} -> {d['best_edge_similarity_pct']}"),
            })
    sugg.sort(key=lambda x: x["edge_gain_pct"], reverse=True)
    return sugg


def audit(ref_path: str, cand_path: str, zones_path: Optional[str] = None,
          diff_png: Optional[str] = None, max_shift_px: int = 16) -> Dict[str, Any]:
    if Image is None:
        raise RuntimeError("Pillow is required (pip install pillow)")
    ref = Image.open(ref_path).convert("RGB")
    cand = Image.open(cand_path).convert("RGB")
    matched = ref.size == cand.size
    cand_cmp = cand if matched else cand.resize(ref.size, Image.Resampling.LANCZOS)
    zones = load_zones(zones_path)
    backend = "numpy" if np is not None else "pillow"
    mad, match, edge, zr = (compute_np if np is not None else compute_pil)(ref, cand_cmp, zones)
    zones_out: Dict[str, Any] = {}
    for name, (zmad, zmatch, rm, cm, rmed, cmed) in zr.items():
        rm = [float(x) for x in rm]
        cm = [float(x) for x in cm]
        rmed = [int(round(float(x))) for x in rmed]
        cmed = [int(round(float(x))) for x in cmed]
        zones_out[name] = {
            "band": zones[name],
            "rgb_similarity_pct": round(100.0 * (1 - zmad / 255.0), 4),
            "pixel_match_within_tol_pct": round(float(zmatch), 4),
            "mean_abs_rgb_diff": round(float(zmad), 4),
            "ref_mean_rgb": [round(x, 2) for x in rm],
            "cand_mean_rgb": [round(x, 2) for x in cm],
            "mean_rgb_delta": round(math.dist(rm, cm), 4),
            "ref_median_rgb": rmed,
            "ref_median_hex": _hex(rmed),
            "cand_median_rgb": cmed,
            "cand_median_hex": _hex(cmed),
            "median_rgb_delta": round(math.dist(rmed, cmed), 4),
        }
    suggestions = []
    for name, z in zones_out.items():
        if z["median_rgb_delta"] >= MEDIAN_DELTA_THRESHOLD or z["mean_rgb_delta"] >= MEAN_DELTA_THRESHOLD:
            suggestions.append({
                "zone": name,
                "candidate_hex": z["cand_median_hex"],
                "reference_hex": z["ref_median_hex"],
                "median_rgb_delta": z["median_rgb_delta"],
                "mean_rgb_delta": z["mean_rgb_delta"],
                "recommendation": (
                    f"Change the {name} background from {z['cand_median_hex']} to {z['ref_median_hex']}"
                    if z["median_rgb_delta"] >= MEDIAN_DELTA_THRESHOLD else
                    f"Background median matches ({z['ref_median_hex']}); the mean differs, so check "
                    f"foreground content (icons, text, layout) in {name}"),
            })
    suggestions.sort(key=lambda x: (x["median_rgb_delta"], x["mean_rgb_delta"]), reverse=True)
    worst = sorted(zones_out, key=lambda k: zones_out[k]["rgb_similarity_pct"])
    if diff_png:
        write_diff(ref, cand_cmp, diff_png)
    align = alignment_diagnostics(ref, cand_cmp, zones, max_shift_px)
    return {
        "max_shift_px": max_shift_px,
        "alignment_diagnostics": align,
        "alignment_suggestions": alignment_suggestions(align),
        "reference_png": Path(ref_path).name,
        "candidate_png": Path(cand_path).name,
        "backend": backend,
        "tolerance": TOL,
        "reference_size": list(ref.size),
        "candidate_size": list(cand.size),
        "resolution_matched": matched,
        "resized_for_comparison": not matched,
        "mean_abs_rgb_diff": round(float(mad), 4),
        "rgb_similarity_pct": round(100.0 * (1 - mad / 255.0), 4),
        "pixel_match_within_tol_pct": round(float(match), 4),
        "edge_similarity_pct": round(float(edge), 4),
        "zones": zones_out,
        "color_calibration_suggestions": suggestions,
        "worst_zones": [{"zone": k, "rgb_similarity_pct": zones_out[k]["rgb_similarity_pct"]} for k in worst],
    }


def write_diff(ref, cand, path: str) -> None:
    d = ImageChops.difference(ref, cand)
    amp = d.point(lambda v: min(255, v * 4))
    w, h = ref.size
    sheet = Image.new("RGB", (w * 3, h))
    sheet.paste(ref, (0, 0))
    sheet.paste(cand, (w, 0))
    sheet.paste(amp, (2 * w, 0))
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(out)


def to_markdown(r: Dict[str, Any]) -> str:
    L = ["# Visual Screenshot Parity Audit", "",
         f"- Reference: `{r['reference_png']}` {r['reference_size']}",
         f"- Candidate: `{r['candidate_png']}` {r['candidate_size']} (resized: {r['resized_for_comparison']})",
         f"- Backend: {r['backend']}",
         f"- mean_abs_rgb_diff: {r['mean_abs_rgb_diff']}",
         f"- rgb_similarity_pct: {r['rgb_similarity_pct']}",
         f"- pixel_match_within_tol_pct: {r['pixel_match_within_tol_pct']}",
         f"- edge_similarity_pct: {r['edge_similarity_pct']}", "",
         "| zone | rgb_sim % | match % | mad | ref mean RGB | cand mean RGB | delta |",
         "|---|---|---|---|---|---|---|"]
    for k, z in r["zones"].items():
        L.append(f"| {k} | {z['rgb_similarity_pct']} | {z['pixel_match_within_tol_pct']} | "
                 f"{z['mean_abs_rgb_diff']} | {z['ref_mean_rgb']} | {z['cand_mean_rgb']} | {z['mean_rgb_delta']} |")
    L += ["", "## Color Calibration Suggestions", "",
          "| Zone | Candidate Median Hex | Reference Median Hex | Median Delta | Mean Delta |",
          "|---|---|---|---|---|"]
    for sg in r.get("color_calibration_suggestions", []):
        L.append(f"| {sg['zone']} | {sg['candidate_hex']} | {sg['reference_hex']} | "
                 f"{sg['median_rgb_delta']} | {sg['mean_rgb_delta']} |")
    if not r.get("color_calibration_suggestions"):
        L.append("| (none) | | | | |")
    L += ["", "## Vertical Alignment Shift Diagnostics", "",
          "| Zone | Base Edge % | Best dy (px) | Shifted Edge % | Gain % |",
          "|---|---|---|---|---|"]
    for k, d in r.get("alignment_diagnostics", {}).items():
        L.append(f"| {k} | {d['base_edge_similarity_pct']} | {d['best_dy_px']:+d} | "
                 f"{d['best_edge_similarity_pct']} | {d['edge_gain_pct']} |")
    if not r.get("alignment_diagnostics"):
        L.append("| (disabled or numpy unavailable) | | | | |")
    for sg in r.get("alignment_suggestions", []):
        L.append(f"- {sg['recommendation']}")
    L += ["", "Worst zones: " + ", ".join(f"{w['zone']} ({w['rgb_similarity_pct']})" for w in r["worst_zones"]), ""]
    return "\n".join(L)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic visual screenshot parity auditor.")
    p.add_argument("--reference-png", required=True)
    p.add_argument("--candidate-png", required=True)
    p.add_argument("--zones-json")
    p.add_argument("--output-json", required=True)
    p.add_argument("--output-md")
    p.add_argument("--output-diff-png")
    p.add_argument("--max-shift-px", type=int, default=16,
                   help="max vertical shift searched per zone (0 disables)")
    a = p.parse_args(argv)
    try:
        report = audit(a.reference_png, a.candidate_png, a.zones_json, a.output_diff_png,
                       max(0, a.max_shift_px))
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(a.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md = to_markdown(report)
    if a.output_md:
        Path(a.output_md).parent.mkdir(parents=True, exist_ok=True)
        Path(a.output_md).write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
