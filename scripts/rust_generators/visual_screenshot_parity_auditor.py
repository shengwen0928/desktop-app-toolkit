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
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageStat
except ImportError:  # pragma: no cover
    Image = None  # type: ignore

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore

TOL = 12
HOTSPOT_CELL_PX = 8
HOTSPOT_MIN_CELL_DENSITY = 0.25  # fraction of a cell's pixels that must differ to be active
DEFAULT_ZONES: Dict[str, List[float]] = {
    "titlebar": [0.00, 0.04],
    "ribbon": [0.04, 0.19],
    "canvas": [0.19, 0.90],
    "cmdline": [0.90, 0.96],
    "statusbar": [0.96, 1.00],
}
DIALOG_ZONES: Dict[str, List[float]] = {
    "dialog_titlebar": [0.00, 0.08],
    "dialog_body": [0.08, 0.88],
    "dialog_buttons": [0.88, 1.00],
}
ZONE_PRESETS = ("main", "dialog")


def preset_zones(preset: Optional[str]) -> Optional[Dict[str, List[float]]]:
    """Zones override for a named preset; None means 'main' (default zone handling, unchanged)."""
    name = (preset or "main").strip().lower()
    if name not in ZONE_PRESETS:
        raise ValueError(f"unknown zone preset {preset!r} (expected one of: {', '.join(ZONE_PRESETS)})")
    return {k: list(v) for k, v in DIALOG_ZONES.items()} if name == "dialog" else None


def load_zones(path: Optional[str]) -> Dict[str, List[float]]:
    if not path:
        return dict(DEFAULT_ZONES)
    return parse_zones(json.loads(Path(path).read_text(encoding="utf-8")))


def parse_zones(raw: Any) -> Dict[str, List[float]]:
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


def compute_top_diff_regions(ref_arr, cand_arr, grid: int = 4, top_k: int = 3,
                             tolerance: int = TOL) -> List[Dict[str, Any]]:
    """Split the image into grid x grid cells; return the top_k cells by mean abs RGB diff (numpy only)."""
    if np is None:
        return []
    r = np.asarray(ref_arr, dtype="int16")
    c = np.asarray(cand_arr, dtype="int16")
    if r.ndim != 3 or r.shape != c.shape or grid < 1:
        return []
    h, w = r.shape[:2]
    diff = np.abs(r - c)
    ys = [int(round(i * h / grid)) for i in range(grid + 1)]
    xs = [int(round(i * w / grid)) for i in range(grid + 1)]
    cells: List[Dict[str, Any]] = []
    for row in range(grid):
        for col in range(grid):
            y1, y2, x1, x2 = ys[row], ys[row + 1], xs[col], xs[col + 1]
            if y2 <= y1 or x2 <= x1:
                continue
            d = diff[y1:y2, x1:x2]
            cells.append({
                "grid_cell": [row, col],
                "bbox": [x1, y1, x2, y2],
                "mad": round(float(d.mean()), 4),
                "over_tol_pct": round(float((d.max(axis=2) > tolerance).mean() * 100.0), 4),
            })
    cells.sort(key=lambda x: x["mad"], reverse=True)
    return cells[:max(0, top_k)]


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


def compute_inner_metrics(ref, cand, inset_px: int) -> Optional[Dict[str, Any]]:
    """Interior-only metrics on [N, N, W-N, H-N] (excludes OS drop-shadow borders); None when disabled/too small."""
    n = int(inset_px or 0)
    w, h = ref.size
    if n <= 0 or w <= 2 * n or h <= 2 * n:
        return None
    box = (n, n, w - n, h - n)
    mad, match, edge, _ = (compute_np if np is not None else compute_pil)(ref.crop(box), cand.crop(box), {})
    return {"inset_px": n,
            "rgb_similarity_pct": round(100.0 * (1 - mad / 255.0), 4),
            "pixel_match_within_tol_pct": round(float(match), 4),
            "edge_similarity_pct": round(float(edge), 4)}


def inner_summary(screens: List[Dict[str, Any]], inset_px: int) -> Dict[str, Any]:
    """Mean interior metrics across screens carrying ``inner_metrics``; empty dict when none do."""
    ims = [s["inner_metrics"] for s in screens if isinstance(s.get("inner_metrics"), dict)]
    if not ims:
        return {}

    def mean(k: str) -> float:
        return round(sum(m[k] for m in ims) / len(ims), 4)

    return {"inner_inset_px": int(inset_px),
            "mean_inner_rgb_similarity_pct": mean("rgb_similarity_pct"),
            "mean_inner_pixel_match_within_tol_pct": mean("pixel_match_within_tol_pct"),
            "mean_inner_edge_similarity_pct": mean("edge_similarity_pct")}


def inner_markdown(screens: List[Dict[str, Any]], summary: Dict[str, Any]) -> List[str]:
    rows = [(s.get("screen_id") or s.get("name"), s["inner_metrics"]) for s in screens
            if s.get("status", "ok") == "ok" and isinstance(s.get("inner_metrics"), dict)]
    if not rows:
        return []
    L = ["", f"## Interior Parity (Inset {rows[0][1]['inset_px']}px, Excluding OS Shadow Border)", ""]
    if summary.get("inner_inset_px"):
        L += [f"- mean_inner_rgb_similarity_pct: {summary['mean_inner_rgb_similarity_pct']}",
              f"- mean_inner_pixel_match_within_tol_pct: {summary['mean_inner_pixel_match_within_tol_pct']}",
              f"- mean_inner_edge_similarity_pct: {summary['mean_inner_edge_similarity_pct']}", ""]
    L += ["| screen | inset px | inner rgb % | inner match % | inner edge % |", "|---|---|---|---|---|"]
    for sid, m in rows:
        L.append(f"| {sid} | {m['inset_px']} | {m['rgb_similarity_pct']} | "
                 f"{m['pixel_match_within_tol_pct']} | {m['edge_similarity_pct']} |")
    return L


def compute_worst_regions(ref, cand, zones: Dict[str, List[float]], zones_out: Dict[str, Any],
                          top_k: int = 3) -> List[Dict[str, Any]]:
    """Up to ``top_k`` zones with the lowest (rgb_similarity_pct, edge_similarity_pct), ascending.

    Each item: name, bbox [x0, y0, x1, y1], rgb_similarity_pct, edge_similarity_pct, ref_mean_hex, cap_mean_hex.
    Edge similarity is computed per zone directly (numpy, else Pillow FIND_EDGES).
    """
    w, h = ref.size
    er = ec = None
    if np is not None:
        er = _gray_edges_np(np.asarray(ref, dtype="int16"))
        ec = _gray_edges_np(np.asarray(cand, dtype="int16"))
    items: List[Dict[str, Any]] = []
    for name, z in zones_out.items():
        band = zones.get(name)
        if not band:
            continue
        a, b = int(round(band[0] * h)), int(round(band[1] * h))
        if b <= a:
            continue
        if er is not None:
            r, c = er[a:b], ec[a:b]
            edge = _edge_similarity(0, 0, float((r * c).sum()), float((r * r).sum()), float((c * c).sum()))
        else:
            pr = list(ref.crop((0, a, w, b)).convert("L").filter(ImageFilter.FIND_EDGES).getdata())
            pc = list(cand.crop((0, a, w, b)).convert("L").filter(ImageFilter.FIND_EDGES).getdata())
            edge = _edge_similarity(0, 0, float(sum(p * q for p, q in zip(pr, pc))),
                                    float(sum(p * p for p in pr)), float(sum(q * q for q in pc)))
        items.append({
            "name": name,
            "bbox": [0, a, w, b],
            "rgb_similarity_pct": z["rgb_similarity_pct"],
            "edge_similarity_pct": round(float(edge), 4),
            "ref_mean_hex": _hex([int(round(v)) for v in z["ref_mean_rgb"]]),
            "cap_mean_hex": _hex([int(round(v)) for v in z["cand_mean_rgb"]]),
        })
    items.sort(key=lambda x: (x["rgb_similarity_pct"], x["edge_similarity_pct"]))
    return items[:max(0, top_k)]


def worst_regions_markdown(screens: List[Dict[str, Any]]) -> List[str]:
    """Compact per-screen table of each screen's worst_regions_top3 (empty when no screen carries any)."""
    rows = [(s.get("screen_id") or s.get("name"), r) for s in screens if s.get("status", "ok") == "ok"
            for r in (s.get("worst_regions_top3") or [])]
    if not rows:
        return []
    L = ["", "## Worst Regions Per Screen (Top 3)", "",
         "| screen | region | bbox | rgb % | edge % | ref mean | cap mean |",
         "|---|---|---|---|---|---|---|"]
    for sid, r in rows:
        L.append(f"| {sid} | {r['name']} | {r['bbox']} | {r['rgb_similarity_pct']} | "
                 f"{r['edge_similarity_pct']} | {r['ref_mean_hex']} | {r['cap_mean_hex']} |")
    return L


SHIFT_GAIN_THRESHOLD = 2.0


def alignment_diagnostics(ref, cand, zones, max_shift_px: int) -> Dict[str, Any]:
    """Per-zone full 2D (dx, dy) grid search over [-r, r] x [-r, r].

    ref (y, x) corresponds to candidate (y + dy, x + dx); dy > 0 means the candidate content sits lower.
    Edge similarity picks the best offset; rgb_gain_pct is the RGB-similarity change at that offset vs (0, 0).
    """
    if np is None or max_shift_px <= 0:
        return {}
    ra = np.asarray(ref, dtype="int16")
    ca = np.asarray(cand, dtype="int16")
    er = _gray_edges_np(ra)
    ec = _gray_edges_np(ca)
    h, w = er.shape
    out: Dict[str, Any] = {}
    for name, (y0, y1) in zones.items():
        a, b = int(round(y0 * h)), int(round(y1 * h))
        if b <= a:
            continue

        def window(dy: int, dx: int):
            lo, hi = max(a, a - dy), min(b, b - dy)
            if hi - lo < max(4, (b - a) // 2):
                return None
            x0, x1 = max(0, -dx), min(w, w - dx)
            if x1 - x0 < w // 2:
                return None
            return lo, hi, x0, x1

        def edge_sim(dy: int, dx: int) -> Optional[float]:
            win = window(dy, dx)
            if win is None:
                return None
            lo, hi, x0, x1 = win
            r = er[lo:hi, x0:x1]
            c = ec[lo + dy:hi + dy, x0 + dx:x1 + dx]
            return _edge_similarity(0, 0, float((r * c).sum()), float((r * r).sum()), float((c * c).sum()))

        def rgb_sim(dy: int, dx: int) -> Optional[float]:
            win = window(dy, dx)
            if win is None:
                return None
            lo, hi, x0, x1 = win
            d = np.abs(ra[lo:hi, x0:x1] - ca[lo + dy:hi + dy, x0 + dx:x1 + dx])
            return 100.0 * (1.0 - float(d.mean()) / 255.0)

        base = edge_sim(0, 0)
        if base is None:
            continue
        best_dx, best_dy, best = 0, 0, base
        for dy in range(-max_shift_px, max_shift_px + 1):
            for dx in range(-max_shift_px, max_shift_px + 1):
                if dy == 0 and dx == 0:
                    continue
                s = edge_sim(dy, dx)
                if s is not None and s > best + 1e-9:
                    best_dx, best_dy, best = dx, dy, s
        rgb_base = rgb_sim(0, 0)
        rgb_best = rgb_sim(best_dy, best_dx)
        rgb_gain = (rgb_best - rgb_base) if rgb_base is not None and rgb_best is not None else 0.0
        out[name] = {
            "best_dx_px": best_dx,
            "best_dy_px": best_dy,
            "base_edge_similarity_pct": round(base, 4),
            "best_edge_similarity_pct": round(best, 4),
            "edge_gain_pct": round(best - base, 4),
            "rgb_gain_pct": round(rgb_gain, 4),
            "search_radius_px": max_shift_px,
            "shift_saturated": abs(best_dx) == max_shift_px or abs(best_dy) == max_shift_px,
        }
    return out


def alignment_suggestions(diag: Dict[str, Any]) -> List[Dict[str, Any]]:
    sugg = []
    for name, d in diag.items():
        if (d["best_dy_px"] != 0 or d.get("best_dx_px", 0) != 0) and d["edge_gain_pct"] >= SHIFT_GAIN_THRESHOLD:
            dy, dx = d["best_dy_px"], d.get("best_dx_px", 0)
            parts = []
            if dy:
                parts.append(f"{abs(dy)}px {'up' if dy > 0 else 'down'}")
            if dx:
                parts.append(f"{abs(dx)}px {'left' if dx > 0 else 'right'}")
            rec = (f"Move {name} content " + " and ".join(parts) +
                   f" (candidate offset dx={dx:+d}, dy={dy:+d} vs reference); "
                   f"edge similarity {d['base_edge_similarity_pct']} -> {d['best_edge_similarity_pct']}")
            if d.get("shift_saturated"):
                rec += f" [saturated at ±{d.get('search_radius_px')}px; consider --align-max-shift]"
            sugg.append({
                "zone": name, "best_dx_px": dx, "best_dy_px": dy, "edge_gain_pct": d["edge_gain_pct"],
                "recommendation": rec,
            })
    sugg.sort(key=lambda x: x["edge_gain_pct"], reverse=True)
    return sugg


SUB_BANDS: Dict[str, List[float]] = {
    "titlebar": [0.00, 0.036],
    "ribbon_tabs": [0.036, 0.062],
    "ribbon_body": [0.062, 0.158],
    "ribbon_labels": [0.158, 0.184],
    "file_tabs": [0.184, 0.212],
    "cmdline": [0.90, 0.96],
    "statusbar": [0.96, 1.00],
}


PROFILE_TOP_N = 8
PROFILE_COLUMNS = 16


def _median_hex(vals: List[List[int]]) -> str:
    if not vals:
        return _hex((0, 0, 0))
    chans = [sorted(v[i] for v in vals) for i in range(3)]
    return _hex([c[len(c) // 2] for c in chans])


def profile_zone_pixels(ref, cand, zones: Dict[str, List[float]], names: List[str],
                        tolerance: int = TOL) -> Dict[str, Any]:
    """Per-row and per-column-bucket diff profile for the named zones."""
    w, h = ref.size
    rb, cb = ref.tobytes(), cand.tobytes()
    if np is not None:
        ra = np.frombuffer(rb, dtype="uint8").reshape(h, w, 3).astype("int16")
        ca = np.frombuffer(cb, dtype="uint8").reshape(h, w, 3).astype("int16")
    out: Dict[str, Any] = {}
    for name in names:
        if name not in zones:
            out[name] = {"error": "zone not found", "available_zones": sorted(zones)}
            continue
        y0, y1 = int(round(zones[name][0] * h)), int(round(zones[name][1] * h))
        if y1 <= y0 or w <= 0:
            out[name] = {"error": "empty zone"}
            continue
        edges = [round(i * w / PROFILE_COLUMNS) for i in range(PROFILE_COLUMNS + 1)]

        def region_stats(ya: int, yb: int, xa: int, xb: int) -> Tuple[float, float, str, str]:
            if np is not None:
                rr, cc = ra[ya:yb, xa:xb], ca[ya:yb, xa:xb]
                d = np.abs(rr - cc)
                mad = float(d.mean())
                over = float((d.max(axis=2) > tolerance).mean() * 100.0)
                rmed = np.median(rr.reshape(-1, 3), axis=0)
                cmed = np.median(cc.reshape(-1, 3), axis=0)
                return mad, over, _hex(rmed), _hex(cmed)
            total, over, rpx, cpx = 0, 0, [], []
            for y in range(ya, yb):
                for x in range(xa, xb):
                    i = (y * w + x) * 3
                    rp, cp = list(rb[i:i + 3]), list(cb[i:i + 3])
                    ds = [abs(p - q) for p, q in zip(rp, cp)]
                    total += sum(ds)
                    over += 1 if max(ds) > tolerance else 0
                    rpx.append(rp)
                    cpx.append(cp)
            n = max(1, len(rpx))
            return total / (3.0 * n), 100.0 * over / n, _median_hex(rpx), _median_hex(cpx)

        rows = []
        for y in range(y0, y1):
            mad, over, _, _ = region_stats(y, y + 1, 0, w)
            rows.append({"y": y, "mean_abs_rgb_diff": round(mad, 4), "pct_pixels_over_tol": round(over, 4)})
        cols = []
        for i in range(PROFILE_COLUMNS):
            xa, xb = edges[i], edges[i + 1]
            if xb <= xa:
                continue
            mad, over, rh, ch = region_stats(y0, y1, xa, xb)
            cols.append({"x0": xa, "x1": xb, "mean_abs_rgb_diff": round(mad, 4),
                         "pct_pixels_over_tol": round(over, 4),
                         "ref_median_hex": rh, "cand_median_hex": ch})
        strips = {"top_0": (y0, y0 + 1, 0, w), "top_1": (y0 + 1, y0 + 2, 0, w),
                  "bottom_0": (y1 - 1, y1, 0, w), "left_0": (y0, y1, 0, 1), "right_0": (y0, y1, w - 1, w)}
        border: Dict[str, Any] = {}
        for sname, (ya, yb, xa, xb) in strips.items():
            if yb > y1 or ya < y0:
                border[sname] = {"error": "outside zone"}
                continue
            mad, over, rh, ch = region_stats(ya, yb, xa, xb)
            border[sname] = {"mean_abs_rgb_diff": round(mad, 4), "pct_over_tol": round(over, 4),
                             "ref_median_hex": rh, "cand_median_hex": ch}
        key = lambda e: (e["mean_abs_rgb_diff"], e["pct_pixels_over_tol"])  # noqa: E731
        out[name] = {
            "y0": y0, "y1": y1, "width": w, "tolerance": tolerance,
            "border_strip_diagnostics": border,
            "worst_rows": sorted(rows, key=key, reverse=True)[:PROFILE_TOP_N],
            "worst_columns": sorted(cols, key=key, reverse=True)[:PROFILE_TOP_N],
        }
    return out


def profile_markdown(profiles: Dict[str, Any]) -> List[str]:
    L: List[str] = []
    for name, p in profiles.items():
        L += ["", f"## Zone Pixel Profile: {name}", ""]
        if "error" in p:
            L.append(f"- {p['error']}" + (f" (available: {', '.join(p['available_zones'])})"
                                          if p.get("available_zones") else ""))
            continue
        L += [f"- y range: {p['y0']}..{p['y1']}, width: {p['width']}, tolerance: {p['tolerance']}", "",
              "| border strip | mean_abs_rgb_diff | % over tol | ref median | cand median |",
              "|---|---|---|---|---|"]
        for sname, s in p.get("border_strip_diagnostics", {}).items():
            if "error" in s:
                L.append(f"| {sname} | n/a | n/a | n/a | n/a |")
            else:
                L.append(f"| {sname} | {s['mean_abs_rgb_diff']} | {s['pct_over_tol']} | "
                         f"{s['ref_median_hex']} | {s['cand_median_hex']} |")
        L += ["", "| y | mean_abs_rgb_diff | % over tol |", "|---|---|---|"]
        for r in p["worst_rows"]:
            L.append(f"| {r['y']} | {r['mean_abs_rgb_diff']} | {r['pct_pixels_over_tol']} |")
        L += ["", "| x0 | x1 | mean_abs_rgb_diff | % over tol | ref median | cand median |",
              "|---|---|---|---|---|---|"]
        for c in p["worst_columns"]:
            L.append(f"| {c['x0']} | {c['x1']} | {c['mean_abs_rgb_diff']} | {c['pct_pixels_over_tol']} | "
                     f"{c['ref_median_hex']} | {c['cand_median_hex']} |")
    return L


def window_frame_diagnostics(ref, cand, tolerance: int = TOL) -> Dict[str, Any]:
    """Compact 1px outer-border diagnostics (top/bottom/left/right) for the full image."""
    w, h = ref.size
    out: Dict[str, Any] = {}
    if w <= 0 or h <= 0:
        return out
    rpx, cpx = ref.load(), cand.load()
    sides = {"top": [(x, 0) for x in range(w)], "bottom": [(x, h - 1) for x in range(w)],
             "left": [(0, y) for y in range(h)], "right": [(w - 1, y) for y in range(h)]}
    for side, pts in sides.items():
        rv = [list(rpx[p]) for p in pts]
        cv = [list(cpx[p]) for p in pts]
        diffs = [[abs(a - b) for a, b in zip(r, c)] for r, c in zip(rv, cv)]
        n = max(1, len(diffs))
        mad = sum(sum(d) for d in diffs) / (3.0 * n)
        over = 100.0 * sum(1 for d in diffs if max(d) > tolerance) / n
        out[side] = {"mean_abs_rgb_diff": round(mad, 4), "pct_over_tol": round(over, 4),
                     "ref_median_hex": _median_hex(rv), "cand_median_hex": _median_hex(cv),
                     "mismatch": bool(mad > tolerance)}
    return out


def window_frame_markdown(diag: Dict[str, Any]) -> List[str]:
    if not any(s.get("mismatch") for s in diag.values()):
        return []
    L = ["", "## Window Frame 1px Border Diagnostics", "",
         "| edge | mean_abs_rgb_diff | % over tol | ref hex | cand hex | mismatch |",
         "|---|---|---|---|---|---|"]
    for side, s in diag.items():
        L.append(f"| {side} | {s['mean_abs_rgb_diff']} | {s['pct_over_tol']} | "
                 f"{s['ref_median_hex']} | {s['cand_median_hex']} | {s['mismatch']} |")
    return L


def probe_primary_button_rect(rgb_arr, bottom_frac: float = 0.18) -> Optional[Dict[str, int]]:
    """Bounding rect of the largest accent-coloured (B - R > 60 and B > 120) pixel group in the bottom band.

    Returns {"x","y","w","h"} in full-image coordinates, or None when nothing qualifies
    (groups narrower than 20px or shorter than 10px are treated as noise; groups wider than
    min(240, 45% of image width) or taller than 48px are bars/canvas, not buttons, and are ignored).
    """
    if np is None or rgb_arr is None or getattr(rgb_arr, "ndim", 0) != 3 or rgb_arr.shape[2] < 3:
        return None
    h, w = rgb_arr.shape[:2]
    y_off = max(0, min(h - 1, int(h * (1.0 - max(0.0, min(1.0, bottom_frac))))))
    band = rgb_arr[y_off:, :, :3].astype(np.int16)
    mask = ((band[:, :, 2] - band[:, :, 0]) > 60) & (band[:, :, 2] > 120)
    if not mask.any():
        return None
    mh, mw = mask.shape
    # 主按鈕尺寸上限：超過者為工作列/狀態列/畫布，不可能是對話框確認鈕
    max_w, max_h = min(240, int(w * 0.45)), 48
    seen = np.zeros_like(mask, dtype=bool)
    best: Optional[Tuple[int, int, int, int, int]] = None  # (count, x0, y0, x1, y1)
    for sy, sx in zip(*np.nonzero(mask)):
        if seen[sy, sx]:
            continue
        stack = [(int(sy), int(sx))]
        seen[sy, sx] = True
        cnt, x0, y0, x1, y1 = 0, int(sx), int(sy), int(sx), int(sy)
        while stack:
            cy, cx = stack.pop()
            cnt += 1
            x0, x1, y0, y1 = min(x0, cx), max(x1, cx), min(y0, cy), max(y1, cy)
            for ny in (cy - 1, cy, cy + 1):
                for nx in (cx - 1, cx, cx + 1):
                    if 0 <= ny < mh and 0 <= nx < mw and mask[ny, nx] and not seen[ny, nx]:
                        seen[ny, nx] = True
                        stack.append((ny, nx))
        bw, bh = x1 - x0 + 1, y1 - y0 + 1
        if bw < 20 or bh < 10:
            continue
        if bw > max_w or bh > max_h:
            continue
        if best is None or cnt > best[0]:
            best = (cnt, x0, y0, x1, y1)
    if best is None:
        return None
    _, x0, y0, x1, y1 = best
    return {"x": x0, "y": y0 + y_off, "w": x1 - x0 + 1, "h": y1 - y0 + 1}


def primary_button_probe(ref, cand) -> Optional[Dict[str, Any]]:
    """Probe both images; None unless both yield a primary-button rect."""
    if np is None:
        return None
    r = probe_primary_button_rect(np.asarray(ref))
    c = probe_primary_button_rect(np.asarray(cand))
    if r is None or c is None:
        return None
    return {"reference": r, "candidate": c,
            "delta_xywh": [c["x"] - r["x"], c["y"] - r["y"], c["w"] - r["w"], c["h"] - r["h"]]}


def _thin_line_runs(mask, min_len: int) -> List[Tuple[int, int, int]]:
    """Runs of True >= min_len along axis 1 of a 2-D mask -> [(row, start, end_inclusive)].

    Runs in consecutive rows with (nearly) the same extent are one thick line; only its first row is kept.
    """
    runs: List[Tuple[int, int, int]] = []
    prev: List[Tuple[int, int, int]] = []
    for y in np.nonzero(mask.any(axis=1))[0]:
        row = np.concatenate(([False], mask[y], [False])).astype(np.int8)
        edges = np.diff(row)
        starts, ends = np.nonzero(edges == 1)[0], np.nonzero(edges == -1)[0] - 1
        cur = [(int(y), int(s), int(e)) for s, e in zip(starts, ends) if e - s + 1 >= min_len]
        for r in cur:
            if not any(p[0] == r[0] - 1 and abs(p[1] - r[1]) <= 2 and abs(p[2] - r[2]) <= 2 for p in prev):
                runs.append(r)
        prev = cur
    return runs


def probe_groupbox_rects(rgb_arr, min_len: int = 60, top_n: int = 8) -> List[Dict[str, int]]:
    """Rects of thin-line frames (GroupBox / tab-page borders) as [{"x","y","w","h"}] sorted by (y, x).

    A 1-2px line pixel differs by 15..95 (gray level) from the background 2px away on both of its sides;
    horizontal/vertical runs >= min_len px are kept. A top edge pairs with the nearest lower horizontal edge of
    the same x-extent (+-2px); without one, a vertical edge starting at the top-left corner gives the height.
    """
    if np is None or rgb_arr is None or getattr(rgb_arr, "ndim", 0) != 3 or rgb_arr.shape[2] < 3:
        return []
    g = rgb_arr[:, :, :3].astype(np.int16).mean(axis=2)
    h, w = g.shape
    if h < 5 or w < 5:
        return []

    def line_mask(a):  # a: gray; lines run along axis 1 of the result
        m = np.zeros(a.shape, dtype=bool)
        up, dn = np.abs(a[2:-2] - a[:-4]), np.abs(a[2:-2] - a[4:])
        m[2:-2] = (up >= 15) & (up <= 95) & (dn >= 15) & (dn <= 95)
        return m

    hruns = _thin_line_runs(line_mask(g), min_len)
    vruns = _thin_line_runs(line_mask(g.T), min_len)  # (x, y_start, y_end)
    rects: List[Dict[str, int]] = []
    for (y0, xs, xe) in hruns:
        bottoms = [r for r in hruns if r[0] > y0 + 8 and abs(r[1] - xs) <= 2 and abs(r[2] - xe) <= 2]
        if bottoms:
            y1 = min(b[0] for b in bottoms)
        else:
            sides = [v for v in vruns if abs(v[0] - xs) <= 2 and abs(v[1] - y0) <= 2]
            if not sides:
                continue
            y1 = max(v[2] for v in sides)
        rect = {"x": xs, "y": y0, "w": xe - xs + 1, "h": y1 - y0 + 1}
        if rect["h"] >= 8 and not any(abs(r["x"] - rect["x"]) <= 2 and abs(r["y"] - rect["y"]) <= 2
                                      and abs(r["w"] - rect["w"]) <= 2 for r in rects):
            rects.append(rect)
    rects.sort(key=lambda r: (r["y"], r["x"]))
    return rects[:top_n]


LAYOUT_PAIR_MAX_DXY = 64  # max |dx|/|dy| (px) for a ref/cand box pair
LAYOUT_PAIR_MAX_DWH = 48  # max |dw|/|dh| (px) for a ref/cand box pair


def layout_box_probes(ref, cand) -> List[Dict[str, Any]]:
    """Pair each reference box with the nearest-centre candidate box of similar size (each used once)."""
    if np is None:
        return []
    rb = probe_groupbox_rects(np.asarray(ref))
    cb = probe_groupbox_rects(np.asarray(cand))
    used: set = set()
    out: List[Dict[str, Any]] = []
    for r in rb:
        rcx, rcy = r["x"] + r["w"] / 2.0, r["y"] + r["h"] / 2.0
        best, best_d = None, None
        for i, c in enumerate(cb):
            if i in used:
                continue
            if abs(c["w"] - r["w"]) > max(24, 0.25 * r["w"]) or abs(c["h"] - r["h"]) > max(24, 0.25 * r["h"]):
                continue
            # Wave 157: reject pairs too far apart to be the same element.
            if (abs(c["x"] - r["x"]) > LAYOUT_PAIR_MAX_DXY or abs(c["y"] - r["y"]) > LAYOUT_PAIR_MAX_DXY
                    or abs(c["w"] - r["w"]) > LAYOUT_PAIR_MAX_DWH or abs(c["h"] - r["h"]) > LAYOUT_PAIR_MAX_DWH):
                continue
            d = math.hypot(c["x"] + c["w"] / 2.0 - rcx, c["y"] + c["h"] / 2.0 - rcy)
            if best_d is None or d < best_d:
                best, best_d = i, d
        if best is None:
            continue
        used.add(best)
        c = cb[best]
        out.append({"reference": r, "candidate": c,
                    "delta_xywh": [c["x"] - r["x"], c["y"] - r["y"], c["w"] - r["w"], c["h"] - r["h"]]})
    return out


def layout_box_markdown(name: Optional[str], probes: List[Dict[str, Any]]) -> List[str]:
    who = f" {name}" if name else ""
    L = ["", f"## layout_box_probes{who}", "",
         "| # | ref (x,y,w x h) | cand (x,y,w x h) | delta [dx,dy,dw,dh] |", "|---|---|---|---|"]
    for i, p in enumerate(probes):
        r, c = p["reference"], p["candidate"]
        L.append(f"| {i} | {r['x']},{r['y']},{r['w']}x{r['h']} | {c['x']},{c['y']},{c['w']}x{c['h']} | "
                 f"{p['delta_xywh']} |")
    return L


def probe_markdown_line(name: Optional[str], probe: Dict[str, Any]) -> str:
    r, c, d = probe["reference"], probe["candidate"], probe["delta_xywh"]
    who = f"{name}: " if name else ""
    return (f"- primary_button_probe {who}ref=({r['x']},{r['y']},{r['w']}x{r['h']}) "
            f"cand=({c['x']},{c['y']},{c['w']}x{c['h']}) delta_xywh={d}")


def _image_tone(img) -> Dict[str, Any]:
    """Whole-image median/mean luminance (0-255) and per-channel median hex from PIL histograms."""
    hist = img.convert("L").histogram()
    total = max(1, sum(hist))
    mean = sum(i * c for i, c in enumerate(hist)) / total
    acc, median = 0, 0
    for i, c in enumerate(hist):
        acc += c
        if acc * 2 >= total:
            median = i
            break
    chans = []
    full = img.histogram()
    for ch in range(3):
        h = full[ch * 256:(ch + 1) * 256]
        t, run, med = max(1, sum(h)), 0, 0
        for i, c in enumerate(h):
            run += c
            if run * 2 >= t:
                med = i
                break
        chans.append(med)
    return {"median_luminance": median, "mean_luminance": round(mean, 2), "median_hex": _hex(chans)}


def audit(ref_path: str, cand_path: str, zones_path: Optional[str] = None,
          diff_png: Optional[str] = None, max_shift_px: int = 3,
          sub_bands: bool = False, crop_diff_zones_dir: Optional[str] = None,
          zones_override: Optional[Dict[str, List[float]]] = None,
          top_hotspots: int = 0, tolerance: int = TOL,
          hotspot_min_density: float = HOTSPOT_MIN_CELL_DENSITY,
          annotate_hotspots_dir: Optional[str] = None,
          annotate_name: Optional[str] = None,
          hotspot_border_margin: int = 8,
          profile_zones: Optional[List[str]] = None,
          probe_accent_rect: bool = False,
          probe_layout_boxes: bool = False,
          inner_inset_px: int = 0,
          detect_global_shift: bool = False) -> Dict[str, Any]:
    if Image is None:
        raise RuntimeError("Pillow is required (pip install pillow)")
    ref = Image.open(ref_path).convert("RGB")
    cand = Image.open(cand_path).convert("RGB")
    matched = ref.size == cand.size
    cand_cmp = cand if matched else cand.resize(ref.size, Image.Resampling.LANCZOS)
    zones = zones_override if zones_override else load_zones(zones_path)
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
    sub_zones = alignment_diagnostics(ref, cand_cmp, SUB_BANDS, max_shift_px) if sub_bands else {}
    exported_strips: List[Dict[str, Any]] = []
    if crop_diff_zones_dir:
        exported_strips = export_zone_strips(ref, cand_cmp, zones, crop_diff_zones_dir)
        if sub_bands:
            exported_strips += export_zone_strips(ref, cand_cmp, SUB_BANDS, crop_diff_zones_dir, "sub_")
    hotspots = find_hotspots(ref, cand_cmp, top_hotspots, tolerance, min_density=hotspot_min_density,
                             border_margin=hotspot_border_margin)
    annotated = None
    if annotate_hotspots_dir and hotspots:
        annotated = export_hotspot_overlay(ref, cand_cmp, hotspots, annotate_hotspots_dir,
                                           annotate_name or Path(cand_path).stem)
    extra = {"annotated_hotspot_png": annotated} if annotated else {}
    if top_hotspots > 0:
        extra["hotspot_border_margin"] = hotspot_border_margin
    if profile_zones:
        extra["zone_profiles"] = profile_zone_pixels(ref, cand_cmp, zones, profile_zones, tolerance)
    if np is not None:
        extra["top_diff_regions"] = compute_top_diff_regions(ref, cand_cmp, tolerance=tolerance)
    if detect_global_shift:
        extra["global_shift"] = _estimate_global_shift(np.asarray(ref), np.asarray(cand_cmp))
    if probe_accent_rect:
        pb = primary_button_probe(ref, cand_cmp)
        if pb:
            extra["primary_button_probe"] = pb
    if probe_layout_boxes:
        extra["layout_box_probes"] = layout_box_probes(ref, cand_cmp)
    inner = compute_inner_metrics(ref, cand_cmp, inner_inset_px)
    if inner:
        extra["inner_metrics"] = inner
    return {
        **extra,
        "worst_regions_top3": compute_worst_regions(ref, cand_cmp, zones, zones_out),
        "window_frame_diagnostics": window_frame_diagnostics(ref, cand_cmp, tolerance),
        "hotspot_min_density": hotspot_min_density,
        "top_hotspots": hotspots,
        "hotspot_tolerance": tolerance,
        "exported_zone_strips": exported_strips,
        "max_shift_px": max_shift_px,
        "sub_zones": sub_zones,
        "alignment_diagnostics": align,
        "alignment_suggestions": alignment_suggestions(align),
        "reference_png": Path(ref_path).name,
        "candidate_png": Path(cand_path).name,
        "backend": backend,
        "tolerance": TOL,
        "reference_size": list(ref.size),
        "candidate_size": list(cand.size),
        "dimension_delta_px": [cand.size[0] - ref.size[0], cand.size[1] - ref.size[1]],
        "resolution_matched": matched,
        "reference_tone": _image_tone(ref),
        "candidate_tone": _image_tone(cand),
        "resized_for_comparison": not matched,
        "mean_abs_rgb_diff": round(float(mad), 4),
        "rgb_similarity_pct": round(100.0 * (1 - mad / 255.0), 4),
        "pixel_match_within_tol_pct": round(float(match), 4),
        "edge_similarity_pct": round(float(edge), 4),
        "zones": zones_out,
        "color_calibration_suggestions": suggestions,
        "worst_zones": [{"zone": k, "rgb_similarity_pct": zones_out[k]["rgb_similarity_pct"]} for k in worst],
    }


def _estimate_global_shift(ref_arr, cand_arr, max_shift: int = 8) -> Dict[str, Any]:
    """Find the RGB-similarity-improving global pixel shift over the common interior."""
    if np is None:
        raise RuntimeError("numpy is required for global shift detection")
    ra = np.asarray(ref_arr, dtype="int16")[:, :, :3]
    ca = np.asarray(cand_arr, dtype="int16")[:, :, :3]
    if ra.shape != ca.shape or ra.ndim != 3 or ra.shape[0] < 1 or ra.shape[1] < 1:
        raise ValueError("global shift detection requires equal non-empty RGB image dimensions")
    h, w = ra.shape[:2]
    radius = min(max(0, int(max_shift)), 12, max(0, (min(h, w) - 1) // 2))

    def similarity(dx: int, dy: int) -> float:
        x0, x1 = max(0, -dx), min(w, w - dx)
        y0, y1 = max(0, -dy), min(h, h - dy)
        if x1 <= x0 or y1 <= y0:
            return 0.0
        diff = np.abs(ra[y0:y1, x0:x1] - ca[y0 + dy:y1 + dy, x0 + dx:x1 + dx])
        return 100.0 * (1.0 - float(diff.mean()) / 255.0)

    best_dx, best_dy, before = 0, 0, similarity(0, 0)
    after = before
    for dy in range(-radius, radius + 1):
        for dx in range(-radius, radius + 1):
            score = similarity(dx, dy)
            if score > after + 1e-9:
                best_dx, best_dy, after = dx, dy, score
    return {"dx_px": best_dx, "dy_px": best_dy, "rgb_before_pct": round(before, 4),
            "rgb_after_pct": round(after, 4), "rgb_gain_pct": round(after - before, 4)}


def _global_shift_finding(shift: Dict[str, Any]) -> Optional[str]:
    if (abs(shift["dx_px"]) >= 2 or abs(shift["dy_px"]) >= 2) and shift["rgb_gain_pct"] >= 0.5:
        return (f"global_shift: Entire screen shifted by dx={shift['dx_px']}, dy={shift['dy_px']} px; "
                f"RGB {shift['rgb_before_pct']}% -> {shift['rgb_after_pct']}%")
    return None



def find_hotspots(ref, cand, top_n: int, tolerance: int = TOL,
                  cell: int = HOTSPOT_CELL_PX,
                  min_density: float = HOTSPOT_MIN_CELL_DENSITY,
                  border_margin: int = 8) -> List[Dict[str, Any]]:
    """Rank 4-connected clusters of differing grid cells by diff energy (sum of max-channel abs diff).

    The outer ``border_margin`` pixels on all 4 edges are ignored so OS window-border differences
    cannot chain the frame into one whole-image hotspot."""
    if np is None or top_n <= 0:
        return []
    r = np.asarray(ref, dtype="int16")
    c = np.asarray(cand, dtype="int16")
    d = np.abs(r - c).max(axis=2)
    mask = d > tolerance
    h, w = mask.shape
    m = border_margin
    if m > 0 and h > 2 * m and w > 2 * m:
        mask[:m, :] = False
        mask[-m:, :] = False
        mask[:, :m] = False
        mask[:, -m:] = False
    gh, gw = -(-h // cell), -(-w // cell)
    padded = np.zeros((gh * cell, gw * cell), dtype=bool)
    padded[:h, :w] = mask
    counts = padded.reshape(gh, cell, gw, cell).sum(axis=(1, 3))
    active = counts >= max(1, int(math.ceil(min_density * cell * cell)))
    seen = np.zeros_like(active)
    comps: List[Tuple[int, int, int, int]] = []
    for sy, sx in zip(*np.nonzero(active)):
        if seen[sy, sx]:
            continue
        seen[sy, sx] = True
        stack = [(int(sy), int(sx))]
        y0 = y1 = int(sy)
        x0 = x1 = int(sx)
        while stack:
            cy, cx = stack.pop()
            y0, y1, x0, x1 = min(y0, cy), max(y1, cy), min(x0, cx), max(x1, cx)
            for ny, nx in ((cy - 1, cx), (cy + 1, cx), (cy, cx - 1), (cy, cx + 1)):
                if 0 <= ny < gh and 0 <= nx < gw and active[ny, nx] and not seen[ny, nx]:
                    seen[ny, nx] = True
                    stack.append((ny, nx))
        comps.append((y0, y1, x0, x1))
    spots: List[Dict[str, Any]] = []
    for cy0, cy1, cx0, cx1 in comps:
        py0, py1 = cy0 * cell, min(h, (cy1 + 1) * cell)
        px0, px1 = cx0 * cell, min(w, (cx1 + 1) * cell)
        sub = mask[py0:py1, px0:px1]
        rows, cols = np.nonzero(sub.any(axis=1))[0], np.nonzero(sub.any(axis=0))[0]
        by0, by1 = py0 + int(rows[0]), py0 + int(rows[-1]) + 1
        bx0, bx1 = px0 + int(cols[0]), px0 + int(cols[-1]) + 1
        bd = d[by0:by1, bx0:bx1]
        area = (bx1 - bx0) * (by1 - by0)
        mad = float(bd.mean())
        rmed = np.median(r[by0:by1, bx0:bx1].reshape(-1, 3), axis=0)
        cmed = np.median(c[by0:by1, bx0:bx1].reshape(-1, 3), axis=0)
        spots.append({
            "bbox": [bx0, by0, bx1 - bx0, by1 - by0],
            "area_px": int(area),
            "diff_pixels": int(mask[by0:by1, bx0:bx1].sum()),
            "mean_abs_diff": round(mad, 4),
            "diff_energy": round(mad * area, 2),
            "ref_median_hex": _hex(rmed),
            "cand_median_hex": _hex(cmed),
        })
    spots.sort(key=lambda s: s["diff_energy"], reverse=True)
    return spots[:top_n]


SEPARATOR_RGB = (0x00, 0xFF, 0x88)
SEPARATOR_PX = 2


def export_zone_strips(ref, cand, zones: Dict[str, List[float]], out_dir: str,
                       prefix: str = "") -> List[Dict[str, Any]]:
    """Write <prefix><zone>_strip.png: Reference / Candidate / 4x abs diff stacked vertically."""
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    w, h = ref.size
    exported: List[Dict[str, Any]] = []
    for name, (y0f, y1f) in zones.items():
        y0 = max(0, min(h - 1, int(round(y0f * h))))
        y1 = max(y0 + 1, min(h, int(round(y1f * h))))
        box = (0, y0, w, y1)
        r, c = ref.crop(box), cand.crop(box)
        amp = ImageChops.difference(r, c).point(lambda v: min(255, v * 4))
        zh = y1 - y0
        sheet = Image.new("RGB", (w, zh * 3 + SEPARATOR_PX * 2), SEPARATOR_RGB)
        sheet.paste(r, (0, 0))
        sheet.paste(c, (0, zh + SEPARATOR_PX))
        sheet.paste(amp, (0, 2 * (zh + SEPARATOR_PX)))
        fname = f"{prefix}{name}_strip.png"
        sheet.save(d / fname)
        exported.append({"zone": f"{prefix}{name}", "file": fname, "size": list(sheet.size)})
    return exported


HOTSPOT_COLORS = [(255, 64, 64), (255, 160, 0), (255, 235, 0), (0, 220, 120), (0, 190, 255),
                  (80, 120, 255), (200, 80, 255), (255, 80, 200)]


def export_hotspot_overlay(ref, cand, spots: List[Dict[str, Any]], out_dir: str, name: str) -> str:
    """Write <name>_hotspots.png: Reference | Candidate | 4x diff, with numbered boxes on the last two."""
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    w, h = ref.size
    amp = ImageChops.difference(ref, cand).point(lambda v: min(255, v * 4))
    sheet = Image.new("RGB", (w * 3 + SEPARATOR_PX * 2, h), SEPARATOR_RGB)
    sheet.paste(ref, (0, 0))
    sheet.paste(cand, (w + SEPARATOR_PX, 0))
    sheet.paste(amp, (2 * (w + SEPARATOR_PX), 0))
    draw = ImageDraw.Draw(sheet)
    for i, s in enumerate(spots, 1):
        x, y, bw, bh = s["bbox"]
        col = HOTSPOT_COLORS[(i - 1) % len(HOTSPOT_COLORS)]
        for panel in (1, 2):
            ox = panel * (w + SEPARATOR_PX)
            draw.rectangle([ox + x, y, ox + x + bw - 1, y + bh - 1], outline=col, width=2)
            label = f"#{i}"
            tw = 8 * len(label) + 4
            ty = y - 12 if y >= 12 else y
            draw.rectangle([ox + x, ty, ox + x + tw, ty + 11], fill=col)
            draw.text((ox + x + 2, ty), label, fill=(0, 0, 0))
    fname = f"{name}_hotspots.png"
    sheet.save(d / fname)
    return str(d / fname)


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


def hotspot_rows(spots: List[Dict[str, Any]]) -> List[str]:
    L = ["| # | bbox [x,y,w,h] | area px | diff px | mean abs diff | energy | ref median | cand median |",
         "|---|---|---|---|---|---|---|---|"]
    for i, s in enumerate(spots, 1):
        L.append(f"| {i} | {s['bbox']} | {s['area_px']} | {s['diff_pixels']} | {s['mean_abs_diff']} | "
                 f"{s['diff_energy']} | {s['ref_median_hex']} | {s['cand_median_hex']} |")
    return L


DELTA_EPS = 5e-5  # deltas are rounded to 4 decimals; anything below counts as unchanged
# (delta key, source key, higher_is_better)
_DELTA_METRICS = [
    ("delta_rgb_similarity_pct", "rgb_similarity_pct", True),
    ("delta_pixel_match_within_tol_pct", "pixel_match_within_tol_pct", True),
    ("delta_edge_similarity_pct", "edge_similarity_pct", True),
    ("delta_mean_abs_diff", "mean_abs_rgb_diff", False),
]


def _top1_energy(r: Dict[str, Any]) -> Optional[float]:
    spots = r.get("top_hotspots") or []
    return float(spots[0]["diff_energy"]) if spots and "diff_energy" in spots[0] else None


def _metric_delta(cur: Dict[str, Any], base: Dict[str, Any], with_edge: bool = True,
                  with_hotspot: bool = False) -> Dict[str, Any]:
    """cur - base for the shared metrics; a metric missing on either side is omitted."""
    out: Dict[str, Any] = {}
    verdicts: List[str] = []
    for dkey, skey, higher_better in _DELTA_METRICS:
        if dkey == "delta_edge_similarity_pct" and not with_edge:
            continue
        if cur.get(skey) is None or base.get(skey) is None:
            continue
        d = round(float(cur[skey]) - float(base[skey]), 4)
        out[dkey] = d
        if abs(d) >= DELTA_EPS:
            verdicts.append("improved" if (d > 0) == higher_better else "regressed")
    if with_hotspot:
        c, b = _top1_energy(cur), _top1_energy(base)
        if c is not None and b is not None:
            d = round(c - b, 4)
            out["delta_top1_hotspot_energy"] = d
            if abs(d) >= DELTA_EPS:
                verdicts.append("improved" if d < 0 else "regressed")
    if "regressed" in verdicts and "improved" in verdicts:
        out["verdict"] = "mixed"
    elif "regressed" in verdicts:
        out["verdict"] = "regressed"
    elif "improved" in verdicts:
        out["verdict"] = "improved"
    else:
        out["verdict"] = "unchanged"
    return out


def load_baseline(path: str) -> Dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("baseline report must be a JSON object")
    return data


def apply_baseline_single(report: Dict[str, Any], base: Dict[str, Any]) -> None:
    """Attach delta_vs_baseline (overall + per zone) to a single-pair report."""
    if base.get("mode") == "batch":
        raise ValueError("baseline is a batch report but this run is a single pair; use --pairs-json")
    d = _metric_delta(report, base, with_hotspot=True)
    zones: Dict[str, Any] = {}
    for k, z in (report.get("zones") or {}).items():
        bz = (base.get("zones") or {}).get(k)
        if bz:
            zones[k] = _metric_delta(z, bz, with_edge=False)
    d["zones"] = zones
    report["delta_vs_baseline"] = d


def apply_baseline_batch(report: Dict[str, Any], base: Dict[str, Any]) -> None:
    """Attach per-screen (+ per-zone for cad_main) and summary delta_vs_baseline to a batch report."""
    if base.get("mode") != "batch":
        raise ValueError("baseline is not a batch report; use a report produced with --pairs-json")
    base_screens = {s.get("name"): s for s in base.get("screens", [])}
    matched, missing = 0, []
    agg: Dict[str, List[float]] = {}
    verdicts: Dict[str, int] = {}
    for sc in report["screens"]:
        bs = base_screens.get(sc["name"])
        if bs is None:
            missing.append(sc["name"])
            sc["delta_vs_baseline"] = None
            continue
        matched += 1
        d = _metric_delta(sc, bs, with_hotspot=True)
        zd: Dict[str, Any] = {}
        if sc.get("zones_mode") == "cad_main":
            for k, z in sc["zones"].items():
                bz = (bs.get("zones") or {}).get(k)
                if bz:
                    zd[k] = _metric_delta(z, bz, with_edge=False)
        d["zones"] = zd
        sc["delta_vs_baseline"] = d
        verdicts[d["verdict"]] = verdicts.get(d["verdict"], 0) + 1
        for key, val in d.items():
            if key.startswith("delta_"):
                agg.setdefault(key, []).append(val)
    summ: Dict[str, Any] = {"matched_screens": matched, "unmatched_screens": missing,
                            "verdict_counts": verdicts}
    for key, vals in agg.items():
        summ["mean_" + key] = round(sum(vals) / len(vals), 4)
    sb, sc_ = base.get("summary", {}), report["summary"]
    for key in ("mean_rgb_similarity_pct", "min_rgb_similarity_pct", "mean_edge_similarity_pct"):
        if key in sb and key in sc_:
            summ["delta_" + key] = round(float(sc_[key]) - float(sb[key]), 4)
    report["summary"]["delta_vs_baseline"] = summ


def _fmt_delta(v: Any, higher_better: bool = True) -> str:
    if v is None:
        return "n/a"
    if abs(v) < DELTA_EPS:
        return "0.00 ="
    mark = "OK" if (v > 0) == higher_better else "REGRESS"
    return f"{v:+.2f} {mark}"


def delta_table(rows: List[Tuple[str, Dict[str, Any]]]) -> List[str]:
    L = ["| item | rgb % | match % | edge % | mean abs diff | top1 hotspot energy | verdict |",
         "|---|---|---|---|---|---|---|"]
    for name, d in rows:
        L.append(f"| {name} | {_fmt_delta(d.get('delta_rgb_similarity_pct'))} | "
                 f"{_fmt_delta(d.get('delta_pixel_match_within_tol_pct'))} | "
                 f"{_fmt_delta(d.get('delta_edge_similarity_pct'))} | "
                 f"{_fmt_delta(d.get('delta_mean_abs_diff'), False)} | "
                 f"{_fmt_delta(d.get('delta_top1_hotspot_energy'), False)} | {d.get('verdict', 'n/a')} |")
    return L


def delta_markdown_single(d: Dict[str, Any]) -> List[str]:
    rows = [("overall", d)] + [(f"zone:{k}", zd) for k, zd in d.get("zones", {}).items()]
    return ["", "## Delta vs Baseline", ""] + delta_table(rows)


def delta_markdown_batch(r: Dict[str, Any]) -> List[str]:
    summ = r["summary"].get("delta_vs_baseline")
    if summ is None:
        return []
    L = ["", "## Delta vs Baseline", "",
         f"- matched screens: {summ['matched_screens']}; unmatched: {summ['unmatched_screens'] or 'none'}",
         f"- verdicts: {summ['verdict_counts'] or 'none'}", ""]
    rows: List[Tuple[str, Dict[str, Any]]] = []
    for sc in r["screens"]:
        d = sc.get("delta_vs_baseline")
        if d:
            rows.append((sc["name"], d))
            rows += [(f"{sc['name']} / {k}", zd) for k, zd in d.get("zones", {}).items()]
    return L + delta_table(rows)


_BASELINE_METRICS = (("rgb", "rgb_similarity_pct"), ("match", "pixel_match_within_tol_pct"),
                     ("edge", "edge_similarity_pct"))


def _screen_metrics(s: Dict[str, Any]) -> Optional[Dict[str, float]]:
    """rgb/match/edge percentages of a manifest (flat) or batch (``overall``) screen entry, else None."""
    if s.get("status", "ok") != "ok":
        return None
    m = s.get("overall") if isinstance(s.get("overall"), dict) else s
    try:
        return {k: float(m[src]) for k, src in _BASELINE_METRICS}
    except (KeyError, TypeError, ValueError):
        return None


def apply_baseline_manifest(report: Dict[str, Any], base: Dict[str, Any]) -> None:
    """Attach ``baseline_delta`` (overall + per-screen by name) to a manifest/capture-manifest report.

    The baseline may be a previous manifest report (``per_screen``/``screen_id``) or a batch report
    (``screens``/``name``); screens are matched by name and each matched entry also gets ``baseline_delta``.
    """
    base_rows = base.get("per_screen") if isinstance(base.get("per_screen"), list) else base.get("screens")
    if not isinstance(base_rows, list):
        raise ValueError("baseline report has neither 'per_screen' nor 'screens'")
    base_by_name: Dict[Any, Dict[str, float]] = {}
    for s in base_rows:
        m = _screen_metrics(s) if isinstance(s, dict) else None
        if m is not None:
            base_by_name[s.get("screen_id") or s.get("name")] = m
    per_screen: Dict[str, Dict[str, float]] = {}
    unmatched: List[str] = []
    for s in report["per_screen"]:
        name = s.get("screen_id")
        cur, old = _screen_metrics(s), base_by_name.get(name)
        if cur is None:
            continue
        if old is None:
            unmatched.append(name)
            continue
        d = {f"{k}_delta": round(cur[k] - old[k], 4) for k, _ in _BASELINE_METRICS}
        s["baseline_delta"] = d
        per_screen[name] = d
    overall: Dict[str, Optional[float]] = {}
    summ = base.get("summary") if isinstance(base.get("summary"), dict) else {}
    for k, src in _BASELINE_METRICS:
        key = f"mean_{src}"
        cur_v = report.get(key)
        old_v = base.get(key, summ.get(key))
        if old_v is None and base_by_name:
            old_v = sum(m[k] for m in base_by_name.values()) / len(base_by_name)
        overall[f"mean_{src}_delta"] = (round(float(cur_v) - float(old_v), 4)
                                        if cur_v is not None and old_v is not None else None)
    report["baseline_delta"] = {**overall, "matched_screens": len(per_screen),
                                "unmatched_screens": unmatched, "per_screen": per_screen}


def _signed(v: Any) -> str:
    return "n/a" if v is None else f"{v:+.4f}"


def baseline_delta_markdown(r: Dict[str, Any]) -> List[str]:
    """Concise ``## Delta vs Baseline`` section for manifest reports (empty without a baseline)."""
    bd = r.get("baseline_delta")
    if not bd:
        return []
    L = ["", "## Delta vs Baseline", "",
         f"- mean_rgb_similarity_delta: {_signed(bd.get('mean_rgb_similarity_pct_delta'))}",
         f"- mean_pixel_match_within_tol_delta: {_signed(bd.get('mean_pixel_match_within_tol_pct_delta'))}",
         f"- mean_edge_similarity_delta: {_signed(bd.get('mean_edge_similarity_pct_delta'))}",
         f"- matched screens: {bd['matched_screens']}; unmatched: {bd['unmatched_screens'] or 'none'}", "",
         "| screen | rgb delta | match delta | edge delta |", "|---|---|---|---|"]
    for name, d in bd["per_screen"].items():
        L.append(f"| {name} | {_signed(d['rgb_delta'])} | {_signed(d['match_delta'])} | "
                 f"{_signed(d['edge_delta'])} |")
    return L


def size_mismatch_line(ref_size: List[int], cand_size: List[int], delta: List[int]) -> str:
    return (f"size mismatch: candidate {cand_size[0]}x{cand_size[1]} vs reference {ref_size[0]}x{ref_size[1]} "
            f"(dw={delta[0]:+d}px, dh={delta[1]:+d}px)")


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
    hdr = ["| Zone | Base Edge % | best_dx_px | best_dy_px | Shifted Edge % | Gain % | rgb_gain_pct |",
           "|---|---|---|---|---|---|---|"]

    def rows(diag):
        for k, d in diag.items():
            L.append(f"| {k} | {d['base_edge_similarity_pct']} | {d.get('best_dx_px', 0):+d} | "
                     f"{d['best_dy_px']:+d} | {d['best_edge_similarity_pct']} | {d['edge_gain_pct']} | "
                     f"{d.get('rgb_gain_pct', 0.0)} |")

    L += ["", "## 2D Alignment Shift Diagnostics", ""] + hdr
    rows(r.get("alignment_diagnostics", {}))
    if not r.get("alignment_diagnostics"):
        L.append("| (disabled or numpy unavailable) | | | | | | |")
    if r.get("sub_zones"):
        L += ["", "## Fine-Grained Sub-Band Diagnostics", ""] + hdr
        rows(r["sub_zones"])
    for sg in r.get("alignment_suggestions", []):
        L.append(f"- {sg['recommendation']}")
    if r.get("dimension_delta_px", [0, 0]) != [0, 0]:
        L.append("- " + size_mismatch_line(r["reference_size"], r["candidate_size"], r["dimension_delta_px"]))
    L += window_frame_markdown(r.get("window_frame_diagnostics", {}))
    if r.get("primary_button_probe"):
        L.append(probe_markdown_line(None, r["primary_button_probe"]))
    if r.get("layout_box_probes"):
        L += layout_box_markdown(None, r["layout_box_probes"])
    if r.get("inner_metrics"):
        L += inner_markdown([{"name": "single", "inner_metrics": r["inner_metrics"]}], {})
    if r.get("global_shift"):
        finding = _global_shift_finding(r["global_shift"])
        if finding:
            if "## Per-Screen Actionable Findings" in L:
                L += [f"- {finding}"]
            else:
                L += ["", "## Global Shift", "", f"- {finding}"]
    if r.get("top_hotspots"):
        L += ["", "## Top Diff Hotspots", ""] + hotspot_rows(r["top_hotspots"])
    L += ["", "Worst zones: " + ", ".join(f"{w['zone']} ({w['rgb_similarity_pct']})" for w in r["worst_zones"]), ""]
    if r.get("zone_profiles"):
        L += profile_markdown(r["zone_profiles"]) + [""]
    if r.get("delta_vs_baseline"):
        L += delta_markdown_single(r["delta_vs_baseline"]) + [""]
    return "\n".join(L)


FULL_FRAME_ZONES: Dict[str, List[float]] = {"full_frame": [0.0, 1.0]}
MAIN_WINDOW_MIN_W, MAIN_WINDOW_MIN_H = 1200, 700


def _resolve_zone_mode(mode: str, ref_size: Tuple[int, int]) -> Tuple[str, Dict[str, List[float]]]:
    mode = (mode or "auto").lower()
    if mode == "auto":
        big = ref_size[0] >= MAIN_WINDOW_MIN_W and ref_size[1] >= MAIN_WINDOW_MIN_H
        mode = "cad_main" if big else "none"
    if mode == "cad_main":
        return mode, dict(DEFAULT_ZONES)
    if mode == "none":
        return mode, dict(FULL_FRAME_ZONES)
    raise ValueError(f"unknown zones mode {mode!r} (expected auto, none or cad_main)")


def load_pairs(path: str) -> List[Dict[str, Any]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("pairs") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        raise ValueError("pairs JSON must be a non-empty list or {\"pairs\": [...]}")
    for i, it in enumerate(items):
        if not isinstance(it, dict) or not it.get("reference") or not it.get("candidate"):
            raise ValueError(f"pair #{i} needs 'reference' and 'candidate'")
    return items


def primary_button_alignment_counts(screens: List[Dict[str, Any]]) -> Dict[str, int]:
    """Aligned/total primary-button probes; aligned means abs(dx)<=1 and abs(dy)<=1. Empty when none probed.

    Screens with ``zone_preset == "main"`` are skipped: main windows have no modal OK/default primary button."""
    deltas = []
    for s in screens:
        if isinstance(s, dict) and s.get("zone_preset") == "main":
            continue
        pbp =s.get("primary_button_probe") if isinstance(s, dict) else None
        d = pbp.get("delta_xywh") if isinstance(pbp, dict) else None
        if isinstance(d, (list, tuple)) and len(d) >= 2:
            deltas.append(d)
    if not deltas:
        return {}
    aligned = sum(1 for d in deltas if abs(d[0]) <= 1 and abs(d[1]) <= 1)
    return {"primary_buttons_aligned_count": aligned,
            "zero_shift_primary_buttons_count": aligned,
            "primary_buttons_total_count": len(deltas),
            "total_primary_buttons_count": len(deltas)}


def layout_box_alignment_counts(screens: List[Dict[str, Any]]) -> Dict[str, int]:
    """Aligned/total matched layout boxes across screens; aligned means abs(dx)<=1 and abs(dy)<=1. Empty when none."""
    total = aligned = 0
    for s in screens:
        probes = s.get("layout_box_probes") if isinstance(s, dict) else None
        if not isinstance(probes, list):
            continue
        for p in probes:
            d = p.get("delta_xywh") if isinstance(p, dict) else None
            if isinstance(d, (list, tuple)) and len(d) >= 2:
                total += 1
                if abs(d[0]) <= 1 and abs(d[1]) <= 1:
                    aligned += 1
    if total <= 0:
        return {}
    return {"layout_boxes_aligned_count": aligned, "layout_boxes_total_count": total}


def audit_batch(pairs_path: str, max_shift_px: int = 3, diff_dir: Optional[str] = None,
                top_hotspots: int = 0, tolerance: int = TOL,
                hotspot_min_density: float = HOTSPOT_MIN_CELL_DENSITY,
                annotate_hotspots_dir: Optional[str] = None,
                hotspot_border_margin: int = 8,
                probe_accent_rect: bool = False,
                probe_layout_boxes: bool = False,
                inner_inset_px: int = 0, detect_global_shift: bool = False) -> Dict[str, Any]:
    screens: List[Dict[str, Any]] = []
    for i, it in enumerate(load_pairs(pairs_path)):
        name = str(it.get("name") or f"screen_{i}")
        with Image.open(it["reference"]) as im:
            ref_size = im.size
        mode, zones = _resolve_zone_mode(str(it.get("zones", "auto")), ref_size)
        sub = bool(it.get("sub_bands", False)) and mode == "cad_main"
        diff_png = str(Path(diff_dir) / f"{name}_diff.png") if diff_dir else None
        rep = audit(it["reference"], it["candidate"], None, diff_png, max_shift_px, sub,
                    zones_override=zones, top_hotspots=top_hotspots, tolerance=tolerance,
                    hotspot_min_density=hotspot_min_density,
                    annotate_hotspots_dir=annotate_hotspots_dir, annotate_name=name,
                    hotspot_border_margin=hotspot_border_margin,
                    probe_accent_rect=probe_accent_rect,
                    probe_layout_boxes=probe_layout_boxes,
                    inner_inset_px=inner_inset_px, detect_global_shift=detect_global_shift)
        rep["name"] = name
        rep["worst_zone_shifts"] = worst_zone_shifts(rep.get("zones"), rep.get("alignment_diagnostics"))
        rep["reference"] = it["reference"]
        rep["candidate"] = it["candidate"]
        rep["zones_mode"] = mode
        rep["size_match"] = rep["resolution_matched"]
        rep["resized"] = rep["resized_for_comparison"]
        rep["overall"] = {
            "rgb_similarity_pct": rep["rgb_similarity_pct"],
            "pixel_match_within_tol_pct": rep["pixel_match_within_tol_pct"],
            "edge_similarity_pct": rep["edge_similarity_pct"],
            "mean_abs_rgb_diff": rep["mean_abs_rgb_diff"],
        }
        screens.append(rep)
    rgb = [s["overall"]["rgb_similarity_pct"] for s in screens]
    edge = [s["overall"]["edge_similarity_pct"] for s in screens]
    worst = min(screens, key=lambda s: s["overall"]["rgb_similarity_pct"])
    return {
        "mode": "batch",
        "summary": {
            "screen_count": len(screens),
            "mean_rgb_similarity_pct": round(sum(rgb) / len(rgb), 4),
            "min_rgb_similarity_pct": round(min(rgb), 4),
            "worst_screen": worst["name"],
            "mean_edge_similarity_pct": round(sum(edge) / len(edge), 4),
            "size_matched_count": sum(1 for s in screens if s["size_match"]),
            **primary_button_alignment_counts(screens),
            **layout_box_alignment_counts(screens),
            **inner_summary(screens, inner_inset_px),
        },
        "screens": screens,
    }


def load_manifest(path: str) -> List[Dict[str, Any]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items = raw.get("screens") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        raise ValueError("batch manifest must be a non-empty list or {\"screens\": [...]}")
    return items


def _manifest_path(base_dir: Path, value: str) -> str:
    """Resolve a manifest path: as given if absolute/existing, else relative to the manifest directory."""
    p = Path(value)
    if p.is_absolute() or p.exists():
        return str(p)
    alt = base_dir / p
    return str(alt) if alt.exists() else str(p)


def build_capture_entries(capture_manifest: str, reference_map: str) -> List[Dict[str, Any]]:
    """Join a live-capture manifest's ``screen_inventory`` with a reference map into manifest entries.

    Only inventory entries whose ``name`` is in the map are audited. Relative reference (and zones-path)
    values resolve against the map file's directory; relative ``out_png`` against the capture manifest's.
    """
    cap_path = Path(capture_manifest).resolve()
    map_path = Path(reference_map).resolve()
    cap = json.loads(cap_path.read_text(encoding="utf-8"))
    rmap = json.loads(map_path.read_text(encoding="utf-8"))
    inv = cap.get("screen_inventory") if isinstance(cap, dict) else None
    if not isinstance(inv, list):
        raise ValueError("capture manifest must contain a 'screen_inventory' list")
    if not isinstance(rmap, dict):
        raise ValueError("reference map must be a JSON object mapping screen name -> reference")

    def resolve(base: Path, value: str) -> str:
        p = Path(value)
        return str(p if p.is_absolute() else base / p)

    entries: List[Dict[str, Any]] = []
    for s in inv:
        name = s.get("name") if isinstance(s, dict) else None
        if name is None or name not in rmap:
            continue
        spec = rmap[name]
        if isinstance(spec, str):
            spec = {"reference": spec}
        if not isinstance(spec, dict) or not spec.get("reference"):
            raise ValueError(f"reference map entry '{name}' needs a reference path")
        if not s.get("out_png"):
            raise ValueError(f"screen_inventory entry '{name}' has no out_png")
        e: Dict[str, Any] = {"screen_id": str(name),
                             "reference": resolve(map_path.parent, str(spec["reference"])),
                             "candidate": resolve(cap_path.parent, str(s["out_png"]))}
        if spec.get("zone_preset"):
            e["zone_preset"] = spec["zone_preset"]
        if isinstance(spec.get("zones"), dict):
            e["zones"] = spec["zones"]
        elif isinstance(spec.get("zones"), str) and spec["zones"]:
            e["zones"] = resolve(map_path.parent, spec["zones"])
        if spec.get("align_search_radius") is not None:
            e["align_search_radius"] = spec["align_search_radius"]
        entries.append(e)
    if not entries:
        raise ValueError("no screen_inventory name matched the reference map")
    return entries


def _norm_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def reference_coverage(dirs: List[str], compared: set) -> Dict[str, Any]:
    """Compare ``*.png`` files (non-recursive) in each dir with the set of normalized compared reference paths."""
    inventory: Dict[str, str] = {}
    for d in dirs:
        root = Path(d)
        if not root.is_dir():
            raise ValueError(f"--reference-inventory-dir is not a directory: {d}")
        for f in root.iterdir():
            if f.is_file() and f.suffix.lower() == ".png":
                inventory.setdefault(_norm_path(str(f)), f.name)
    covered = [k for k in inventory if k in compared]
    uncovered = sorted(inventory[k] for k in inventory if k not in compared)
    total = len(inventory)
    return {
        "total_reference_pngs": total,
        "covered_count": len(covered),
        "uncovered_count": len(uncovered),
        "coverage_pct": round(100.0 * len(covered) / total, 2) if total else 0.0,
        "uncovered_files": uncovered,
    }


def audit_manifest(manifest_path: Optional[str], max_shift_px: int = 3, top_hotspots: int = 0,
                   tolerance: int = TOL, hotspot_min_density: float = HOTSPOT_MIN_CELL_DENSITY,
                   hotspot_border_margin: int = 8, annotate_hotspots_dir: Optional[str] = None,
                   diff_dir: Optional[str] = None, zone_preset: str = "main",
                   entries: Optional[List[Dict[str, Any]]] = None,
                   emit_diff_dir: Optional[str] = None,
                   probe_accent_rect: bool = False,
                   probe_layout_boxes: bool = False,
                   inner_inset_px: int = 0,
                   reference_inventory_dirs: Optional[List[str]] = None,
                   detect_global_shift: bool = False) -> Dict[str, Any]:
    """Run the single-pair audit() for every manifest entry; per-screen failures are recorded, not raised.

    ``reference_inventory_dirs`` (optional) adds ``reference_coverage``: the non-recursive ``*.png`` files in
    those directories versus the reference PNGs actually compared (successful entries) in this run.

    ``emit_diff_dir`` (created on demand) receives ``<screen>_diff.png`` for every audited screen and each
    per_screen entry records its ``diff_image`` path.

    An entry's ``zone_preset`` ("main"|"dialog") overrides ``zone_preset``; explicit ``zones`` win over both.
    ``entries`` supplies pre-built entries (absolute paths) instead of reading ``manifest_path``.
    """
    base_dir = Path(manifest_path).resolve().parent if manifest_path else Path.cwd()
    per_screen: List[Dict[str, Any]] = []
    compared_refs: set = set()
    failed = 0
    for i, it in enumerate(entries if entries is not None else load_manifest(manifest_path)):
        sid = str(it.get("screen_id") or f"screen_{i}") if isinstance(it, dict) else f"screen_{i}"
        try:
            if not isinstance(it, dict) or not it.get("reference") or not it.get("candidate"):
                raise ValueError("entry needs 'reference' and 'candidate'")
            zraw = it.get("zones")
            zones = None
            if isinstance(zraw, dict):
                zones = parse_zones(zraw)
            elif isinstance(zraw, str) and zraw:
                zones = load_zones(_manifest_path(base_dir, zraw))
            eff_preset = str(it.get("zone_preset") or zone_preset or "") or None
            if zones is None:
                zones = preset_zones(eff_preset or zone_preset)
            radius = it.get("align_search_radius")
            shift = max(0, int(radius)) if radius is not None else max_shift_px
            safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in sid)
            diff_path = str(Path(emit_diff_dir or diff_dir) / f"{safe}_diff.png") if (emit_diff_dir or diff_dir) else None
            ref_abs = _manifest_path(base_dir, str(it["reference"]))
            rep = audit(ref_abs,
                        _manifest_path(base_dir, str(it["candidate"])), None,
                        diff_path, shift,
                        zones_override=zones, top_hotspots=top_hotspots, tolerance=tolerance,
                        hotspot_min_density=hotspot_min_density,
                        annotate_hotspots_dir=annotate_hotspots_dir, annotate_name=safe,
                        hotspot_border_margin=hotspot_border_margin,
                        probe_accent_rect=probe_accent_rect,
                        probe_layout_boxes=probe_layout_boxes,
                        inner_inset_px=inner_inset_px,
                        detect_global_shift=detect_global_shift)
            compared_refs.add(_norm_path(ref_abs))
            wz = rep["worst_zones"][0] if rep["worst_zones"] else None
            frame_bad = [{"side": side, "ref_hex": d["ref_median_hex"], "cand_hex": d["cand_median_hex"],
                          "mean_abs_rgb_diff": d["mean_abs_rgb_diff"]}
                         for side, d in rep.get("window_frame_diagnostics", {}).items() if d.get("mismatch")]
            per_screen.append({
                "screen_id": sid, "status": "ok",
                **({"zone_preset": eff_preset} if eff_preset else {}),
                "window_frame_mismatches": {"count": len(frame_bad), "sides": frame_bad},
                "color_calibration_suggestions": rep["color_calibration_suggestions"][:3],
                "resolution_matched": rep["resolution_matched"],
                "reference_tone": rep["reference_tone"],
                "candidate_tone": rep["candidate_tone"],
                "zone_colors": {n: {"ref_hex": z["ref_median_hex"], "cand_hex": z["cand_median_hex"]}
                                for n, z in rep["zones"].items()},
                "reference_size": rep["reference_size"],
                "candidate_size": rep["candidate_size"],
                "dimension_delta_px": rep["dimension_delta_px"],
                "rgb_similarity_pct": rep["rgb_similarity_pct"],
                "pixel_match_within_tol_pct": rep["pixel_match_within_tol_pct"],
                "edge_similarity_pct": rep["edge_similarity_pct"],
                "mean_abs_rgb_diff": rep["mean_abs_rgb_diff"],
                "worst_zone": wz,
                "worst_regions_top3": rep["worst_regions_top3"],
                "alignment_suggestions": rep["alignment_suggestions"],
                "top_hotspots": rep["top_hotspots"][:3],
                "worst_zone_shifts": worst_zone_shifts(rep.get("zones"), rep.get("alignment_diagnostics")),
                **({"global_shift": rep["global_shift"]} if rep.get("global_shift") else {}),
                **({"top_diff_regions": rep["top_diff_regions"][:2]} if rep.get("top_diff_regions") else {}),
                **({"diff_image": diff_path} if diff_path else {}),
                **({"primary_button_probe": rep["primary_button_probe"]}
                   if rep.get("primary_button_probe") else {}),
                **({"layout_box_probes": rep["layout_box_probes"]} if rep.get("layout_box_probes") else {}),
                **({"inner_metrics": rep["inner_metrics"]} if rep.get("inner_metrics") else {}),
            })
        except Exception as exc:  # noqa: BLE001
            failed += 1
            per_screen.append({"screen_id": sid, "status": "failed", "error": f"{type(exc).__name__}: {exc}"})
    ok = [s for s in per_screen if s["status"] == "ok"]

    def mean(key: str) -> float:
        return round(sum(s[key] for s in ok) / len(ok), 4) if ok else 0.0

    worst = min(ok, key=lambda s: s["rgb_similarity_pct"]) if ok else None
    mismatched = [{"screen": s["screen_id"], "candidate_size": s["candidate_size"],
                   "reference_size": s["reference_size"],
                   "dw_px": s["dimension_delta_px"][0], "dh_px": s["dimension_delta_px"][1]}
                  for s in ok if not s["resolution_matched"]]
    matched_n = len(ok) - len(mismatched)
    summary = {
        "resolution_matched_count": matched_n,
        "resolution_match_rate_pct": round(100.0 * matched_n / len(ok), 2) if ok else 0.0,
        "size_mismatched_screens": mismatched,
        **primary_button_alignment_counts(ok),
        **layout_box_alignment_counts(ok),
    }
    inner_sum = inner_summary(ok, inner_inset_px)
    if emit_diff_dir:
        shots = [s for s in ok if s.get("diff_image") and Path(s["diff_image"]).is_file()]
        if shots:
            lines = ["# Diff Gallery", "",
                     "Sorted by RGB similarity ascending (lowest first = needs the most work).", ""]
            all_shifts = [f for s in shots for f in (s.get("worst_zone_shifts") or [])]
            zero_shift = sum(1 for f in all_shifts if f.get("dx") == 0 and f.get("dy") == 0)
            lines += [f"- Zero-shift worst zones: {zero_shift}/{len(all_shifts)}",
                      f"- Resolution match: {summary['resolution_matched_count']}/{len(ok)} "
                      f"({summary['resolution_match_rate_pct']:.1f}%)"]
            probed = [s["primary_button_probe"]["delta_xywh"] for s in shots
                      if s.get("primary_button_probe") and s.get("zone_preset") != "main"]
            if probed:
                aligned = sum(1 for d in probed if abs(d[0]) <= 1 and abs(d[1]) <= 1)
                lines.append(f"- Primary button alignment (|dx|,|dy|<=1px): {aligned}/{len(probed)}")
            if summary.get("layout_boxes_total_count", 0) > 0:
                lines.append(f"- Layout box alignment (<=1px): "
                             f"{summary['layout_boxes_aligned_count']}/{summary['layout_boxes_total_count']}")
            lines.append("")
            for s in sorted(shots, key=lambda x: x["rgb_similarity_pct"]):
                fname = Path(s["diff_image"]).name
                size_state = "matched" if s["resolution_matched"] else (
                    f"MISMATCH dw={s['dimension_delta_px'][0]} dh={s['dimension_delta_px'][1]}")
                entry = [f"## {s['screen_id']}", "",
                         f"- RGB similarity: {s['rgb_similarity_pct']}%",
                         f"- Pixel match: {s['pixel_match_within_tol_pct']}%",
                         f"- Edge similarity: {s['edge_similarity_pct']}%"]
                wzone = s.get("worst_zone")
                if wzone:
                    entry.append(f"- Worst zone: {wzone['zone']} ({wzone['rgb_similarity_pct']}%)")
                shifts = s.get("worst_zone_shifts")
                if shifts:
                    entry.append("- Top alignment shifts / worst zones: "
                                 + "; ".join(f["text"] for f in shifts))
                tdr = s.get("top_diff_regions")
                if tdr:
                    entry.append(f"- Top hotspot: bbox={tdr[0]['bbox']} (mad={tdr[0]['mad']})")
                pbp = s.get("primary_button_probe")
                if pbp:
                    entry.append(f"- Primary button delta_xywh: {list(pbp['delta_xywh'])}")
                entry += [f"- Size: {size_state}", "",
                          f"![{s['screen_id']}]({fname})", ""]
                lines += entry
            gallery = Path(emit_diff_dir) / "diff_gallery.md"
            gallery.write_text("\n".join(lines), encoding="utf-8")
            summary["diff_gallery_md"] = str(gallery)
    coverage = reference_coverage(reference_inventory_dirs, compared_refs) if reference_inventory_dirs else None
    return {
        "mode": "batch",
        "summary": summary,
        "screens_compared": len(ok),
        "screens_failed": failed,
        "mean_rgb_similarity_pct": mean("rgb_similarity_pct"),
        "mean_pixel_match_within_tol_pct": mean("pixel_match_within_tol_pct"),
        "mean_edge_similarity_pct": mean("edge_similarity_pct"),
        **({"reference_coverage": coverage} if coverage is not None else {}),
        **inner_sum,
        "worst_screen": ({"screen_id": worst["screen_id"], "rgb_similarity_pct": worst["rgb_similarity_pct"]}
                         if worst else None),
        "per_screen": per_screen,
    }


def worst_zone_shifts(zones: Any, align: Any, top_n: int = 2) -> List[Dict[str, Any]]:
    """Lowest-RGB-similarity zones with their best (dx, dy) shift; degrades to rgb-only without diagnostics."""
    out: List[Dict[str, Any]] = []
    if not isinstance(zones, dict):
        return out
    align = align if isinstance(align, dict) else {}
    ranked = sorted((n for n, z in zones.items() if isinstance(z, dict) and "rgb_similarity_pct" in z),
                    key=lambda n: zones[n]["rgb_similarity_pct"])
    for name in ranked[:top_n]:
        rgb = zones[name]["rgb_similarity_pct"]
        item: Dict[str, Any] = {"zone": name, "rgb_similarity_pct": rgb}
        text = f"{name} (rgb={rgb:.2f}%"
        d = align.get(name)
        if isinstance(d, dict) and "best_dx_px" in d and "best_dy_px" in d:
            dx, dy = int(d["best_dx_px"]), int(d["best_dy_px"])
            item.update({"dx": dx, "dy": dy})
            text += f", dx={dx:+d}, dy={dy:+d}"
        item["text"] = text + ")"
        out.append(item)
    return out


LIGHT_LUMA = 180
DARK_LUMA = 90
COLOR_BORDER_SIMILARITY_PCT = 96.0


def _is_light(t: Dict[str, Any]) -> bool:
    return t.get("median_luminance", 0) >= LIGHT_LUMA or t.get("mean_luminance", 0) >= LIGHT_LUMA


def _is_dark(t: Dict[str, Any]) -> bool:
    return t.get("median_luminance", 255) <= DARK_LUMA or t.get("mean_luminance", 255) <= DARK_LUMA


def visual_workorders_markdown(screens: List[Dict[str, Any]]) -> str:
    """Prioritized, mutually exclusive workorder buckets derived from batch/manifest per-screen results."""
    theme: List[str] = []
    resolution: List[str] = []
    align: List[str] = []
    color: List[str] = []
    for s in screens:
        if s.get("status", "ok") != "ok":
            continue
        sid = s.get("screen_id", "<unnamed>")
        rt, ct = s.get("reference_tone") or {}, s.get("candidate_tone") or {}
        delta = s.get("dimension_delta_px")
        if rt and ct and ((_is_light(rt) and _is_dark(ct)) or (_is_dark(rt) and _is_light(ct))):
            theme.append(f"- [ ] {sid}: rgb {s.get('rgb_similarity_pct')}%, ref {rt.get('median_hex')} "
                         f"(luma median {rt.get('median_luminance')}/mean {rt.get('mean_luminance')}) vs cand "
                         f"{ct.get('median_hex')} (luma median {ct.get('median_luminance')}/mean "
                         f"{ct.get('mean_luminance')}), resolution delta {delta}")
            continue
        if s.get("resolution_matched") is False:
            resolution.append(f"- [ ] {sid}: candidate {s.get('candidate_size')}, "
                              f"reference {s.get('reference_size')}, delta {delta}")
            continue
        shifts = [a for a in (s.get("alignment_suggestions") or [])
                  if a.get("best_dx_px", 0) != 0 or a.get("best_dy_px", 0) != 0]
        if shifts:
            for a in shifts:
                align.append(f"- [ ] {sid} / {a['zone']}: dx={a.get('best_dx_px', 0):+d}, "
                             f"dy={a.get('best_dy_px', 0):+d}, edge similarity gain +{a.get('edge_gain_pct')}%")
            continue
        sim = s.get("rgb_similarity_pct")
        if isinstance(sim, (int, float)) and sim < COLOR_BORDER_SIMILARITY_PCT:
            wz = s.get("worst_zone") or {}
            zc = (s.get("zone_colors") or {}).get(wz.get("zone"), {})
            color.append(f"- [ ] {sid}: rgb {sim}%, worst zone {wz.get('zone')} "
                         f"({wz.get('rgb_similarity_pct')}%), ref {zc.get('ref_hex')} vs cand {zc.get('cand_hex')}")
    L = ["# Visual Workorders", ""]
    for title, items in (("theme_or_chrome_mismatch", theme), ("resolution_mismatch", resolution),
                         ("pixel_alignment_shifts", align), ("color_and_border_deltas", color)):
        L += [f"## {title}", ""] + (items or ["- none"]) + [""]
    return "\n".join(L)


def top_priorities_markdown(screens: List[Dict[str, Any]], top_n: int = 3) -> List[str]:
    """Top-N lowest-rgb-similarity screens (batch `overall` or flat manifest layout) with first finding."""
    rows: List[Dict[str, Any]] = []
    for s in screens:
        if s.get("status", "ok") != "ok":
            continue
        m = s.get("overall") or s
        if "rgb_similarity_pct" not in m:
            continue
        wz = s.get("worst_zone") or ((s.get("worst_zones") or [None])[0])
        finding = "none"
        if s.get("dimension_delta_px", [0, 0]) != [0, 0]:
            finding = size_mismatch_line(s["reference_size"], s["candidate_size"], s["dimension_delta_px"])
        elif s.get("alignment_suggestions"):
            finding = f"alignment: {s['alignment_suggestions'][0]['recommendation']}"
        elif s.get("color_calibration_suggestions"):
            cs = s["color_calibration_suggestions"][0]
            finding = f"color: {cs['recommendation']} (zone {cs['zone']})"
        rows.append({"id": s.get("screen_id") or s.get("name"), "m": m, "wz": wz, "finding": finding})
    if not rows:
        return []
    rows.sort(key=lambda x: x["m"]["rgb_similarity_pct"])
    L = ["", "## Top Visual Improvement Priorities", "",
         "| screen | rgb % | match % | edge % | worst zone | first finding |",
         "|---|---|---|---|---|---|"]
    for x in rows[:top_n]:
        m, wz = x["m"], x["wz"]
        L.append(f"| {x['id']} | {m['rgb_similarity_pct']} | {m['pixel_match_within_tol_pct']} | "
                 f"{m['edge_similarity_pct']} | "
                 f"{wz['zone'] + ' (' + str(wz['rgb_similarity_pct']) + ')' if wz else 'n/a'} | "
                 f"{str(x['finding']).replace('|', '/')} |")
    return L


def manifest_to_markdown(r: Dict[str, Any]) -> str:
    w = r["worst_screen"]
    L = ["# Visual Parity Batch Manifest Audit", "",
         f"- screens_compared: {r['screens_compared']}",
         f"- screens_failed: {r['screens_failed']}",
         f"- mean_rgb_similarity_pct: {r['mean_rgb_similarity_pct']}",
         f"- mean_pixel_match_within_tol_pct: {r['mean_pixel_match_within_tol_pct']}",
         f"- mean_edge_similarity_pct: {r['mean_edge_similarity_pct']}",
         f"- worst_screen: {w['screen_id'] + ' (' + str(w['rgb_similarity_pct']) + ')' if w else 'n/a'}",
         f"- resolution_match_rate_pct: {r['summary']['resolution_match_rate_pct']} "
         f"({r['summary']['resolution_matched_count']}/{r['screens_compared']})", "",
         "| screen | status | resolution matched | rgb % | match % | edge % | mad | worst zone |",
         "|---|---|---|---|---|---|---|---|"]
    for s in r["per_screen"]:
        if s["status"] != "ok":
            L.append(f"| {s['screen_id']} | failed: {s['error']} | | | | | | |")
            continue
        wz = s["worst_zone"]
        L.append(f"| {s['screen_id']} | ok | {s['resolution_matched']} | {s['rgb_similarity_pct']} | "
                 f"{s['pixel_match_within_tol_pct']} | {s['edge_similarity_pct']} | {s['mean_abs_rgb_diff']} | "
                 f"{wz['zone'] + ' (' + str(wz['rgb_similarity_pct']) + ')' if wz else 'n/a'} |")
    cov = r.get("reference_coverage")
    if cov:
        L += ["", "## Reference Screenshot Coverage", "",
              f"- covered / total: {cov['covered_count']} / {cov['total_reference_pngs']} "
              f"({cov['coverage_pct']}%)"]
        unc = cov.get("uncovered_files") or []
        if unc:
            L.append(f"- uncovered reference PNGs ({len(unc)}; showing up to 15):")
            L += [f"  - {n}" for n in unc[:15]]
            if len(unc) > 15:
                L.append(f"  - ... and {len(unc) - 15} more")
        L.append("")
    L += inner_markdown(r["per_screen"], r)
    L += top_priorities_markdown(r["per_screen"])
    L += baseline_delta_markdown(r)
    L += worst_regions_markdown(r["per_screen"])
    for s in r["per_screen"]:
        if s["status"] != "ok":
            continue
        for sg in s["alignment_suggestions"]:
            L.append(f"- {s['screen_id']}: {sg['recommendation']}")
        if s.get("primary_button_probe"):
            L.append(probe_markdown_line(s["screen_id"], s["primary_button_probe"]))
        if s.get("layout_box_probes"):
            L += layout_box_markdown(s["screen_id"], s["layout_box_probes"])
        if s["top_hotspots"]:
            L += ["", f"## {s['screen_id']} top hotspots", ""] + hotspot_rows(s["top_hotspots"])
    findings: List[str] = []
    for s in r["per_screen"]:
        if s["status"] != "ok":
            continue
        items: List[str] = []
        if s.get("dimension_delta_px", [0, 0]) != [0, 0]:
            items.append("  - " + size_mismatch_line(s["reference_size"], s["candidate_size"],
                                                     s["dimension_delta_px"]))
        for sg in s.get("alignment_suggestions", []):
            items.append(f"  - alignment: {sg['recommendation']}")
        fm = s.get("window_frame_mismatches", {})
        if fm.get("count"):
            sides = ", ".join(f"{b['side']} (ref {b['ref_hex']} / cand {b['cand_hex']})" for b in fm["sides"])
            items.append(f"  - frame border mismatch ({fm['count']}): {sides}")
        for cs in s.get("color_calibration_suggestions", []):
            items.append(f"  - color: {cs['recommendation']} (zone {cs['zone']}, median delta {cs['median_rgb_delta']})")
        if s.get("global_shift"):
            finding = _global_shift_finding(s["global_shift"])
            if finding:
                items.append("  - " + finding)
        if items:
            findings += [f"- **{s['screen_id']}**"] + items
    if findings:
        L += ["", "## Per-Screen Actionable Findings", ""] + findings
    L.append("")
    return "\n".join(L)


def batch_to_markdown(r: Dict[str, Any]) -> str:
    s = r["summary"]
    L = ["# Visual Parity Batch Audit", "",
         f"- screens: {s['screen_count']}",
         f"- mean_rgb_similarity_pct: {s['mean_rgb_similarity_pct']}",
         f"- min_rgb_similarity_pct: {s['min_rgb_similarity_pct']} (worst: {s['worst_screen']})",
         f"- mean_edge_similarity_pct: {s['mean_edge_similarity_pct']}",
         f"- size_matched_count: {s['size_matched_count']}/{s['screen_count']}", "",
         "| screen | zones | ref size | cand size | size match | resized | rgb % | match % | edge % | mad |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for sc in r["screens"]:
        o = sc["overall"]
        L.append(f"| {sc['name']} | {sc['zones_mode']} | {sc['reference_size']} | {sc['candidate_size']} | "
                 f"{sc['size_match']} | {sc['resized']} | {o['rgb_similarity_pct']} | "
                 f"{o['pixel_match_within_tol_pct']} | {o['edge_similarity_pct']} | {o['mean_abs_rgb_diff']} |")
    L += inner_markdown(r["screens"], s)
    L += top_priorities_markdown(r["screens"])
    L += worst_regions_markdown(r["screens"])
    for sc in r["screens"]:
        if sc["zones_mode"] == "cad_main":
            L += ["", f"## {sc['name']} zones", "", "| zone | rgb_sim % | match % | mad |", "|---|---|---|---|"]
            for k, z in sc["zones"].items():
                L.append(f"| {k} | {z['rgb_similarity_pct']} | {z['pixel_match_within_tol_pct']} | "
                         f"{z['mean_abs_rgb_diff']} |")
    for sc in r["screens"]:
        if sc.get("primary_button_probe"):
            L.append(probe_markdown_line(sc["name"], sc["primary_button_probe"]))
        if sc.get("layout_box_probes"):
            L += layout_box_markdown(sc["name"], sc["layout_box_probes"])
        if sc.get("top_hotspots"):
            L += ["", f"## {sc['name']} top hotspots", ""] + hotspot_rows(sc["top_hotspots"])
    shift_findings = [(sc.get("name", "screen"), _global_shift_finding(sc["global_shift"]))
                      for sc in r["screens"] if sc.get("global_shift")]
    shift_findings = [(name, finding) for name, finding in shift_findings if finding]
    if shift_findings:
        L += ["", "## Per-Screen Actionable Findings", ""]
        L += [f"- **{name}**\n  - {finding}" for name, finding in shift_findings]
    L += delta_markdown_batch(r)
    L.append("")
    return "\n".join(L)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic visual screenshot parity auditor.")
    p.add_argument("--reference-png", "--reference", dest="reference_png")
    p.add_argument("--candidate-png", "--candidate", dest="candidate_png")
    p.add_argument("--pairs-json",
                   help="batch mode: list of {name, reference, candidate, zones: auto|none|cad_main, sub_bands}")
    p.add_argument("--batch-manifest",
                   help="batch mode: JSON list or {\"screens\": [...]} of {screen_id, reference, candidate, "
                        "zones (path or inline dict), align_search_radius}; failures are recorded per screen")
    p.add_argument("--capture-manifest",
                   help="live_ui_capture.py JSON with screen_inventory [{name, out_png, ...}]; requires "
                        "--reference-map; runs the batch-manifest pipeline on matching names")
    p.add_argument("--reference-map",
                   help="JSON dict screen name -> reference PNG path, or {reference, zone_preset, zones, "
                        "align_search_radius}; relative paths resolve against this file's directory")
    p.add_argument("--zones-json")
    p.add_argument("--zone-preset", choices=ZONE_PRESETS, default="main",
                   help="main: 5-zone desktop layout (default); dialog: dialog_titlebar 0-8%%, dialog_body "
                        "8-88%%, dialog_buttons 88-100%%. Ignored when --zones-json / inline zones are given")
    p.add_argument("--output-json", "--out-json", "--json", dest="output_json", required=True)
    p.add_argument("--output-md", "--out-md", "--markdown", dest="output_md")
    p.add_argument("--output-diff-png")
    p.add_argument("--max-shift-px", "--align-search-radius", "--align-max-shift", dest="max_shift_px", type=int, default=3,
                   help="2D alignment grid search radius in px: all (dx, dy) in [-r, r]^2 per zone (0 disables)")
    p.add_argument("--sub-bands", action="store_true", default=False,
                   help="also emit fine-grained desktop-CAD sub-band alignment diagnostics")
    p.add_argument("--crop-diff-zones-dir",
                   help="export per-zone <zone>_strip.png (reference/candidate/4x diff, 2px #00ff88 separators)")
    p.add_argument("--top-hotspots", type=int, default=0,
                   help="report the N highest diff-energy clusters per screen (0 disables)")
    p.add_argument("--tolerance", type=int, default=TOL,
                   help="max-channel abs diff above which a pixel counts as differing (hotspots)")
    p.add_argument("--hotspot-min-density", type=float, default=HOTSPOT_MIN_CELL_DENSITY,
                   help="fraction (0-1) of a grid cell's pixels that must differ for the cell to be active")
    p.add_argument("--hotspot-border-margin", type=int, default=8,
                   help="pixels ignored along all 4 image edges before hotspot binning (0 disables)")
    p.add_argument("--annotate-hotspots-dir",
                   help="export <name>_hotspots.png (Reference | Candidate | 4x diff with numbered hotspot boxes); "
                        "requires --top-hotspots > 0")
    p.add_argument("--emit-diff-dir",
                   help="batch modes (--batch-manifest / --capture-manifest): write <screen>_diff.png "
                        "(Reference | Candidate | 4x diff) for every audited screen into this directory "
                        "(created if missing) and record it as per_screen[].diff_image")
    p.add_argument("--profile-zone", action="append", dest="profile_zone", metavar="ZONE",
                   help="repeatable: profile the named zone (from --zones-json/default zones) into its "
                        "worst 8 pixel rows and 8 of 16 horizontal column buckets (single-pair mode)")
    p.add_argument("--probe-accent-rect", action="store_true", default=False,
                   help="probe the primary (accent-coloured, B-R>60) button bounding rect in the bottom 18%% of "
                        "reference and candidate; writes primary_button_probe {reference, candidate, delta_xywh}")
    p.add_argument("--probe-layout-boxes", action="store_true", default=False,
                   help="probe thin-line GroupBox / tab-page frames (gray-level step 15..95, runs >= 60px, top 8 "
                        "by (y, x)) in reference and candidate, pair nearest ones; writes layout_box_probes "
                        "[{reference, candidate, delta_xywh}] and a Markdown table")
    p.add_argument("--baseline-report",
                   help="previous visual audit JSON (single or batch); adds delta_vs_baseline and a Markdown delta table")
    p.add_argument("--inner-inset-px", type=int, default=0,
                   help="also compute interior-only metrics on the box [N, N, W-N, H-N] (excludes translucent "
                        "OS window drop-shadow borders); primary full-frame metrics are unchanged (0 disables)")
    p.add_argument("--detect-global-shift", action="store_true", default=False,
                   help="estimate the whole-screen RGB alignment shift (up to 8 px) and report actionable shifts")
    p.add_argument("--reference-inventory-dir", action="append", dest="reference_inventory_dir", metavar="DIR",
                   help="(--capture-manifest/--batch-manifest) directory whose *.png files (non-recursive) form the "
                        "reference inventory; emits reference_coverage (covered/uncovered vs. references compared). "
                        "May be repeated")
    p.add_argument("--fail-on-resolution-mismatch", action="store_true", default=False,
                   help="in batch/manifest mode, exit with status 2 after writing reports if any screen "
                        "has a resolution mismatch")
    p.add_argument("--emit-visual-workorders-md", metavar="PATH",
                   help="(--capture-manifest/--batch-manifest) write a prioritized Markdown workorder checklist: "
                        "theme_or_chrome_mismatch, resolution_mismatch, pixel_alignment_shifts, "
                        "color_and_border_deltas")
    a = p.parse_args(argv)
    if a.emit_visual_workorders_md and not (a.capture_manifest or a.batch_manifest):
        p.error("--emit-visual-workorders-md requires --capture-manifest or --batch-manifest")
    inset = max(0, a.inner_inset_px)
    if a.reference_inventory_dir and not (a.capture_manifest or a.batch_manifest):
        p.error("--reference-inventory-dir requires --capture-manifest or --batch-manifest")
    if a.capture_manifest and (a.batch_manifest or a.pairs_json or a.reference_png or a.candidate_png):
        p.error("--capture-manifest is mutually exclusive with --batch-manifest, --pairs-json and "
                "--reference/--candidate")
    if a.capture_manifest and not a.reference_map:
        p.error("--capture-manifest requires --reference-map")
    if a.reference_map and not a.capture_manifest:
        p.error("--reference-map requires --capture-manifest")
    if a.capture_manifest and a.profile_zone:
        p.error("--profile-zone is only supported in single-pair mode (not with --capture-manifest)")
    if a.batch_manifest and (a.pairs_json or a.reference_png or a.candidate_png):
        p.error("--batch-manifest is mutually exclusive with --pairs-json and --reference/--candidate")
    if a.batch_manifest and a.profile_zone:
        p.error("--profile-zone is only supported in single-pair mode (not with --batch-manifest)")
    if a.pairs_json and (a.reference_png or a.candidate_png):
        p.error("--pairs-json is mutually exclusive with --reference/--candidate")
    if (not a.capture_manifest and not a.batch_manifest and not a.pairs_json
            and not (a.reference_png and a.candidate_png)):
        p.error("provide --capture-manifest, --batch-manifest, --pairs-json or both --reference and --candidate")
    if a.pairs_json and a.profile_zone:
        p.error("--profile-zone is only supported in single-pair mode")
    try:
        if a.batch_manifest or a.capture_manifest:
            if Image is None:
                raise RuntimeError("Pillow is required (pip install pillow)")
            entries = (build_capture_entries(a.capture_manifest, a.reference_map)
                       if a.capture_manifest else None)
            report = audit_manifest(a.batch_manifest, max(0, a.max_shift_px), max(0, a.top_hotspots),
                                    max(0, a.tolerance), min(1.0, max(0.0, a.hotspot_min_density)),
                                    max(0, a.hotspot_border_margin), a.annotate_hotspots_dir,
                                    zone_preset=a.zone_preset, entries=entries,
                                    emit_diff_dir=a.emit_diff_dir,
                                    probe_accent_rect=a.probe_accent_rect,
                                    probe_layout_boxes=a.probe_layout_boxes,
                                    inner_inset_px=inset,
                                    reference_inventory_dirs=a.reference_inventory_dir,
                                    detect_global_shift=a.detect_global_shift)
        elif a.pairs_json:
            if Image is None:
                raise RuntimeError("Pillow is required (pip install pillow)")
            report = audit_batch(a.pairs_json, max(0, a.max_shift_px), None,
                                 max(0, a.top_hotspots), max(0, a.tolerance),
                                 min(1.0, max(0.0, a.hotspot_min_density)), a.annotate_hotspots_dir,
                                 max(0, a.hotspot_border_margin),
                                 probe_accent_rect=a.probe_accent_rect,
                                 probe_layout_boxes=a.probe_layout_boxes,
                                 inner_inset_px=inset,
                                 detect_global_shift=a.detect_global_shift)
        else:
            report = audit(a.reference_png, a.candidate_png, a.zones_json, a.output_diff_png,
                           max(0, a.max_shift_px), a.sub_bands, a.crop_diff_zones_dir,
                           top_hotspots=max(0, a.top_hotspots), tolerance=max(0, a.tolerance),
                           hotspot_min_density=min(1.0, max(0.0, a.hotspot_min_density)),
                           annotate_hotspots_dir=a.annotate_hotspots_dir,
                           hotspot_border_margin=max(0, a.hotspot_border_margin),
                           profile_zones=a.profile_zone,
                           probe_accent_rect=a.probe_accent_rect,
                           probe_layout_boxes=a.probe_layout_boxes,
                           inner_inset_px=inset,
                           detect_global_shift=a.detect_global_shift,
                           zones_override=None if a.zones_json else preset_zones(a.zone_preset))
        if a.baseline_report:
            base = load_baseline(a.baseline_report)
            if a.batch_manifest or a.capture_manifest:
                apply_baseline_manifest(report, base)
            else:
                (apply_baseline_batch if a.pairs_json else apply_baseline_single)(report, base)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(a.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if a.batch_manifest or a.capture_manifest:
        md = manifest_to_markdown(report)
    else:
        md = batch_to_markdown(report) if a.pairs_json else to_markdown(report)
    if a.output_md:
        Path(a.output_md).parent.mkdir(parents=True, exist_ok=True)
        Path(a.output_md).write_text(md, encoding="utf-8")
    if a.emit_visual_workorders_md:
        wo = Path(a.emit_visual_workorders_md)
        wo.parent.mkdir(parents=True, exist_ok=True)
        wo.write_text(visual_workorders_markdown(report.get("per_screen", [])), encoding="utf-8")
    print(md)
    if a.fail_on_resolution_mismatch and (a.batch_manifest or a.capture_manifest):
        mismatched = [screen for screen in report.get("per_screen", [])
                      if screen.get("resolution_matched") is False
                      or screen.get("resolution_match_rate_pct", 100.0) < 100.0]
        if mismatched:
            names = ", ".join(str(screen.get("name", screen.get("screen_id", "<unnamed>")))
                               for screen in mismatched)
            print(f"error: resolution mismatch on screen(s): {names}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
