"""Generic visual recognition, diff clustering, offset detection and template matching.

Goes far beyond a single pixel-diff number:
  compare    Exact pixel metrics + SSIM/RMSE/PSNR/edge IoU + connected diff regions
             (bbox, area, MAE, peak, mean colors) + global/regional offset search.
  regions    Cluster difference regions between reference and candidate.
  offset     Detect best integer shift (dx, dy), match score and residual diff.
  inventory  Recognize palette (top colors), edge line segments, UI candidate boxes
             and horizontal content bands from a single screenshot.
  match      Multi-scale template matching with non-maximum suppression (find an
             icon/button/control inside a screenshot).
  self-test  Synthetic fixtures prove 1px, region, offset, inventory and template detection.

All outputs are machine-readable JSON; compare/inventory also write an annotated PNG.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import sys
import tempfile
from pathlib import Path
import cv2
import numpy as np
from PIL import Image, ImageDraw


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_rgb(path: Path) -> np.ndarray:
    with Image.open(path) as im:
        if getattr(im, "n_frames", 1) != 1:
            raise ValueError(f"single-frame image required: {path}")
        if im.width * im.height > 40_000_000:
            raise ValueError("image exceeds 40 megapixels")
        if im.width <= 0 or im.height <= 0:
            raise ValueError(f"invalid image size: {path}")
        return np.array(im.convert("RGB"), dtype=np.uint8)


def alpha_diff_stats(ref_path: Path, cand_path: Path) -> dict:
    """Detect alpha-only differences that RGB comparison cannot see."""
    with Image.open(ref_path) as a_im, Image.open(cand_path) as b_im:
        modes = [a_im.mode, b_im.mode]
        if a_im.size != b_im.size:
            return {"modes": modes, "size_match": False, "alpha_changed_pixels": None,
                    "alpha_zero_diff": None, "both_have_alpha": False}
        a = np.asarray(a_im.convert("RGBA"), dtype=np.uint8)[:, :, 3]
        b = np.asarray(b_im.convert("RGBA"), dtype=np.uint8)[:, :, 3]
    changed = int((a != b).sum())
    has_alpha = any(m in ("RGBA", "LA", "PA") for m in modes)
    return {"modes": modes, "size_match": True, "alpha_changed_pixels": changed,
            "alpha_zero_diff": changed == 0, "both_have_alpha": has_alpha}


def _common_overlap(ref: np.ndarray, cand: np.ndarray) -> tuple[np.ndarray, np.ndarray, bool, tuple[int, int], tuple[int, int]]:
    """Crop both images to their top-left common overlap for safe comparison."""
    rh, rw = ref.shape[:2]
    ch, cw = cand.shape[:2]
    h, w = min(rh, ch), min(rw, cw)
    mismatch = (rh, rw) != (ch, cw)
    return ref[:h, :w], cand[:h, :w], mismatch, (rw, rh), (cw, ch)


def _gray(rgb: np.ndarray) -> np.ndarray:
    return cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)


def _ssim(a_gray: np.ndarray, b_gray: np.ndarray) -> float:
    a = a_gray.astype(np.float32)
    b = b_gray.astype(np.float32)
    c1 = (0.01 * 255) ** 2
    c2 = (0.03 * 255) ** 2
    mu_a = cv2.GaussianBlur(a, (11, 11), 1.5)
    mu_b = cv2.GaussianBlur(b, (11, 11), 1.5)
    sa = cv2.GaussianBlur(a * a, (11, 11), 1.5) - mu_a * mu_a
    sb = cv2.GaussianBlur(b * b, (11, 11), 1.5) - mu_b * mu_b
    sab = cv2.GaussianBlur(a * b, (11, 11), 1.5) - mu_a * mu_b
    ssim_map = ((2 * mu_a * mu_b + c1) * (2 * sab + c2)) / ((mu_a ** 2 + mu_b ** 2 + c1) * (sa + sb + c2))
    return float(ssim_map.mean())


def _edge_iou(a_gray: np.ndarray, b_gray: np.ndarray) -> float:
    if a_gray.size == 0:
        return 1.0
    ea = cv2.Canny(a_gray, 100, 200) > 0
    eb = cv2.Canny(b_gray, 100, 200) > 0
    if not ea.any() and not eb.any():
        return 1.0
    inter = int(np.logical_and(ea, eb).sum())
    union = int(np.logical_or(ea, eb).sum())
    return round(inter / union, 6) if union else 1.0


def compute_metrics(ref: np.ndarray, cand: np.ndarray, tol: int = 0, allow_size_mismatch: bool = False) -> dict:
    if ref.shape != cand.shape and not allow_size_mismatch:
        raise ValueError(f"image size mismatch: {ref.shape[1]}x{ref.shape[0]} vs {cand.shape[1]}x{cand.shape[0]}")
    rref, rcand, size_mismatch, ref_size, cand_size = _common_overlap(ref, cand)
    a = rref.astype(np.int16)
    b = rcand.astype(np.int16)
    absd = np.abs(a - b)
    maxd = absd.max(axis=2)
    mask = maxd > tol
    pixels = int(rref.shape[0] * rref.shape[1])
    changed = int(mask.sum())
    mae = float(absd.mean())
    mse = float((absd.astype(np.float32) ** 2).mean())
    rmse = float(np.sqrt(mse))
    psnr = float("inf") if mse == 0 else round(float(10.0 * np.log10((255.0 ** 2) / mse)), 4)
    ga, gb = _gray(rref), _gray(rcand)
    return {
        "width": int(rref.shape[1]),
        "height": int(rref.shape[0]),
        "pixels": pixels,
        "tolerance": tol,
        "size_match": not size_mismatch,
        "size_mismatch": size_mismatch,
        "ref_size": [ref_size[0], ref_size[1]],
        "cand_size": [cand_size[0], cand_size[1]],
        "size_delta": [cand_size[0] - ref_size[0], cand_size[1] - ref_size[1]],
        "size_mismatch_pixels": (ref_size[0] * ref_size[1] + cand_size[0] * cand_size[1] - 2 * pixels),
        "changed_pixels": changed,
        "changed_pct": round(100.0 * changed / max(1, pixels), 6),
        "zero_diff": (changed == 0) and not size_mismatch,
        "overlap_zero_diff": changed == 0,
        "mae": round(mae, 6),
        "rmse": round(rmse, 6),
        "psnr_db": None if psnr == float("inf") else psnr,
        "ssim": round(_ssim(ga, gb), 6),
        "edge_iou": _edge_iou(ga, gb),
        "peak_channel_delta": int(absd.max()) if absd.size else 0,
    }


def _mask_for(ref: np.ndarray, cand: np.ndarray, tol: int = 0, allow_size_mismatch: bool = False) -> tuple[np.ndarray, bool]:
    if ref.shape != cand.shape and not allow_size_mismatch:
        raise ValueError(f"image size mismatch: {ref.shape[1]}x{ref.shape[0]} vs {cand.shape[1]}x{cand.shape[0]}")
    rref, rcand, size_mismatch, _, _ = _common_overlap(ref, cand)
    return (np.abs(rref.astype(np.int16) - rcand.astype(np.int16)).max(axis=2) > tol).astype(np.uint8), size_mismatch


def _classify_region(ref_patch: np.ndarray, cand_patch: np.ndarray, sel: np.ndarray, peak: int) -> dict:
    h, w = sel.shape
    area = int(sel.sum())
    pixels = max(1, h * w)
    gr = cv2.cvtColor(ref_patch, cv2.COLOR_RGB2GRAY)
    gc = cv2.cvtColor(cand_patch, cv2.COLOR_RGB2GRAY)
    er = cv2.Canny(gr, 80, 160) > 0
    ec = cv2.Canny(gc, 80, 160) > 0
    edge_density = float((er | ec).sum()) / pixels
    if h <= 3 or w <= 3:
        kind = "line_or_border"
    elif w / max(1, h) >= 6.0:
        kind = "line_or_bar"
    elif area / pixels > 0.35:
        kind = "panel_or_background"
    elif edge_density > 0.15:
        kind = "text_or_icon_detail"
    else:
        kind = "control_or_icon"
    if peak <= 16 and area <= 25:
        severity = "aa_or_pixel_noise"
    elif peak <= 48:
        severity = "minor"
    else:
        severity = "major"
    return {"kind": kind, "severity": severity, "edge_density": round(edge_density, 5)}


def analyze_regions(ref: np.ndarray, cand: np.ndarray, tol: int = 0, min_area: int = 1,
                    max_regions: int = 200, merge_gap: int = 0,
                    allow_size_mismatch: bool = False) -> dict:
    """Cluster difference regions with optional gap merging, classification and counts."""
    mask, size_mismatch = _mask_for(ref, cand, tol, allow_size_mismatch)
    rref, rcand, _, ref_size, cand_size = _common_overlap(ref, cand)
    if merge_gap > 0:
        k = 2 * int(merge_gap) + 1
        ker = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k, k))
        grouped = cv2.dilate(mask, ker, iterations=1)
    else:
        grouped = mask
    n, labels, _, _ = cv2.connectedComponentsWithStats(grouped, connectivity=8)
    absd = np.abs(rref.astype(np.int16) - rcand.astype(np.int16))
    regions = []
    for lab in range(1, n):
        sel_full = (labels == lab) & (mask > 0)
        ys, xs = np.where(sel_full)
        if xs.size == 0:
            continue
        x0, x1 = int(xs.min()), int(xs.max()) + 1
        y0, y1 = int(ys.min()), int(ys.max()) + 1
        w, h = x1 - x0, y1 - y0
        sel = sel_full[y0:y1, x0:x1]
        area = int(sel.sum())
        if area < min_area:
            continue
        ref_patch = rref[y0:y1, x0:x1]
        cand_patch = rcand[y0:y1, x0:x1]
        ref_px = ref_patch[sel]
        cand_px = cand_patch[sel]
        d_patch = absd[y0:y1, x0:x1]
        d_px = d_patch[sel]
        mean_ref = [int(round(float(v))) for v in ref_px.mean(axis=0)] if ref_px.size else [0, 0, 0]
        mean_cand = [int(round(float(v))) for v in cand_px.mean(axis=0)] if cand_px.size else [0, 0, 0]
        peak = int(d_px.max()) if d_px.size else 0
        meta = _classify_region(ref_patch, cand_patch, sel, peak)
        regions.append({
            "bbox": [x0, y0, w, h],
            "center": [x0 + w // 2, y0 + h // 2],
            "area": area,
            "changed_pixels": area,
            "changed_pct_of_surface": round(100.0 * area / max(1, ref_size[0] * ref_size[1]), 6),
            "mae_in_region": round(float(d_px.mean()), 4) if d_px.size else 0.0,
            "peak_delta": peak,
            "mean_ref_rgb": mean_ref,
            "mean_cand_rgb": mean_cand,
            "mean_rgb_delta": [mean_cand[i] - mean_ref[i] for i in range(3)],
            "kind": meta["kind"],
            "severity": meta["severity"],
            "edge_density": meta["edge_density"],
        })
    regions.sort(key=lambda r: (-r["changed_pixels"], r["bbox"][1], r["bbox"][0]))
    total = len(regions)
    kind_counts: dict[str, int] = {}
    for r in regions:
        kind_counts[r["kind"]] = kind_counts.get(r["kind"], 0) + 1
    return {
        "regions_count": total,
        "regions_total": total,
        "regions_returned": min(total, max_regions),
        "truncated": total > max_regions,
        "regions": regions[:max_regions],
        "kind_counts": kind_counts,
        "size_mismatch": size_mismatch,
        "ref_size": [ref_size[0], ref_size[1]],
        "cand_size": [cand_size[0], cand_size[1]],
        "merge_gap": merge_gap,
    }


def find_regions(ref: np.ndarray, cand: np.ndarray, tol: int = 0, min_area: int = 1,
                 max_regions: int = 200, merge_gap: int = 0,
                 allow_size_mismatch: bool = False) -> list[dict]:
    """Connected regions of changed pixels (backward-compatible list API)."""
    return analyze_regions(ref, cand, tol, min_area, max_regions, merge_gap, allow_size_mismatch)["regions"]


def detect_offset(ref: np.ndarray, cand: np.ndarray, max_shift: int | None = None, tol: int = 0,
                   allow_size_mismatch: bool = False) -> dict:
    """Find integer shift (dx,dy) of candidate content relative to reference.

    Positive dx means candidate content is shifted right; positive dy means shifted down.
    Residual metrics are computed over the overlap after compensating the shift.
    """
    size_mismatch = False
    if ref.shape != cand.shape:
        if not allow_size_mismatch:
            raise ValueError(f"image size mismatch: {ref.shape[1]}x{ref.shape[0]} vs {cand.shape[1]}x{cand.shape[0]}")
        ref, cand, size_mismatch, _, _ = _common_overlap(ref, cand)
    h, w = ref.shape[:2]
    if max_shift is None:
        max_shift = min(32, max(1, (min(h, w) - 2) // 4))
    max_shift = max(0, min(int(max_shift), max(0, (min(h, w) - 2) // 2)))
    margin = max_shift
    if max_shift == 0 or h - 2 * margin < 1 or w - 2 * margin < 1:
        dx = dy = 0
        method = "disabled"
        match_error = 0.0 if np.array_equal(ref, cand) else 1.0
    else:
        # Match on edge maps first: robust to large flat backgrounds where raw
        # normalized correlation can lock onto a uniform corner.
        redge = cv2.Canny(_gray(ref), 80, 160)
        cedge = cv2.Canny(_gray(cand), 80, 160)
        tmpl_e = redge[margin:h - margin, margin:w - margin]
        if int((tmpl_e > 0).sum()) >= 8 and int((cedge > 0).sum()) >= 8:
            res = cv2.matchTemplate(cedge.astype(np.float32), tmpl_e.astype(np.float32), cv2.TM_CCOEFF_NORMED)
            _, max_val, _, max_loc = cv2.minMaxLoc(res)
            dx = int(max_loc[0] - margin)
            dy = int(max_loc[1] - margin)
            match_error = max(0.0, 1.0 - float(max_val))
            method = "edge_ccoeff_normed"
        else:
            rgray = _gray(ref)
            cgray = _gray(cand)
            tmpl = rgray[margin:h - margin, margin:w - margin]
            res = cv2.matchTemplate(cgray, tmpl, cv2.TM_SQDIFF_NORMED)
            _, min_val, _, min_loc = cv2.minMaxLoc(res)
            dx = int(min_loc[0] - margin)
            dy = int(min_loc[1] - margin)
            match_error = float(min_val)
            method = "sqdiff_normed"
    # Residual over overlap
    ry0, ry1 = max(0, -dy), min(h, h - dy)
    rx0, rx1 = max(0, -dx), min(w, w - dx)
    if ry1 <= ry0 or rx1 <= rx0:
        residual = {"changed_pixels": -1, "mae": None, "overlap_pixels": 0, "note": "no overlap"}
    else:
        rpart = ref[ry0:ry1, rx0:rx1]
        cpart = cand[ry0 + dy:ry1 + dy, rx0 + dx:rx1 + dx]
        rd = np.abs(rpart.astype(np.int16) - cpart.astype(np.int16))
        changed = int((rd.max(axis=2) > tol).sum())
        residual = {
            "changed_pixels": changed,
            "overlap_pixels": int(rd.shape[0] * rd.shape[1]),
            "changed_pct": round(100.0 * changed / max(1, rd.shape[0] * rd.shape[1]), 6),
            "mae": round(float(rd.mean()), 6),
        }
    return {
        "dx": dx,
        "dy": dy,
        "offset_zero": dx == 0 and dy == 0,
        "max_shift": max_shift,
        "method": method,
        "match_error": round(match_error, 8),
        "match_score": round(max(0.0, 1.0 - match_error), 8),
        "residual": residual,
        "size_mismatch": size_mismatch,
        "note": "positive dx = candidate content moved right; positive dy = moved down",
    }


def detect_subpixel_offset(ref: np.ndarray, cand: np.ndarray) -> dict:
    """Phase-correlation estimate of fractional translation (candidate relative to reference)."""
    rref, rcand, mismatch, ref_size, cand_size = _common_overlap(ref, cand)
    ga = _gray(rref).astype(np.float32)
    gb = _gray(rcand).astype(np.float32)
    if float(ga.std()) < 1e-6 or float(gb.std()) < 1e-6:
        return {"dx": 0.0, "dy": 0.0, "response": 0.0, "offset_zero": np.array_equal(rref, rcand),
                "method": "phase_correlate", "size_mismatch": mismatch,
                "note": "flat image; phase correlation undefined"}
    h, w = ga.shape
    win = cv2.createHanningWindow((w, h), cv2.CV_32F)
    try:
        (dx, dy), response = cv2.phaseCorrelate(ga, gb, win)
    except Exception as e:
        return {"dx": 0.0, "dy": 0.0, "response": 0.0, "offset_zero": False,
                "method": "phase_correlate", "error": str(e), "size_mismatch": mismatch}
    # Reject wrap-around artifacts far beyond half the image.
    if abs(dx) > w / 2:
        dx = 0.0
    if abs(dy) > h / 2:
        dy = 0.0
    dx, dy = round(float(dx), 4), round(float(dy), 4)
    return {
        "dx": dx, "dy": dy,
        "offset_zero": abs(dx) < 0.05 and abs(dy) < 0.05,
        "response": round(float(response), 6),
        "method": "phase_correlate",
        "size_mismatch": mismatch,
        "ref_size": [ref_size[0], ref_size[1]], "cand_size": [cand_size[0], cand_size[1]],
        "note": "positive dx = candidate content moved right; positive dy = moved down",
    }


def detect_region_offsets(ref: np.ndarray, cand: np.ndarray, regions: list[dict],
                          max_shift: int = 8, tol: int = 0, max_regions: int = 40,
                          allow_size_mismatch: bool = False) -> list[dict]:
    """Estimate local (dx,dy) of each diff region element by template matching its reference patch."""
    rref, rcand, mismatch, _, _ = _common_overlap(ref, cand)
    h, w = rref.shape[:2]
    rgray = _gray(rref).astype(np.float32)
    cgray = _gray(rcand).astype(np.float32)
    out = []
    for reg in regions[:max_regions]:
        x, y, rw, rh = reg.get("bbox", [0, 0, 0, 0])
        if rw <= 0 or rh <= 0:
            continue
        pad = min(8, max(2, min(rw, rh) // 3))
        x0, y0 = max(0, x - pad), max(0, y - pad)
        x1, y1 = min(w, x + rw + pad), min(h, y + rh + pad)
        tpl = rgray[y0:y1, x0:x1]
        th, tw = tpl.shape[:2]
        if th < 3 or tw < 3 or float(tpl.std()) < 1e-6:
            out.append({"bbox": [x, y, rw, rh], "dx": 0, "dy": 0, "local_offset_zero": None,
                        "note": "low texture; cannot estimate local shift"})
            continue
        sx0, sy0 = max(0, x0 - max_shift), max(0, y0 - max_shift)
        sx1, sy1 = min(w, x1 + max_shift), min(h, y1 + max_shift)
        win = cgray[sy0:sy1, sx0:sx1]
        if win.shape[0] < th or win.shape[1] < tw:
            continue
        res = cv2.matchTemplate(win, tpl, cv2.TM_CCOEFF_NORMED)
        res = np.nan_to_num(res, nan=0.0, posinf=1.0, neginf=0.0)
        _, max_val, _, max_loc = cv2.minMaxLoc(res)
        cand_x = sx0 + int(max_loc[0])
        cand_y = sy0 + int(max_loc[1])
        dx, dy = cand_x - x0, cand_y - y0
        zx, zy = x0 - sx0, y0 - sy0
        zero_score = float(res[zy, zx]) if 0 <= zy < res.shape[0] and 0 <= zx < res.shape[1] else None
        # Trust a nonzero shift only if it clearly beats the zero-shift score.
        trusted = (dx != 0 or dy != 0) and max_val >= 0.55 and (zero_score is None or max_val >= zero_score + 0.03)
        if not trusted:
            dx, dy = 0, 0
        out.append({
            "bbox": [x, y, rw, rh], "dx": int(dx), "dy": int(dy),
            "local_offset_zero": dx == 0 and dy == 0,
            "match_score": round(float(max_val), 6),
            "zero_shift_score": round(zero_score, 6) if zero_score is not None else None,
            "kind": reg.get("kind"), "severity": reg.get("severity"),
            "size_mismatch": mismatch,
        })
    return out


def detect_local_offsets(ref: np.ndarray, cand: np.ndarray, tile_size: int = 64,
                         max_shift: int = 8, min_std: float = 5.0) -> dict:
    """Tile-wise local offset map: detects elements shifted within different screen regions."""
    if ref.shape != cand.shape:
        raise ValueError(f"image size mismatch: {ref.shape[1]}x{ref.shape[0]} vs {cand.shape[1]}x{cand.shape[0]}")
    h, w = ref.shape[:2]
    if tile_size <= 8 or tile_size > min(h, w):
        tile_size = max(32, min(h, w) // 4)
    rgray = _gray(ref).astype(np.float32)
    cgray = _gray(cand).astype(np.float32)
    tiles = []
    clusters: dict[tuple[int, int], list[dict]] = {}
    textured = 0
    nonzero_textured = 0
    for ty0 in range(0, h, tile_size):
        for tx0 in range(0, w, tile_size):
            tx1, ty1 = min(w, tx0 + tile_size), min(h, ty0 + tile_size)
            margin = min(max_shift, max(1, min(tx1 - tx0, ty1 - ty0) // 4))
            mx0, my0 = tx0 + margin, ty0 + margin
            mx1, my1 = tx1 - margin, ty1 - margin
            if mx1 - mx0 < 4 or my1 - my0 < 4:
                continue
            tpl = rgray[my0:my1, mx0:mx1]
            if float(tpl.std()) < min_std:
                tiles.append({"bbox": [tx0, ty0, tx1 - tx0, ty1 - ty0], "textured": False,
                              "dx": None, "dy": None, "score": None, "note": "low texture"})
                continue
            sx0, sy0 = max(0, mx0 - max_shift), max(0, my0 - max_shift)
            sx1, sy1 = min(w, mx1 + max_shift), min(h, my1 + max_shift)
            win = cgray[sy0:sy1, sx0:sx1]
            if win.shape[0] < tpl.shape[0] or win.shape[1] < tpl.shape[1]:
                continue
            res = cv2.matchTemplate(win, tpl, cv2.TM_CCOEFF_NORMED)
            res = np.nan_to_num(res, nan=0.0, posinf=1.0, neginf=0.0)
            _, max_val, _, max_loc = cv2.minMaxLoc(res)
            zx, zy = mx0 - sx0, my0 - sy0
            zero_score = float(res[zy, zx]) if 0 <= zy < res.shape[0] and 0 <= zx < res.shape[1] else None
            cand_dx = int(sx0 + max_loc[0] - mx0)
            cand_dy = int(sy0 + max_loc[1] - my0)
            # Only trust a nonzero shift when it clearly beats the zero-shift
            # placement; otherwise periodic/flat content yields false shifts.
            trusted = (max_val >= 0.55 and (zero_score is None or max_val >= zero_score + 0.01))
            dx, dy = (cand_dx, cand_dy) if trusted else (0, 0)
            textured += 1
            entry = {"bbox": [tx0, ty0, tx1 - tx0, ty1 - ty0], "textured": True,
                     "dx": dx, "dy": dy, "score": round(float(max_val), 6),
                     "zero_shift_score": round(zero_score, 6) if zero_score is not None else None}
            tiles.append(entry)
            if (dx != 0 or dy != 0):
                nonzero_textured += 1
                clusters.setdefault((dx, dy), []).append(entry)
    cluster_list = []
    for (dx, dy), members in sorted(clusters.items(), key=lambda kv: -len(kv[1])):
        xs0 = min(m["bbox"][0] for m in members)
        ys0 = min(m["bbox"][1] for m in members)
        xs1 = max(m["bbox"][0] + m["bbox"][2] for m in members)
        ys1 = max(m["bbox"][1] + m["bbox"][3] for m in members)
        cluster_list.append({"dx": dx, "dy": dy, "tile_count": len(members),
                             "bbox": [xs0, ys0, xs1 - xs0, ys1 - ys0],
                             "mean_score": round(float(np.mean([m["score"] for m in members])), 6)})
    textured_tiles = [t for t in tiles if t.get("textured")]
    all_zero = all(t["dx"] == 0 and t["dy"] == 0 for t in textured_tiles) if textured_tiles else True
    distinct_shifts = sorted({(t["dx"], t["dy"]) for t in textured_tiles})
    return {
        "tile_size": tile_size, "max_shift": max_shift, "tiles_total": len(tiles),
        "tiles_textured": textured,
        "nonzero_tiles": nonzero_textured,
        "all_local_offsets_zero": all_zero,
        "uniform_shift": len(distinct_shifts) <= 1,
        "distinct_shifts": [list(s) for s in distinct_shifts],
        "offset_clusters": cluster_list,
        "tiles": tiles,
    }


def _pack_rgb(rgb: np.ndarray) -> np.ndarray:
    a = rgb.astype(np.uint32)
    return (a[:, :, 0] << 16) | (a[:, :, 1] << 8) | a[:, :, 2]


def _unpack_rgb(v: int) -> list[int]:
    return [int((v >> 16) & 255), int((v >> 8) & 255), int(v & 255)]


def _rgb_hex(rgb: list[int] | tuple[int, int, int]) -> str:
    return f"#{int(rgb[0]):02X}{int(rgb[1]):02X}{int(rgb[2]):02X}"


def compare_palette(ref: np.ndarray, cand: np.ndarray, top: int = 20) -> dict:
    """Exact color-token comparison: colors only in reference vs only in candidate."""
    rref, rcand, mismatch, ref_size, cand_size = _common_overlap(ref, cand)
    rp, cp = _pack_rgb(rref).reshape(-1), _pack_rgb(rcand).reshape(-1)
    ru, rc = np.unique(rp, return_counts=True)
    cu, cc = np.unique(cp, return_counts=True)
    rmap = {int(k): int(v) for k, v in zip(ru, rc)}
    cmap = {int(k): int(v) for k, v in zip(cu, cc)}
    only_ref = sorted(((k, v) for k, v in rmap.items() if k not in cmap), key=lambda kv: -kv[1])
    only_cand = sorted(((k, v) for k, v in cmap.items() if k not in rmap), key=lambda kv: -kv[1])
    total = max(1, rp.size)
    entries = lambda items: [
        {"hex": _rgb_hex(_unpack_rgb(k)), "rgb": _unpack_rgb(k), "pixels": v,
         "pct": round(100.0 * v / total, 4)} for k, v in items[:top]
    ]
    missing_px = sum(v for _, v in only_ref)
    extra_px = sum(v for _, v in only_cand)
    shared = len(set(rmap) & set(cmap))
    union = len(set(rmap) | set(cmap))
    return {
        "palette_equal": not only_ref and not only_cand,
        "unique_ref_colors": len(rmap), "unique_cand_colors": len(cmap),
        "shared_colors": shared, "union_colors": union,
        "color_set_jaccard": round(shared / max(1, union), 6),
        "only_in_ref_colors": len(only_ref), "only_in_cand_colors": len(only_cand),
        "missing_pixels": missing_px, "missing_pct": round(100.0 * missing_px / total, 6),
        "extra_pixels": extra_px, "extra_pct": round(100.0 * extra_px / total, 6),
        "only_in_ref": entries(only_ref), "only_in_cand": entries(only_cand),
        "size_mismatch": mismatch, "ref_size": list(ref_size), "cand_size": list(cand_size),
    }


def _linear_channel(v: int) -> float:
    c = max(0, min(255, int(v))) / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(rgb: tuple[int, int, int] | list[int]) -> float:
    r, g, b = rgb[:3]
    return 0.2126 * _linear_channel(r) + 0.7152 * _linear_channel(g) + 0.0722 * _linear_channel(b)


def wcag_contrast_ratio(c1: tuple[int, int, int] | list[int], c2: tuple[int, int, int] | list[int]) -> float:
    l1, l2 = relative_luminance(c1), relative_luminance(c2)
    lo, hi = sorted((l1, l2))
    return (hi + 0.05) / (lo + 0.05)


def contrast_audit_image(rgb: np.ndarray, box: list[int] | None = None, min_pixels: int = 12,
                         top_n: int = 24, text_ratio: float = 4.5, control_ratio: float = 3.0) -> dict:
    """Measure WCAG contrast of dominant foreground colors against the dominant background."""
    h, w = rgb.shape[:2]
    if box is not None:
        if len(box) != 4:
            raise ValueError("box must be [x,y,w,h]")
        x, y, bw, bh = [int(v) for v in box]
        if x < 0 or y < 0 or bw <= 0 or bh <= 0 or x + bw > w or y + bh > h:
            raise ValueError(f"box out of image bounds: {box} vs {w}x{h}")
        region = rgb[y:y + bh, x:x + bw]
        box = [x, y, bw, bh]
    else:
        region = rgb
        box = [0, 0, w, h]
    packed = _pack_rgb(region).reshape(-1)
    uniq, counts = np.unique(packed, return_counts=True)
    order = np.argsort(-counts)
    total = int(packed.size)
    top = [(int(uniq[i]), int(counts[i])) for i in order[:max(1, top_n)]]
    bg_val = top[0][0]
    bg_rgb = _unpack_rgb(bg_val)
    fg = []
    for val, cnt in top[1:]:
        if cnt < min_pixels:
            continue
        col = _unpack_rgb(val)
        ratio = wcag_contrast_ratio(col, bg_rgb)
        fg.append({
            "hex": _rgb_hex(col), "rgb": col, "pixels": cnt,
            "pct": round(100.0 * cnt / max(1, total), 4),
            "contrast_vs_background": round(ratio, 3),
            "passes_text_4_5": ratio >= text_ratio,
            "passes_control_3_0": ratio >= control_ratio,
        })
    fg.sort(key=lambda e: (e["contrast_vs_background"], -e["pixels"]))
    low_text = [e for e in fg if not e["passes_text_4_5"]]
    low_control = [e for e in fg if not e["passes_control_3_0"]]
    return {
        "box": box, "total_pixels": total,
        "background": {"hex": _rgb_hex(bg_rgb), "rgb": bg_rgb, "pixels": top[0][1],
                       "pct": round(100.0 * top[0][1] / max(1, total), 4)},
        "foreground_colors": len(fg),
        "min_contrast": fg[0]["contrast_vs_background"] if fg else None,
        "uniform": len(fg) == 0,
        "passes_text_4_5": all(e["passes_text_4_5"] for e in fg),
        "passes_control_3_0": all(e["passes_control_3_0"] for e in fg),
        "low_contrast_text_colors": low_text[:10],
        "low_contrast_control_colors": low_control[:10],
        "foreground_vs_background": fg[:top_n],
        "thresholds": {"text": text_ratio, "control": control_ratio},
    }


def detect_scale(ref: np.ndarray, cand: np.ndarray, scales: list[float] | None = None) -> dict:
    """Find the render scale of candidate relative to reference (e.g. DPI 125% -> 1.25)."""
    rh, rw = ref.shape[:2]
    ch, cw = cand.shape[:2]
    est_x, est_y = cw / max(1, rw), ch / max(1, rh)
    if not scales:
        base = round((est_x + est_y) / 2.0, 4)
        scales = sorted({1.0, 1.25, 1.5, 1.75, 2.0, 0.75, 0.5, base})
        if len(scales) > 12:
            scales = scales[:12]
    rgray = _gray(ref).astype(np.float32)
    tested = []
    for s in scales:
        try:
            s = float(s)
        except Exception:
            continue
        if s <= 0 or s > 8:
            continue
        tw, th = max(1, int(round(cw / s))), max(1, int(round(ch / s)))
        interp = cv2.INTER_AREA if s > 1.0 else cv2.INTER_LINEAR
        resized = cv2.resize(cand, (tw, th), interpolation=interp)
        cgray = _gray(resized).astype(np.float32)
        ow, oh = min(rw, tw), min(rh, th)
        if ow < 2 or oh < 2:
            continue
        ssim_ov = _ssim(rgray[:oh, :ow], cgray[:oh, :ow])
        mae_ov = float(np.abs(rgray[:oh, :ow] - cgray[:oh, :ow]).mean())
        overlap_frac = (ow * oh) / float(max(1, rw * rh))
        size_err = abs(tw - rw) / max(1, rw) + abs(th - rh) / max(1, rh)
        score = ssim_ov * (0.5 + 0.5 * overlap_frac) / (1.0 + size_err)
        tested.append({
            "scale": round(s, 4), "resized_size": [tw, th], "overlap_size": [ow, oh],
            "overlap_frac": round(overlap_frac, 6), "size_error": round(size_err, 6),
            "ssim_overlap": round(ssim_ov, 6), "mae_overlap": round(mae_ov, 4),
            "score": round(score, 6), "dimension_fit": size_err <= 0.03,
        })
    tested.sort(key=lambda t: -t["score"])
    if not tested:
        return {"best_scale": None, "best_score": 0.0, "tested": [], "estimated_scale_xy": [round(est_x, 4), round(est_y, 4)],
                "note": "no valid scales"}
    best = tested[0]
    return {
        "best_scale": best["scale"], "best_score": best["score"],
        "best_ssim_overlap": best["ssim_overlap"],
        "dimension_fit": best["dimension_fit"],
        "estimated_scale_xy": [round(est_x, 4), round(est_y, 4)],
        "tested": tested,
    }


def inventory_image(rgb: np.ndarray, path: Path | None = None, top_colors: int = 16, min_box_area: int = 40, max_items: int = 100) -> dict:
    h, w = rgb.shape[:2]
    flat = rgb.reshape(-1, 3)
    uniq, counts = np.unique(flat, axis=0, return_counts=True)
    order = np.argsort(-counts)[:top_colors]
    colors = []
    for i in order:
        r, g, b = [int(v) for v in uniq[i]]
        colors.append({"hex": f"#{r:02X}{g:02X}{b:02X}", "rgb": [r, g, b], "pixels": int(counts[i]),
                       "pct": round(100.0 * int(counts[i]) / max(1, flat.shape[0]), 4)})
    gray = _gray(rgb)
    edges = cv2.Canny(gray, 100, 200)
    edge_pixels = int((edges > 0).sum())
    lines = []
    min_len = max(8, int(min(h, w) * 0.03))
    segs = cv2.HoughLinesP(edges, 1, np.pi / 180.0, threshold=max(10, min_len // 2), minLineLength=min_len, maxLineGap=2)
    if segs is not None:
        for s in segs[:max_items * 2]:
            x1, y1, x2, y2 = [int(v) for v in s[0]]
            lines.append({"x1": x1, "y1": y1, "x2": x2, "y2": y2, "length": round(float(np.hypot(x2 - x1, y2 - y1)), 2)})
        lines.sort(key=lambda z: -z["length"])
        lines = lines[:max_items]
    # Candidate UI boxes: group near edges with dilation, then external contours
    kernel = np.ones((3, 3), np.uint8)
    dil = cv2.dilate(edges, kernel, iterations=1)
    contours, _ = cv2.findContours(dil, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    boxes = []
    for c in contours:
        x, y, bw, bh = cv2.boundingRect(c)
        area = bw * bh
        if bw < 3 or bh < 3 or area < min_box_area or area > 0.95 * w * h:
            continue
        region = rgb[y:y + bh, x:x + bw]
        mean_rgb = [int(round(float(v))) for v in region.reshape(-1, 3).mean(axis=0)]
        boxes.append({"bbox": [x, y, bw, bh], "area": int(area),
                      "aspect": round(bw / max(1, bh), 4), "mean_rgb": mean_rgb})
    boxes.sort(key=lambda z: (-z["area"], z["bbox"][1], z["bbox"][0]))
    boxes = boxes[:max_items]
    # Horizontal content bands from edge density (useful for locating UI rows)
    row_density = (edges > 0).mean(axis=1)
    bands = []
    in_band = False
    start = 0
    for y in range(h):
        active = row_density[y] > 0.005
        if active and not in_band:
            start = y
            in_band = True
        elif not active and in_band:
            if y - start >= 2:
                bands.append({"y0": start, "y1": y, "height": y - start,
                              "mean_edge_density": round(float(row_density[start:y].mean()), 5)})
            in_band = False
    if in_band and h - start >= 2:
        bands.append({"y0": start, "y1": h, "height": h - start,
                      "mean_edge_density": round(float(row_density[start:h].mean()), 5)})
    out = {
        "width": int(w),
        "height": int(h),
        "sha256": sha256_file(path) if path else None,
        "unique_colors": int(len(uniq)),
        "top_colors": colors,
        "edge_pixels": edge_pixels,
        "edge_pct": round(100.0 * edge_pixels / max(1, h * w), 4),
        "lines_count": len(lines),
        "lines": lines,
        "boxes_count": len(boxes),
        "boxes": boxes,
        "horizontal_bands": bands[:max_items],
    }
    return out


def detect_long_lines(rgb: np.ndarray, min_len_ratio: float = 0.05, max_items: int = 100) -> list[dict]:
    """Detect long horizontal/vertical straight runs (borders, separators, rules)."""
    h, w = rgb.shape[:2]
    gray = _gray(rgb)
    edges = cv2.Canny(gray, 80, 160)
    min_len = max(8, int(min(h, w) * min_len_ratio))
    segs = cv2.HoughLinesP(edges, 1, np.pi / 180.0, threshold=max(10, min_len // 2),
                           minLineLength=min_len, maxLineGap=2)
    found = []
    if segs is not None:
        for s in segs[:max_items * 4]:
            x1, y1, x2, y2 = [int(v) for v in s[0]]
            if abs(y2 - y1) <= 1 and abs(x2 - x1) >= min_len:
                xa, xb = sorted((x1, x2))
                found.append({"orientation": "horizontal", "x1": xa, "y1": (y1 + y2) // 2,
                              "x2": xb, "y2": (y1 + y2) // 2, "length": xb - xa})
            elif abs(x2 - x1) <= 1 and abs(y2 - y1) >= min_len:
                ya, yb = sorted((y1, y2))
                found.append({"orientation": "vertical", "x1": (x1 + x2) // 2, "y1": ya,
                              "x2": (x1 + x2) // 2, "y2": yb, "length": yb - ya})
    found.sort(key=lambda z: -z["length"])
    kept: list[dict] = []
    for seg in found:
        duplicate = False
        for k in kept:
            if k["orientation"] != seg["orientation"]:
                continue
            if seg["orientation"] == "horizontal":
                same_line = abs(k["y1"] - seg["y1"]) <= 2
                lo, hi = max(k["x1"], seg["x1"]), min(k["x2"], seg["x2"])
            else:
                same_line = abs(k["x1"] - seg["x1"]) <= 2
                lo, hi = max(k["y1"], seg["y1"]), min(k["y2"], seg["y2"])
            overlap = max(0, hi - lo)
            shorter = max(1, min(k["length"], seg["length"]))
            if same_line and overlap / shorter >= 0.6:
                duplicate = True
                break
        if not duplicate:
            kept.append(seg)
        if len(kept) >= max_items:
            break
    return kept


def detect_rectangles(rgb: np.ndarray, min_w: int = 8, min_h: int = 6, min_area: int = 60,
                      max_items: int = 100) -> list[dict]:
    """Recognize rectangle-like controls/panels by contour + perimeter edge coverage."""
    h, w = rgb.shape[:2]
    gray = _gray(rgb)
    edges = cv2.Canny(gray, 60, 160)
    contours, _ = cv2.findContours(edges, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
    raw = []
    for c in contours:
        x, y, bw, bh = cv2.boundingRect(c)
        if bw < min_w or bh < min_h or bw * bh < min_area:
            continue
        if bw > 0.98 * w and bh > 0.98 * h:
            continue
        if bw / max(1, bh) > 80 or bh / max(1, bw) > 80:
            continue
        top = edges[max(0, y - 1):min(h, y + 2), x:x + bw].any(axis=0).mean()
        bottom = edges[max(0, y + bh - 2):min(h, y + bh + 1), x:x + bw].any(axis=0).mean()
        left = edges[y:y + bh, max(0, x - 1):min(w, x + 2)].any(axis=1).mean()
        right = edges[y:y + bh, max(0, x + bw - 2):min(w, x + bw + 1)].any(axis=1).mean()
        border_score = float((top + bottom + left + right) / 4.0)
        if border_score < 0.55:
            continue
        region = rgb[y:y + bh, x:x + bw]
        mean_rgb = [int(round(float(v))) for v in region.reshape(-1, 3).mean(axis=0)]
        border_rgb = [int(round(float(v))) for v in np.concatenate(
            [rgb[max(0, y - 1):min(h, y + 2), x:x + bw].reshape(-1, 3),
             rgb[max(0, y + bh - 2):min(h, y + bh + 1), x:x + bw].reshape(-1, 3)], axis=0).mean(axis=0)]
        if bw >= 160 and bh >= 100:
            kind = "dialog_or_panel"
        elif 12 <= bh <= 56 and bw >= 20:
            kind = "button_or_input"
        elif 8 <= bw <= 64 and 8 <= bh <= 64 and 0.6 <= bw / max(1, bh) <= 1.6:
            kind = "icon_or_check"
        else:
            kind = "box"
        raw.append({"bbox": [x, y, bw, bh], "area": int(bw * bh),
                    "aspect": round(bw / max(1, bh), 4), "border_score": round(border_score, 4),
                    "mean_rgb": mean_rgb, "border_rgb": border_rgb, "kind": kind})
    raw.sort(key=lambda z: (-z["area"], z["bbox"][1], z["bbox"][0]))
    kept: list[dict] = []
    for r in raw:
        x, y, bw, bh = r["bbox"]
        dup = False
        for k in kept:
            kx, ky, kw, kh = k["bbox"]
            inter_w = max(0, min(x + bw, kx + kw) - max(x, kx))
            inter_h = max(0, min(y + bh, ky + kh) - max(y, ky))
            inter = inter_w * inter_h
            union = bw * bh + kw * kh - inter
            iou = inter / max(1, union)
            if iou >= 0.85 or (abs(x - kx) <= 2 and abs(y - ky) <= 2 and abs(bw - kw) <= 2 and abs(bh - kh) <= 2):
                dup = True
                break
        if not dup:
            kept.append(r)
        if len(kept) >= max_items:
            break
    return kept


def detect_text_regions(rgb: np.ndarray, min_height: int = 5, max_height_ratio: float = 0.3,
                        max_items: int = 200) -> list[dict]:
    """Locate text-like glyph/word boxes via gradient connected components (no global dilation).

    Using connected components avoids merging text with nearby panel borders, while
    frame/loop components (empty center) and solid blocks are rejected by fill tests.
    """
    h, w = rgb.shape[:2]
    gray = _gray(rgb)
    grad = cv2.morphologyEx(gray, cv2.MORPH_GRADIENT, np.ones((3, 3), np.uint8))
    otsu_thr, _ = cv2.threshold(grad, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    thr = max(10, min(int(otsu_thr), 45))
    binary = (grad > thr).astype(np.uint8)
    n, labels, stats, _ = cv2.connectedComponentsWithStats(binary, connectivity=8)
    max_h = max(min_height + 2, int(h * max_height_ratio))
    comps = []
    for lab in range(1, n):
        x, y, bw, bh, area = [int(v) for v in stats[lab]]
        if bh < min_height or bh > max_h:
            continue
        if bw < 3 or bw > int(w * 0.98):
            continue
        if bw / max(1, bh) < 0.3 or bw / max(1, bh) > 80:
            continue
        if bw * bh > 0.25 * w * h:
            continue
        local = labels[y:y + bh, x:x + bw] == lab
        fill = float(local.mean())
        if fill < 0.08 or fill > 0.95:
            continue
        # Frames/rounded box outlines have pixels only near the perimeter and an
        # empty center; real text words/glyphs have ink in the center as well.
        if bw >= 24 and bh >= 10:
            cy0, cy1 = bh // 4, max(bh // 4 + 1, bh - bh // 4)
            cx0, cx1 = bw // 4, max(bw // 4 + 1, bw - bw // 4)
            center_fill = float(local[cy0:cy1, cx0:cx1].mean())
            if center_fill < 0.04:
                continue
        else:
            center_fill = fill
        comps.append({"bbox": [x, y, bw, bh], "height": bh, "width": bw,
                      "fill_ratio": round(fill, 4), "center_fill": round(center_fill, 4),
                      "area": area})
    # Merge horizontally adjacent glyph components into words.
    comps.sort(key=lambda b: (b["bbox"][1], b["bbox"][0]))
    used = [False] * len(comps)
    words = []
    for i, c in enumerate(comps):
        if used[i]:
            continue
        used[i] = True
        x, y, bw, bh = c["bbox"]
        members = 1
        changed = True
        while changed:
            changed = False
            for j, d in enumerate(comps):
                if used[j]:
                    continue
                jx, jy, jw, jh = d["bbox"]
                v_overlap = min(y + bh, jy + jh) - max(y, jy)
                if v_overlap <= 0 or v_overlap / max(1, min(bh, jh)) < 0.45:
                    continue
                gap = max(x, jx) - min(x + bw, jx + jw)
                if gap <= max(2, int(0.5 * max(bh, jh))):
                    used[j] = True
                    members += 1
                    nx0, ny0 = min(x, jx), min(y, jy)
                    nx1, ny1 = max(x + bw, jx + jw), max(y + bh, jy + jh)
                    x, y, bw, bh = nx0, ny0, nx1 - nx0, ny1 - ny0
                    changed = True
        union_fill = float((binary[y:y + bh, x:x + bw] > 0).mean())
        words.append({"bbox": [x, y, bw, bh], "height": bh, "width": bw,
                      "glyph_components": members, "fill_ratio": round(union_fill, 4)})
    words.sort(key=lambda b: (b["bbox"][1], b["bbox"][0]))
    return words[:max_items]


def group_text_lines(boxes: list[dict], x_gap_factor: float = 1.4) -> list[dict]:
    """Merge adjacent text boxes on the same baseline into text lines."""
    used = [False] * len(boxes)
    lines = []
    order = sorted(range(len(boxes)), key=lambda i: (boxes[i]["bbox"][1], boxes[i]["bbox"][0]))
    for i in order:
        if used[i]:
            continue
        used[i] = True
        x, y, bw, bh = boxes[i]["bbox"]
        members = [i]
        changed = True
        while changed:
            changed = False
            for j in order:
                if used[j]:
                    continue
                jx, jy, jw, jh = boxes[j]["bbox"]
                v_overlap = min(y + bh, jy + jh) - max(y, jy)
                if v_overlap <= 0 or v_overlap / max(1, min(bh, jh)) < 0.35:
                    continue
                gap = max(x, jx) - min(x + bw, jx + jw)
                if gap <= max(8, int(max(bh, jh) * x_gap_factor)):
                    used[j] = True
                    members.append(j)
                    nx0, ny0 = min(x, jx), min(y, jy)
                    nx1, ny1 = max(x + bw, jx + jw), max(y + bh, jy + jh)
                    x, y, bw, bh = nx0, ny0, nx1 - nx0, ny1 - ny0
                    changed = True
        lines.append({"bbox": [x, y, bw, bh], "boxes_count": len(members), "box_indices": sorted(members)})
    lines.sort(key=lambda l: (l["bbox"][1], l["bbox"][0]))
    return lines


def detect_layout_alignments(rects: list[dict], tol: float = 1.5, min_items: int = 2,
                             max_items: int = 80) -> list[dict]:
    """Cluster rectangle edges/centers to reveal row/column alignment and spacing."""
    kinds = ("left", "right", "center_x", "top", "bottom", "center_y")
    entries = {k: [] for k in kinds}
    for idx, r in enumerate(rects):
        x, y, w, h = r["bbox"] if isinstance(r, dict) else r
        entries["left"].append((float(x), idx))
        entries["right"].append((float(x + w), idx))
        entries["center_x"].append((float(x + w / 2.0), idx))
        entries["top"].append((float(y), idx))
        entries["bottom"].append((float(y + h), idx))
        entries["center_y"].append((float(y + h / 2.0), idx))
    out = []
    for kind in kinds:
        vals = sorted(entries[kind], key=lambda t: t[0])
        i = 0
        while i < len(vals):
            cluster = [vals[i]]
            j = i + 1
            while j < len(vals) and vals[j][0] - cluster[-1][0] <= tol:
                cluster.append(vals[j])
                j += 1
            ids = sorted({idx for _, idx in cluster})
            if len(ids) >= min_items:
                values = [v for v, _ in cluster]
                out.append({"kind": kind, "axis": "x" if kind in ("left", "right", "center_x") else "y",
                            "value": round(float(np.mean(values)), 2),
                            "spread": round(float(max(values) - min(values)), 3),
                            "items_count": len(ids), "item_indices": ids})
            i = j
    out.sort(key=lambda a: (-a["items_count"], a["axis"], a["kind"], a["value"]))
    return out[:max_items]


def inspect_image(rgb: np.ndarray, path: Path | None = None, top_colors: int = 16,
                  max_items: int = 100) -> dict:
    """Full single-screenshot inspection: palette, rects, text, lines, icons, alignment, contrast."""
    h, w = rgb.shape[:2]
    inv = inventory_image(rgb, path, top_colors, 40, max_items)
    rects = detect_rectangles(rgb, max_items=max_items)
    text_boxes = detect_text_regions(rgb, max_items=max_items * 2)
    text_lines = group_text_lines(text_boxes)
    seps = detect_long_lines(rgb, max_items=max_items)
    icons = [r for r in rects if r["kind"] == "icon_or_check"]
    alignments = detect_layout_alignments(rects, max_items=max_items)
    contrast = contrast_audit_image(rgb, top_n=max(8, top_colors))
    return {
        "width": int(w), "height": int(h),
        "sha256": sha256_file(path) if path else None,
        "unique_colors": inv["unique_colors"],
        "top_colors": inv["top_colors"],
        "rectangles_count": len(rects), "rectangles": rects,
        "text_regions_count": len(text_boxes), "text_regions": text_boxes,
        "text_lines_count": len(text_lines), "text_lines": text_lines,
        "separators_count": len(seps), "separators": seps,
        "icons_count": len(icons), "icons": icons,
        "alignments_count": len(alignments), "alignments": alignments,
        "candidate_boxes_count": inv["boxes_count"], "candidate_boxes": inv["boxes"],
        "lines_count": inv["lines_count"], "lines": inv["lines"],
        "horizontal_bands": inv["horizontal_bands"],
        "contrast": contrast,
    }


def _box_iou(a: dict, b: dict) -> float:
    ix0, iy0 = max(a["x"], b["x"]), max(a["y"], b["y"])
    ix1, iy1 = min(a["x"] + a["w"], b["x"] + b["w"]), min(a["y"] + a["h"], b["y"] + b["h"])
    inter = max(0, ix1 - ix0) * max(0, iy1 - iy0)
    union = a["w"] * a["h"] + b["w"] * b["h"] - inter
    return inter / max(1, union)


def match_template(target_rgb: np.ndarray, template_rgb: np.ndarray, threshold: float = 0.8,
                   scales: list[float] | None = None, max_matches: int = 50,
                   template_mask: np.ndarray | None = None, color_tolerance: float = 24.0) -> dict:
    """Color-aware, optionally alpha-masked, multi-scale template matching with cross-scale NMS."""
    tgray = _gray(target_rgb).astype(np.float32)
    tpl_gray0 = _gray(template_rgb).astype(np.float32)
    th0, tw0 = tpl_gray0.shape[:2]
    raw_scales = list(scales) if scales is not None else [1.0]
    valid_scales = []
    for s in raw_scales:
        try:
            sf = float(s)
        except Exception:
            continue
        if 0 < sf <= 16:
            valid_scales.append(sf)
    if not valid_scales:
        valid_scales = [1.0]
    masked = template_mask is not None and bool((template_mask > 0).any()) and not bool((template_mask > 0).all())
    candidates = []
    checked_per_scale = 2000
    for sc in valid_scales:
        tw = max(1, int(round(tw0 * sc)))
        th = max(1, int(round(th0 * sc)))
        if tw < 2 or th < 2 or tw > target_rgb.shape[1] or th > target_rgb.shape[0]:
            continue
        interp = cv2.INTER_AREA if sc < 1 else cv2.INTER_LINEAR
        tpl_g = tpl_gray0 if sc == 1.0 else cv2.resize(tpl_gray0, (tw, th), interpolation=interp)
        tpl_c = template_rgb if sc == 1.0 else cv2.resize(template_rgb, (tw, th), interpolation=interp)
        mask = None
        if masked:
            mask = template_mask.astype(np.uint8)
            if sc != 1.0:
                mask = cv2.resize(mask, (tw, th), interpolation=cv2.INTER_NEAREST)
            if int((mask > 0).sum()) < 4:
                continue
        if mask is not None:
            # Masked SQDIFF normalized by mask area * max channel range:
            # preserves brightness/color sensitivity and exact-match score 1.0.
            sq = cv2.matchTemplate(tgray, tpl_g, cv2.TM_SQDIFF, mask=mask.astype(np.float32))
            mask_area = float(max(1, int((mask > 0).sum())))
            res = 1.0 - np.clip(sq / (mask_area * (255.0 ** 2)), 0.0, 1.0)
        elif float(tpl_g.std()) < 1e-6:
            res = 1.0 - np.clip(cv2.matchTemplate(tgray, tpl_g, cv2.TM_SQDIFF_NORMED), 0.0, 1.0)
        else:
            res = cv2.matchTemplate(tgray, tpl_g, cv2.TM_CCOEFF_NORMED)
        res = np.nan_to_num(res, nan=0.0, posinf=1.0, neginf=0.0)
        ys, xs = np.where(res >= threshold)
        if len(xs) == 0:
            continue
        order = np.argsort(-res[ys, xs])[:checked_per_scale]
        for oi in order:
            x, y = int(xs[oi]), int(ys[oi])
            patch = target_rgb[y:y + th, x:x + tw].astype(np.int16)
            tpl_i = tpl_c.astype(np.int16)
            diff = np.abs(patch - tpl_i)
            if mask is not None:
                diff = diff[mask > 0]
            else:
                diff = diff.reshape(-1, diff.shape[2]) if diff.ndim == 3 else diff
            color_mae = float(diff.mean()) if diff.size else 0.0
            if color_mae > color_tolerance:
                continue
            candidates.append({"x": x, "y": y, "w": int(tw), "h": int(th),
                               "score": round(float(res[y, x]), 6), "scale": sc,
                               "color_mae": round(color_mae, 4)})
            if len(candidates) >= max_matches * 20:
                break
    candidates.sort(key=lambda m: (-m["score"], m["color_mae"]))
    kept: list[dict] = []
    for m in candidates:
        if any(_box_iou(m, k) >= 0.3 for k in kept):
            continue
        kept.append(m)
        if len(kept) >= max_matches:
            break
    return {
        "target_size": [int(target_rgb.shape[1]), int(target_rgb.shape[0])],
        "template_size": [int(template_rgb.shape[1]), int(template_rgb.shape[0])],
        "threshold": threshold,
        "scales": valid_scales,
        "color_tolerance": color_tolerance,
        "masked": masked,
        "matches_count": len(kept),
        "matches": kept,
    }


def annotate_compare(ref: np.ndarray, cand: np.ndarray, regions: list[dict], offset: dict,
                     subpixel: dict | None = None, local: dict | None = None) -> Image.Image:
    annotated = cand.copy()
    colors = {"major": (239, 24, 100), "minor": (255, 165, 0), "aa_or_pixel_noise": (255, 220, 40)}
    for r in regions:
        x, y, w, h = r["bbox"]
        color = colors.get(r.get("severity"), (239, 24, 100))
        cv2.rectangle(annotated, (x, y), (x + w - 1, y + h - 1), color, 1)
    pil = Image.fromarray(annotated)
    draw = ImageDraw.Draw(pil)
    label = f"regions={len(regions)} offset=({offset.get('dx')},{offset.get('dy')}) score={offset.get('match_score')}"
    if subpixel:
        label += f" sub=({subpixel.get('dx')},{subpixel.get('dy')})"
    if local:
        label += f" local_clusters={len(local.get('offset_clusters', []))}"
    draw.rectangle([0, 0, min(pil.width, 8 + len(label) * 7), 16], fill=(13, 26, 41))
    draw.text((4, 2), label, fill=(255, 255, 255))
    return pil


def annotate_inventory(rgb: np.ndarray, boxes: list[dict]) -> Image.Image:
    annotated = rgb.copy()
    for b in boxes:
        x, y, w, h = b["bbox"]
        cv2.rectangle(annotated, (x, y), (x + w - 1, y + h - 1), (0, 220, 120), 1)
    return Image.fromarray(annotated)


def annotate_inspect(rgb: np.ndarray, inspected: dict) -> Image.Image:
    annotated = rgb.copy()
    for r in inspected.get("rectangles", []):
        x, y, w, h = r["bbox"]
        cv2.rectangle(annotated, (x, y), (x + w - 1, y + h - 1), (0, 220, 120), 1)
    for t in inspected.get("text_regions", []):
        x, y, w, h = t["bbox"]
        cv2.rectangle(annotated, (x, y), (x + w - 1, y + h - 1), (40, 140, 255), 1)
    for s in inspected.get("separators", []):
        cv2.line(annotated, (s["x1"], s["y1"]), (s["x2"], s["y2"]), (255, 200, 0), 1)
    return Image.fromarray(annotated)


def _parse_box(text: str | None) -> list[int] | None:
    if not text:
        return None
    parts = [int(p.strip()) for p in text.split(",")]
    if len(parts) != 4:
        raise ValueError("box must be x,y,w,h")
    return parts


def cmd_compare(args) -> None:
    ref_p, cand_p = Path(args.ref), Path(args.actual)
    ref = load_rgb(ref_p)
    cand = load_rgb(cand_p)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    tol = args.tolerance
    metrics = compute_metrics(ref, cand, tol, allow_size_mismatch=True)
    merge_gap = getattr(args, "merge_gap", 0)
    reg_analysis = analyze_regions(ref, cand, tol, args.min_area, args.max_regions, merge_gap,
                                   allow_size_mismatch=True)
    regions = reg_analysis["regions"]
    offset = detect_offset(ref, cand, args.max_shift, tol, allow_size_mismatch=True)
    subpixel = detect_subpixel_offset(ref, cand)
    palette = compare_palette(ref, cand)
    alpha = alpha_diff_stats(ref_p, cand_p)
    local = None
    if ref.shape == cand.shape:
        local = detect_local_offsets(ref, cand, max_shift=min(8, args.max_shift or 8))
    region_offsets = detect_region_offsets(ref, cand, regions, max_shift=args.max_shift or 8, tol=tol,
                                           allow_size_mismatch=True) if regions else []
    alpha_ok = alpha.get("alpha_zero_diff") is not False
    local_ok = local is None or local.get("all_local_offsets_zero", True)
    exact_zero = (metrics["zero_diff"] and metrics["size_match"] and alpha_ok and offset["offset_zero"]
                  and reg_analysis["regions_total"] == 0 and palette["palette_equal"] and local_ok)
    report = {
        "reference": str(ref_p.resolve()),
        "reference_sha256": sha256_file(ref_p),
        "candidate": str(cand_p.resolve()),
        "candidate_sha256": sha256_file(cand_p),
        "metrics": metrics,
        "regions_count": reg_analysis["regions_total"],
        "regions_total": reg_analysis["regions_total"],
        "regions_returned": reg_analysis["regions_returned"],
        "regions_truncated": reg_analysis["truncated"],
        "kind_counts": reg_analysis["kind_counts"],
        "regions": regions,
        "offset": offset,
        "subpixel_offset": subpixel,
        "local_offsets": local,
        "region_offsets": region_offsets,
        "palette_diff": palette,
        "alpha_diff": alpha,
        "size_mismatch": metrics["size_mismatch"],
        "exact_zero_diff": exact_zero,
    }
    (out / "recognize_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    annotate_compare(ref, cand, regions, offset, subpixel, local).save(out / "annotated.png")
    print(json.dumps({
        "exact_zero_diff": report["exact_zero_diff"],
        "metrics": metrics,
        "regions_count": report["regions_count"],
        "kind_counts": report["kind_counts"],
        "top_regions": regions[:10],
        "offset": offset,
        "subpixel_offset": subpixel,
        "local_offset_clusters": (local or {}).get("offset_clusters"),
        "palette_equal": palette["palette_equal"],
        "alpha_diff": alpha,
        "region_offsets_nonzero": [r for r in region_offsets if r.get("dx") or r.get("dy")],
        "report": str((out / "recognize_report.json").resolve()),
        "annotated": str((out / "annotated.png").resolve()),
    }, ensure_ascii=False))
    if args.fail_on_diff and not report["exact_zero_diff"]:
        sys.exit(1)


def cmd_regions(args) -> None:
    ref = load_rgb(Path(args.ref))
    cand = load_rgb(Path(args.actual))
    out = analyze_regions(ref, cand, args.tolerance, args.min_area, args.max_regions,
                          getattr(args, "merge_gap", 0), allow_size_mismatch=True)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False))


def cmd_offset(args) -> None:
    ref = load_rgb(Path(args.ref))
    cand = load_rgb(Path(args.actual))
    result = detect_offset(ref, cand, args.max_shift, args.tolerance, allow_size_mismatch=True)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))


def cmd_local_offset(args) -> None:
    ref = load_rgb(Path(args.ref))
    cand = load_rgb(Path(args.actual))
    result = detect_local_offsets(ref, cand, args.tile_size, args.max_shift)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("tile_size", "tiles_total", "tiles_textured", "nonzero_tiles",
                                           "all_local_offsets_zero", "uniform_shift", "distinct_shifts", "offset_clusters")},
                     ensure_ascii=False))


def cmd_subpixel(args) -> None:
    ref = load_rgb(Path(args.ref))
    cand = load_rgb(Path(args.actual))
    result = detect_subpixel_offset(ref, cand)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))


def cmd_palette(args) -> None:
    ref = load_rgb(Path(args.ref))
    cand = load_rgb(Path(args.actual))
    result = compare_palette(ref, cand, args.top)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    if args.fail_on_diff and not result["palette_equal"]:
        sys.exit(1)


def cmd_contrast(args) -> None:
    if args.image:
        rgb = load_rgb(Path(args.image))
        box = _parse_box(args.box)
        result = contrast_audit_image(rgb, box)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(result, ensure_ascii=False))
        if args.fail_on_low:
            ok = result["passes_text_4_5"] if args.kind == "text" else result["passes_control_3_0"]
            if not ok or result["uniform"]:
                sys.exit(1)
        return
    if not args.fg or not args.bg:
        raise SystemExit("--image or both --fg and --bg are required")
    def parse_hex(code: str) -> list[int]:
        s = code.strip().lstrip("#")
        if len(s) != 6:
            raise ValueError("color must be #RRGGBB")
        return [int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16)]
    fg, bg = parse_hex(args.fg), parse_hex(args.bg)
    ratio = wcag_contrast_ratio(fg, bg)
    threshold = 4.5 if args.kind == "text" else 3.0
    result = {"fg": f"#{fg[0]:02X}{fg[1]:02X}{fg[2]:02X}", "bg": f"#{bg[0]:02X}{bg[1]:02X}{bg[2]:02X}",
              "ratio": round(ratio, 3), "threshold": threshold, "ok": ratio >= threshold, "kind": args.kind}
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    if args.fail_on_low and not result["ok"]:
        sys.exit(1)


def cmd_inspect(args) -> None:
    p = Path(args.image)
    rgb = load_rgb(p)
    result = inspect_image(rgb, p, args.top_colors, args.max_items)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.annotated:
        Path(args.annotated).parent.mkdir(parents=True, exist_ok=True)
        annotate_inspect(rgb, result).save(args.annotated)
    print(json.dumps({k: result[k] for k in ("width", "height", "unique_colors", "rectangles_count", "text_regions_count",
                                           "text_lines_count", "separators_count", "icons_count", "alignments_count")},
                     ensure_ascii=False))
    print(json.dumps({"rectangles": result["rectangles"][:6], "text_regions": result["text_regions"][:6],
                      "contrast": {k: result["contrast"][k] for k in ("background", "min_contrast", "passes_text_4_5", "passes_control_3_0", "uniform")}},
                     ensure_ascii=False))


def cmd_scale(args) -> None:
    ref = load_rgb(Path(args.ref))
    cand = load_rgb(Path(args.actual))
    scales = [float(s) for s in args.scales.split(",")] if args.scales else None
    result = detect_scale(ref, cand, scales)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))


def cmd_inventory(args) -> None:
    p = Path(args.image)
    rgb = load_rgb(p)
    inv = inventory_image(rgb, p, args.top_colors, args.min_box_area, args.max_items)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(inv, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.annotated:
        Path(args.annotated).parent.mkdir(parents=True, exist_ok=True)
        annotate_inventory(rgb, inv["boxes"]).save(args.annotated)
    print(json.dumps({k: inv[k] for k in ("width", "height", "unique_colors", "edge_pixels", "lines_count", "boxes_count")}, ensure_ascii=False))
    print(json.dumps({"top_colors": inv["top_colors"][:8], "boxes": inv["boxes"][:10]}, ensure_ascii=False))


def load_template_with_mask(path: Path) -> tuple[np.ndarray, np.ndarray | None]:
    with Image.open(path) as im:
        arr = np.array(im.convert("RGBA"), dtype=np.uint8)
    rgb = arr[:, :, :3].copy()
    alpha = arr[:, :, 3]
    if alpha.min() < 255:
        mask = (alpha >= 128).astype(np.uint8) * 255
        return rgb, mask
    return rgb, None


def cmd_match(args) -> None:
    target = load_rgb(Path(args.target))
    template, mask = load_template_with_mask(Path(args.template))
    scales = []
    if args.scales:
        for part in args.scales.split(","):
            part = part.strip()
            if part:
                try:
                    scales.append(float(part))
                except ValueError:
                    pass
    res = match_template(target, template, args.threshold, scales or [1.0], args.max_matches,
                         template_mask=mask, color_tolerance=args.color_tolerance)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False))


def _synthetic_scene() -> np.ndarray:
    rgb = np.full((160, 240, 3), (240, 240, 240), dtype=np.uint8)
    rgb[12:52, 12:110] = (32, 96, 180)      # top-left button
    rgb[12:52, 130:210] = (60, 140, 60)     # top-right button
    rgb[72:112, 40:200] = (210, 170, 40)    # middle bar
    for x in range(20, 220, 10):
        rgb[124, x:x + 4] = (20, 20, 20)    # dashed line
    return rgb


def _ui_fixture() -> np.ndarray:
    rgb = np.full((200, 360, 3), (245, 245, 245), dtype=np.uint8)
    rgb[16:84, 16:344] = (252, 252, 252)
    cv2.rectangle(rgb, (16, 16), (343, 83), (120, 120, 120), 1)
    rgb[26:60, 28:120] = (225, 225, 225)
    cv2.rectangle(rgb, (28, 26), (119, 59), (110, 110, 110), 1)
    rgb[26:60, 132:224] = (225, 225, 225)
    cv2.rectangle(rgb, (132, 26), (223, 59), (110, 110, 110), 1)
    cv2.line(rgb, (20, 100), (340, 100), (180, 180, 180), 1)
    cv2.putText(rgb, "File Edit View", (28, 78), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (25, 25, 25), 1, cv2.LINE_AA)
    rgb[120:150, 40:200] = (255, 255, 255)
    rgb[126:144, 46:120] = (119, 119, 119)   # #777 on white: 4.48:1 (< 4.5)
    rgb[165:190, 250:330] = (30, 120, 60)
    return rgb


def _make_scene_with_square() -> tuple[np.ndarray, np.ndarray]:
    ref = np.full((160, 240, 3), (240, 240, 240), dtype=np.uint8)
    ref[30:40, 30:70] = (60, 60, 60)
    ref[120:130, 150:160] = (20, 20, 20)
    cand = ref.copy()
    cand[120:130, 150:160] = (240, 240, 240)
    cand[123:133, 155:165] = (20, 20, 20)
    return ref, cand


def cmd_self_test(_args) -> None:
    checks = []
    def ck(name, cond, detail=None):
        checks.append({"test": name, "ok": bool(cond), "detail": detail})
        if not cond:
            raise AssertionError(f"visual self-test {name} failed: {detail}")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        base = _synthetic_scene()
        ref_p = tmp / "ref.png"
        Image.fromarray(base).save(ref_p)
        # 1px diff / tolerance / identical
        one = base.copy()
        one[0, 0] = (241, 240, 240)
        m1 = compute_metrics(base, one, 0)
        ck("1px_diff_exact", m1["changed_pixels"] == 1 and not m1["zero_diff"], m1)
        m_tol = compute_metrics(base, one, 1)
        ck("tolerance_1_absorbs_1px", m_tol["changed_pixels"] == 0 and m_tol["zero_diff"], m_tol)
        ck("identical_zero", compute_metrics(base, base.copy(), 0)["zero_diff"] is True)
        ck("identical_offset_zero", detect_offset(base, base.copy(), 8, 0)["offset_zero"] is True)
        # regions: two separate defects
        two = base.copy()
        two[20:30, 20:40] = (255, 0, 0)
        two[80:86, 160:190] = (0, 0, 0)
        reg_an = analyze_regions(base, two, 0, min_area=5)
        regs = reg_an["regions"]
        ck("regions_two_clusters", len(regs) == 2 and regs[0]["changed_pixels"] == 200 and regs[1]["changed_pixels"] == 180, regs)
        ck("region_bbox_and_delta", regs[0]["bbox"] == [20, 20, 20, 10] and regs[0]["peak_delta"] > 0, regs[0])
        ck("region_has_kind_severity", "kind" in regs[0] and "severity" in regs[0], regs[0])
        ck("region_counts_meta", reg_an["regions_total"] == 2 and not reg_an["truncated"], reg_an)
        # truncation must report total, not hide it
        trunc = analyze_regions(base, two, 0, min_area=5, max_regions=1)
        ck("regions_truncation_reported", trunc["regions_total"] == 2 and trunc["regions_returned"] == 1 and trunc["truncated"] is True, trunc)
        # gap merging
        gaps = base.copy()
        gaps[30:40, 30:40] = (255, 0, 0)
        gaps[30:40, 44:54] = (255, 0, 0)
        no_merge = analyze_regions(base, gaps, 0, min_area=10, merge_gap=0)
        merged = analyze_regions(base, gaps, 0, min_area=10, merge_gap=3)
        ck("merge_gap_clusters_nearby_defects", no_merge["regions_total"] == 2 and merged["regions_total"] == 1, {"no": no_merge["regions_total"], "yes": merged["regions_total"]})
        # line-like region classification
        line_diff = base.copy(); line_diff[150, 20:220] = (0, 0, 0)
        line_reg = analyze_regions(base, line_diff, 0, min_area=10)["regions"][0]
        ck("thin_line_classified", line_reg["kind"] == "line_or_border", line_reg)
        # offset detection: shift content right 5 down -3
        dx_true, dy_true = 5, -3
        shifted = np.full_like(base, (240, 240, 240))
        h, w = base.shape[:2]
        ys0, ys1 = max(0, -dy_true), min(h, h - dy_true)
        xs0, xs1 = max(0, -dx_true), min(w, w - dx_true)
        shifted[ys0 + dy_true:ys1 + dy_true, xs0 + dx_true:xs1 + dx_true] = base[ys0:ys1, xs0:xs1]
        off = detect_offset(base, shifted, max_shift=12, tol=0)
        ck("offset_detected", off["dx"] == dx_true and off["dy"] == dy_true, off)
        ck("offset_residual_zero_on_overlap", off["residual"].get("changed_pixels") == 0, off)
        # subpixel shift (3,2)
        M = np.float32([[1, 0, 3], [0, 1, 2]])
        sub_cand = cv2.warpAffine(base, M, (w, h), borderMode=cv2.BORDER_REPLICATE)
        sub = detect_subpixel_offset(base, sub_cand)
        ck("subpixel_offset_detected", abs(sub["dx"] - 3.0) <= 0.45 and abs(sub["dy"] - 2.0) <= 0.45 and sub["offset_zero"] is False, sub)
        sub_same = detect_subpixel_offset(base, base.copy())
        ck("subpixel_zero_on_same", sub_same["offset_zero"] is True, sub_same)
        # local block offsets: shift only the green button by (4,3)
        local_cand = base.copy()
        local_cand[12:52, 130:210] = (240, 240, 240)
        local_cand[15:55, 134:214] = (60, 140, 60)
        loc = detect_local_offsets(base, local_cand, tile_size=40, max_shift=8)
        has_shift = any(c["dx"] == 4 and c["dy"] == 3 for c in loc["offset_clusters"])
        ck("local_offset_detected", loc["all_local_offsets_zero"] is False and loc["nonzero_tiles"] >= 1 and has_shift, loc["offset_clusters"])
        loc_same = detect_local_offsets(base, base.copy(), tile_size=40, max_shift=8)
        ck("local_offsets_zero_on_same", loc_same["all_local_offsets_zero"] is True and loc_same["offset_clusters"] == [], loc_same["tiles_textured"])
        # region-local offset via moved black square
        sq_ref, sq_cand = _make_scene_with_square()
        sq_regs = analyze_regions(sq_ref, sq_cand, 0, min_area=5)["regions"]
        reg_offs = detect_region_offsets(sq_ref, sq_cand, sq_regs, max_shift=8)
        ck("region_offset_detected", any(r.get("dx") == 5 and r.get("dy") == 3 for r in reg_offs), reg_offs)
        # size mismatch must not crash and must be explicit
        crop = base[0:150, 0:230]
        mm = compute_metrics(base, crop, 0, allow_size_mismatch=True)
        ck("size_mismatch_reported", mm["size_match"] is False and mm["zero_diff"] is False and mm["size_delta"] == [-10, -10], mm)
        off_mm = detect_offset(base, crop, 8, 0, allow_size_mismatch=True)
        ck("size_mismatch_offset_safe", off_mm["size_mismatch"] is True, off_mm)
        try:
            compute_metrics(base, crop, 0)
            raised = False
        except ValueError:
            raised = True
        ck("size_mismatch_strict_api_raises", raised)
        # inventory
        inv = inventory_image(base, ref_p, min_box_area=30)
        ck("inventory_colors", inv["unique_colors"] >= 4 and any(c["hex"] == "#F0F0F0" for c in inv["top_colors"]), inv["top_colors"][:3])
        ck("inventory_boxes", inv["boxes_count"] >= 3, inv["boxes"][:5])
        ck("inventory_lines", inv["lines_count"] >= 2, inv["lines_count"])
        # palette comparison
        pal_same = compare_palette(base, base.copy())
        ck("palette_equal_same", pal_same["palette_equal"] is True and pal_same["unique_ref_colors"] == pal_same["unique_cand_colors"], pal_same)
        recol = base.copy(); recol[12:52, 130:210] = (160, 40, 160)
        pal_diff = compare_palette(base, recol)
        ck("palette_detects_color_change", pal_diff["palette_equal"] is False and pal_diff["only_in_ref"][0]["hex"] == "#3C8C3C" and pal_diff["only_in_cand"][0]["hex"] == "#A028A0", pal_diff)
        # WCAG contrast
        ck("contrast_black_white", abs(wcag_contrast_ratio((0, 0, 0), (255, 255, 255)) - 21.0) < 0.01)
        ck("contrast_gray_threshold", wcag_contrast_ratio((119, 119, 119), (255, 255, 255)) < 4.5, wcag_contrast_ratio((119, 119, 119), (255, 255, 255)))
        ui = _ui_fixture()
        ui_p = tmp / "ui.png"
        Image.fromarray(ui).save(ui_p)
        ca = contrast_audit_image(ui, [40, 120, 160, 30])
        ck("contrast_image_finds_low_gray", ca["uniform"] is False and ca["passes_text_4_5"] is False and ca["min_contrast"] < 4.6, ca)
        ca_uniform = contrast_audit_image(np.full((20, 20, 3), 200, dtype=np.uint8))
        ck("contrast_uniform_marked", ca_uniform["uniform"] is True and ca_uniform["min_contrast"] is None, ca_uniform)
        # structure inspection
        insp = inspect_image(ui, ui_p)
        ck("inspect_rectangles", insp["rectangles_count"] >= 3, insp["rectangles"][:5])
        ck("inspect_text_detected", insp["text_regions_count"] >= 1 and insp["text_lines_count"] >= 1, {"regions": insp["text_regions"][:5], "lines": insp["text_lines"]})
        if insp["text_regions"]:
            tb = insp["text_regions"][0]["bbox"]
            ck("inspect_text_overlaps_drawn_text", any(t["bbox"][1] < 88 and t["bbox"][1] + t["bbox"][3] > 60 and t["bbox"][0] < 250 for t in insp["text_regions"]), insp["text_regions"][:8])
        ck("inspect_separator_detected", any(s["orientation"] == "horizontal" and abs(s["y1"] - 100) <= 3 for s in insp["separators"]), insp["separators"][:8])
        rects_syn = [{"bbox": [10, 10, 50, 20]}, {"bbox": [70, 10, 50, 20]}, {"bbox": [10, 40, 50, 20]}]
        al = detect_layout_alignments(rects_syn)
        ck("alignment_rows_cols", any(a["kind"] == "top" and a["value"] == 10.0 and a["items_count"] == 2 for a in al)
           and any(a["kind"] == "left" and a["value"] == 10.0 and a["items_count"] == 2 for a in al), al)
        # template matching: exact, scaled, color-rejected, masked
        tpl = base[0:64, 0:122]
        m = match_template(base, tpl, threshold=0.85, scales=[1.0])
        found = any(abs(x["x"] - 0) <= 1 and abs(x["y"] - 0) <= 1 for x in m["matches"])
        ck("template_match_exact", found and m["matches_count"] >= 1, m)
        tpl_small = cv2.resize(base[0:64, 0:122], (61, 32), interpolation=cv2.INTER_AREA)
        ms = match_template(base, tpl_small, threshold=0.55, scales=[1.0, 1.5, 80.0 / 61.0], color_tolerance=48)
        ck("template_match_scale", ms["matches_count"] >= 1, ms["matches"][:2])
        color_bad = base.copy(); color_bad[12:52, 130:210] = (160, 40, 160)
        tpl_green = base[8:56, 126:214]
        m_color = match_template(color_bad, tpl_green, threshold=0.9, scales=[1.0], color_tolerance=24)
        m_color_off = match_template(color_bad, tpl_green, threshold=0.9, scales=[1.0], color_tolerance=255)
        ck("template_rejects_same_shape_wrong_color", m_color["matches_count"] == 0 and m_color_off["matches_count"] >= 1,
           {"tol24": m_color["matches_count"], "tol255": m_color_off["matches_count"]})
        # masked alpha template
        masked_target = np.full((80, 120, 3), (240, 240, 240), dtype=np.uint8)
        masked_target[30:54, 50:76] = (32, 96, 180)
        masked_target[8:16, 8:16] = (200, 30, 30)
        sprite = np.zeros((24, 26, 4), dtype=np.uint8)
        sprite[2:22, 2:24, :3] = (32, 96, 180)
        sprite[2:22, 2:24, 3] = 255
        m_mask = match_template(masked_target, sprite[:, :, :3], threshold=0.9, scales=[1.0],
                                template_mask=(sprite[:, :, 3] >= 128).astype(np.uint8) * 255)
        found_mask = any(abs(x["x"] - 50) <= 2 and abs(x["y"] - 30) <= 2 for x in m_mask["matches"])
        ck("template_masked_match", m_mask["masked"] is True and found_mask, m_mask["matches"][:3])
        # template bigger than target
        big = np.zeros((300, 300, 3), dtype=np.uint8)
        m_big = match_template(base, big, threshold=0.8, scales=[1.0])
        ck("template_bigger_returns_empty", m_big["matches_count"] == 0, m_big)
        # scale detection 1.25x
        up = cv2.resize(base, (300, 200), interpolation=cv2.INTER_LINEAR)
        sc = detect_scale(base, up, [1.0, 1.25, 1.5])
        ck("scale_detected_125", sc["best_scale"] == 1.25 and sc["best_ssim_overlap"] > 0.85, sc)
        # alpha-only difference
        rgba_ref = tmp / "rgba_ref.png"; rgba_cand = tmp / "rgba_cand.png"
        Image.fromarray(base).convert("RGBA").save(rgba_ref)
        arr = np.dstack([base, np.full(base.shape[:2], 128, dtype=np.uint8)])
        Image.fromarray(arr).save(rgba_cand)
        ad = alpha_diff_stats(rgba_ref, rgba_cand)
        ck("alpha_only_diff_detected", ad["alpha_zero_diff"] is False and ad["alpha_changed_pixels"] > 0, ad)
        # CLI compare report with diff + size mismatch + alpha
        out = tmp / "cmp"
        cand_p = tmp / "cand.png"
        Image.fromarray(two).save(cand_p)
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_compare(argparse.Namespace(ref=str(ref_p), actual=str(cand_p), out_dir=str(out), tolerance=0,
                                          min_area=1, max_regions=50, max_shift=8, fail_on_diff=False))
        ck("compare_report_written", (out / "recognize_report.json").is_file() and (out / "annotated.png").is_file())
        rep = json.loads((out / "recognize_report.json").read_text(encoding="utf-8"))
        ck("compare_report_fields", rep["exact_zero_diff"] is False and rep["regions_total"] == 2
           and "subpixel_offset" in rep and "palette_diff" in rep and "region_offsets" in rep, sorted(rep.keys()))
        crop_p = tmp / "crop.png"; Image.fromarray(base).crop((0, 0, 230, 150)).save(crop_p)
        out_mm = tmp / "cmp_mm"
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_compare(argparse.Namespace(ref=str(ref_p), actual=str(crop_p), out_dir=str(out_mm), tolerance=0,
                                          min_area=1, max_regions=50, max_shift=8, fail_on_diff=False))
        rep_mm = json.loads((out_mm / "recognize_report.json").read_text(encoding="utf-8"))
        ck("compare_size_mismatch_cli_ok", rep_mm["size_mismatch"] is True and rep_mm["exact_zero_diff"] is False, rep_mm["metrics"]["size_delta"])
        out_alpha = tmp / "cmp_alpha"
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_compare(argparse.Namespace(ref=str(rgba_ref), actual=str(rgba_cand), out_dir=str(out_alpha), tolerance=0,
                                          min_area=1, max_regions=50, max_shift=8, fail_on_diff=False))
        rep_alpha = json.loads((out_alpha / "recognize_report.json").read_text(encoding="utf-8"))
        ck("compare_alpha_diff_blocks_zero", rep_alpha["exact_zero_diff"] is False and rep_alpha["alpha_diff"]["alpha_zero_diff"] is False, rep_alpha["alpha_diff"])
        # identical compare report should be exact zero
        out_same = tmp / "cmp_same"
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_compare(argparse.Namespace(ref=str(ref_p), actual=str(ref_p), out_dir=str(out_same), tolerance=0,
                                          min_area=1, max_regions=50, max_shift=8, fail_on_diff=False))
        rep_same = json.loads((out_same / "recognize_report.json").read_text(encoding="utf-8"))
        ck("compare_identical_exact_zero", rep_same["exact_zero_diff"] is True, rep_same["metrics"])
    print(json.dumps({
        "self_test": "PASSED",
        "checks_count": len(checks),
        "checks": checks,
    }, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description="Visual recognition: diff clustering, offsets, palette, contrast, structure and template matching")
    sub = p.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("compare", help="Full visual diff: metrics, regions, global/local/subpixel offsets, palette, alpha")
    pc.add_argument("--ref", required=True)
    pc.add_argument("--actual", required=True)
    pc.add_argument("--out-dir", required=True)
    pc.add_argument("--tolerance", type=int, default=0, help="Per-channel delta threshold (default 0 = exact)")
    pc.add_argument("--min-area", type=int, default=1)
    pc.add_argument("--max-regions", type=int, default=200)
    pc.add_argument("--merge-gap", type=int, default=0, help="Merge diff regions separated by <= 2*gap px")
    pc.add_argument("--max-shift", type=int, default=None)
    pc.add_argument("--fail-on-diff", action="store_true")

    pr = sub.add_parser("regions", help="Return clustered, classified difference regions")
    pr.add_argument("--ref", required=True)
    pr.add_argument("--actual", required=True)
    pr.add_argument("--out", default=None)
    pr.add_argument("--tolerance", type=int, default=0)
    pr.add_argument("--min-area", type=int, default=1)
    pr.add_argument("--max-regions", type=int, default=200)
    pr.add_argument("--merge-gap", type=int, default=0)

    po = sub.add_parser("offset", help="Detect best global integer (dx,dy) shift and residual difference")
    po.add_argument("--ref", required=True)
    po.add_argument("--actual", required=True)
    po.add_argument("--out", default=None)
    po.add_argument("--max-shift", type=int, default=None)
    po.add_argument("--tolerance", type=int, default=0)

    pl = sub.add_parser("local-offset", help="Tile-wise local offset map to find shifted elements in regions")
    pl.add_argument("--ref", required=True)
    pl.add_argument("--actual", required=True)
    pl.add_argument("--out", default=None)
    pl.add_argument("--tile-size", type=int, default=64)
    pl.add_argument("--max-shift", type=int, default=8)

    psub = sub.add_parser("subpixel", help="Phase-correlation fractional offset estimate")
    psub.add_argument("--ref", required=True)
    psub.add_argument("--actual", required=True)
    psub.add_argument("--out", default=None)

    pp = sub.add_parser("palette", help="Compare exact color palettes between reference and candidate")
    pp.add_argument("--ref", required=True)
    pp.add_argument("--actual", required=True)
    pp.add_argument("--top", type=int, default=20)
    pp.add_argument("--out", default=None)
    pp.add_argument("--fail-on-diff", action="store_true")

    pcon = sub.add_parser("contrast", help="WCAG contrast audit from an image/box or two #RRGGBB colors")
    pcon.add_argument("--image", default=None)
    pcon.add_argument("--box", default=None, help="x,y,w,h region to audit")
    pcon.add_argument("--fg", default=None)
    pcon.add_argument("--bg", default=None)
    pcon.add_argument("--kind", choices=("text", "control"), default="text")
    pcon.add_argument("--out", default=None)
    pcon.add_argument("--fail-on-low", action="store_true")

    pins = sub.add_parser("inspect", help="Recognize rectangles, text regions, separators, icons, alignment and contrast")
    pins.add_argument("--image", required=True)
    pins.add_argument("--out", default=None)
    pins.add_argument("--annotated", default=None)
    pins.add_argument("--top-colors", type=int, default=16)
    pins.add_argument("--max-items", type=int, default=100)

    pscale = sub.add_parser("scale", help="Detect candidate render scale relative to reference (DPI scaling)")
    pscale.add_argument("--ref", required=True)
    pscale.add_argument("--actual", required=True)
    pscale.add_argument("--scales", default=None, help="Comma-separated candidate scale factors")
    pscale.add_argument("--out", default=None)

    pi = sub.add_parser("inventory", help="Recognize palette, edge lines, candidate UI boxes and bands")
    pi.add_argument("--image", required=True)
    pi.add_argument("--out", default=None)
    pi.add_argument("--annotated", default=None)
    pi.add_argument("--top-colors", type=int, default=16)
    pi.add_argument("--min-box-area", type=int, default=40)
    pi.add_argument("--max-items", type=int, default=100)

    pm = sub.add_parser("match", help="Color-aware, alpha-masked multi-scale template matching with cross-scale NMS")
    pm.add_argument("--target", required=True)
    pm.add_argument("--template", required=True)
    pm.add_argument("--out", default=None)
    pm.add_argument("--threshold", type=float, default=0.8)
    pm.add_argument("--scales", default="1.0", help="Comma-separated scale factors, e.g. 1.0,1.25,1.5")
    pm.add_argument("--max-matches", type=int, default=50)
    pm.add_argument("--color-tolerance", type=float, default=24.0, help="Max RGB MAE for a match (255 disables color check)")

    sub.add_parser("self-test", help="Run synthetic detection self-tests")

    pwa = sub.add_parser("widget-align", help="Structural UI widget-to-widget alignment & pixel drift audit")
    pwa.add_argument("--ref", required=True)
    pwa.add_argument("--actual", required=True)
    pwa.add_argument("--max-dist", type=float, default=48.0)
    pwa.add_argument("--min-area", type=int, default=120)
    pwa.add_argument("--annotated", default=None)
    pwa.add_argument("--out", default=None)

    plg = sub.add_parser("layout-grid", help="Extract desktop UI structural skeleton (bars, sidebars, canvas, spacing)")
    plg.add_argument("--image", required=True)
    plg.add_argument("--out", default=None)

    pbc = sub.add_parser("batch-compare", help="Batch visual + widget parity comparison across two screenshot directories")
    pbc.add_argument("--ref-dir", required=True)
    pbc.add_argument("--actual-dir", required=True)
    pbc.add_argument("--ref-prefix", default="")
    pbc.add_argument("--actual-prefix", default="")
    pbc.add_argument("--out", default=None)
    args = p.parse_args()
    if args.cmd == "compare":
        cmd_compare(args)
    elif args.cmd == "regions":
        cmd_regions(args)
    elif args.cmd == "offset":
        cmd_offset(args)
    elif args.cmd == "local-offset":
        cmd_local_offset(args)
    elif args.cmd == "subpixel":
        cmd_subpixel(args)
    elif args.cmd == "palette":
        cmd_palette(args)
    elif args.cmd == "contrast":
        cmd_contrast(args)
    elif args.cmd == "inspect":
        cmd_inspect(args)
    elif args.cmd == "scale":
        cmd_scale(args)
    elif args.cmd == "inventory":
        cmd_inventory(args)
    elif args.cmd == "match":
        cmd_match(args)
    elif args.cmd == "self-test":
        cmd_self_test(args)
    elif args.cmd == "widget-align":
        from visual_recognize_v2 import analyze_widget_alignment
        res = analyze_widget_alignment(
            Path(args.ref),
            Path(args.actual),
            max_dist_px=args.max_dist,
            min_area=args.min_area,
            annotated_out=Path(args.annotated) if args.annotated else None,
        )
        txt = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(txt + "\n", encoding="utf-8")
        print(txt)
    elif args.cmd == "layout-grid":
        from visual_recognize_v2 import analyze_layout_grid
        res = analyze_layout_grid(Path(args.image))
        txt = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(txt + "\n", encoding="utf-8")
        print(txt)
    elif args.cmd == "batch-compare":
        from visual_recognize_v2 import run_batch_compare
        res = run_batch_compare(
            Path(args.ref_dir),
            Path(args.actual_dir),
            ref_prefix=args.ref_prefix,
            actual_prefix=args.actual_prefix,
            compute_metrics_fn=compute_metrics,
        )
        txt = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(txt + "\n", encoding="utf-8")
        print(txt)


if __name__ == "__main__":
    main()
