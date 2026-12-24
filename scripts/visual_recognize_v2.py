#!/usr/bin/env python3
"""Modular Visual Recognition v2 Extensions for `visual_recognize.py`.

Adds three portable, zero-hardcoded-path generic UI visual recognition engines:
  - `widget-align`: Structural UI widget-to-widget matching between reference
    and candidate screenshots with per-widget `(dx, dy, dw, dh)` drift, color
    delta, missing/extra widget detection, and annotated PNG overlay.
  - `layout-grid`: Single-screenshot desktop UI structural skeleton extractor
    (top ribbon/toolbar height, bottom status bar height, left/right sidebar
    widths, central viewport bbox, and dominant spacing rhythm).
  - `batch-compare`: Multi-screen visual parity scorer comparing all paired
    screenshots across two directories and ranking screens by parity score.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from PIL import Image, ImageDraw


def _load_rgb(path: Path) -> np.ndarray:
    with Image.open(path) as im:
        return np.array(im.convert("RGB"), dtype=np.uint8)


def _detect_ui_widgets(rgb: np.ndarray, *, min_area: int = 120, max_items: int = 180) -> list[dict[str, Any]]:
    """Extract rectangular UI widget candidates (buttons, inputs, panels, tabs) via edge contours."""
    h, w = rgb.shape[:2]
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    edges = cv2.Canny(gray, 50, 150)
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (3, 3))
    closed = cv2.morphologyEx(edges, cv2.MORPH_CLOSE, kernel)
    contours, _ = cv2.findContours(closed, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)

    raw: list[dict[str, Any]] = []
    max_area = int(w * h * 0.65)
    for cnt in contours:
        x, y, bw, bh = cv2.boundingRect(cnt)
        area = bw * bh
        if area < min_area or area > max_area or bw < 10 or bh < 10:
            continue
        patch = rgb[y : y + bh, x : x + bw]
        mean_rgb = [round(float(patch[:, :, c].mean()), 1) for c in range(3)]
        raw.append({
            "x": int(x),
            "y": int(y),
            "w": int(bw),
            "h": int(bh),
            "cx": round(x + bw / 2.0, 1),
            "cy": round(y + bh / 2.0, 1),
            "area": int(area),
            "mean_rgb": mean_rgb,
        })

    # Non-maximum deduplication of nearly identical overlapping rectangles
    raw.sort(key=lambda b: (-b["area"], b["y"], b["x"]))
    kept: list[dict[str, Any]] = []
    for cand in raw:
        dup = False
        for k in kept:
            if _box_iou(cand, k) > 0.88:
                dup = True
                break
        if not dup:
            kept.append(cand)
        if len(kept) >= max_items:
            break
    kept.sort(key=lambda b: (b["y"], b["x"]))
    return kept


def _box_iou(a: dict[str, Any], b: dict[str, Any]) -> float:
    ax1, ay1, ax2, ay2 = a["x"], a["y"], a["x"] + a["w"], a["y"] + a["h"]
    bx1, by1, bx2, by2 = b["x"], b["y"], b["x"] + b["w"], b["y"] + b["h"]
    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
    ix2, iy2 = min(ax2, bx2), min(ay2, by2)
    inter = max(0, ix2 - ix1) * max(0, iy2 - iy1)
    if inter <= 0:
        return 0.0
    union = a["area"] + b["area"] - inter
    return float(inter) / float(union) if union > 0 else 0.0


def _rgb_dist(c1: list[float], c2: list[float]) -> float:
    return round(float(np.mean([abs(c1[i] - c2[i]) for i in range(3)])), 2)


def analyze_widget_alignment(
    ref_path: Path,
    actual_path: Path,
    *,
    max_dist_px: float = 48.0,
    min_area: int = 120,
    annotated_out: Path | None = None,
) -> dict[str, Any]:
    """Match structural UI widgets between reference and actual screenshots."""
    ref = _load_rgb(ref_path)
    act = _load_rgb(actual_path)
    ref_boxes = _detect_ui_widgets(ref, min_area=min_area)
    act_boxes = _detect_ui_widgets(act, min_area=min_area)

    used_act: set[int] = set()
    matched: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []

    for rb in ref_boxes:
        best_idx = -1
        best_score = -1.0
        for idx, ab in enumerate(act_boxes):
            if idx in used_act:
                continue
            dist = float(np.hypot(rb["cx"] - ab["cx"], rb["cy"] - ab["cy"]))
            if dist > max_dist_px:
                continue
            iou = _box_iou(rb, ab)
            cdist = _rgb_dist(rb["mean_rgb"], ab["mean_rgb"])
            score = iou * 2.0 + max(0.0, 1.0 - dist / max_dist_px) - (cdist / 255.0) * 0.5
            if score > best_score:
                best_score = score
                best_idx = idx
        if best_idx >= 0:
            used_act.add(best_idx)
            ab = act_boxes[best_idx]
            dx = ab["x"] - rb["x"]
            dy = ab["y"] - rb["y"]
            dw = ab["w"] - rb["w"]
            dh = ab["h"] - rb["h"]
            cdist = _rgb_dist(rb["mean_rgb"], ab["mean_rgb"])
            aligned = abs(dx) <= 1 and abs(dy) <= 1 and abs(dw) <= 2 and abs(dh) <= 2
            matched.append({
                "ref_box": [rb["x"], rb["y"], rb["w"], rb["h"]],
                "actual_box": [ab["x"], ab["y"], ab["w"], ab["h"]],
                "dx": int(dx),
                "dy": int(dy),
                "dw": int(dw),
                "dh": int(dh),
                "iou": round(_box_iou(rb, ab), 4),
                "color_mae": cdist,
                "aligned_1px": aligned,
            })
        else:
            missing.append({"ref_box": [rb["x"], rb["y"], rb["w"], rb["h"]], "mean_rgb": rb["mean_rgb"]})

    extra = [
        {"actual_box": [ab["x"], ab["y"], ab["w"], ab["h"]], "mean_rgb": ab["mean_rgb"]}
        for idx, ab in enumerate(act_boxes)
        if idx not in used_act
    ]

    if annotated_out is not None:
        im = Image.fromarray(act.copy())
        draw = ImageDraw.Draw(im)
        for m in matched:
            x, y, w, h = m["actual_box"]
            color = (0, 210, 90) if m["aligned_1px"] else (255, 185, 0)
            draw.rectangle([x, y, x + w, y + h], outline=color, width=2)
        for ms in missing:
            x, y, w, h = ms["ref_box"]
            draw.rectangle([x, y, x + w, y + h], outline=(235, 45, 45), width=2)
        for ex in extra:
            x, y, w, h = ex["actual_box"]
            draw.rectangle([x, y, x + w, y + h], outline=(0, 195, 255), width=1)
        annotated_out.parent.mkdir(parents=True, exist_ok=True)
        im.save(annotated_out)

    aligned_cnt = sum(1 for m in matched if m["aligned_1px"])
    return {
        "schema": "toolkit-visual-widget-align-v1",
        "ref_widget_count": len(ref_boxes),
        "actual_widget_count": len(act_boxes),
        "matched_count": len(matched),
        "aligned_1px_count": aligned_cnt,
        "shifted_count": len(matched) - aligned_cnt,
        "missing_count": len(missing),
        "extra_count": len(extra),
        "alignment_ratio": round(aligned_cnt / len(ref_boxes), 4) if ref_boxes else 1.0,
        "top_shifted": sorted(
            [m for m in matched if not m["aligned_1px"]],
            key=lambda m: -(abs(m["dx"]) + abs(m["dy"]) + abs(m["dw"]) + abs(m["dh"])),
        )[:25],
        "missing_widgets": missing[:25],
        "extra_widgets": extra[:25],
    }


def analyze_layout_grid(image_path: Path) -> dict[str, Any]:
    """Extract desktop UI structural skeleton (top bar, status bar, sidebars, canvas bbox, spacing rhythm)."""
    rgb = _load_rgb(image_path)
    h, w = rgb.shape[:2]
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)

    # Strong horizontal / vertical structural divider lines
    gy = np.abs(np.diff(gray, axis=0)).mean(axis=1)
    gx = np.abs(np.diff(gray, axis=1)).mean(axis=0)

    h_thresh = max(8.0, float(np.percentile(gy, 96)))
    v_thresh = max(8.0, float(np.percentile(gx, 96)))

    h_lines = [int(y) for y in np.where(gy >= h_thresh)[0]]
    v_lines = [int(x) for x in np.where(gx >= v_thresh)[0]]

    def _cluster_1d(vals: list[int], gap: int = 4) -> list[int]:
        if not vals:
            return []
        clusters: list[list[int]] = [[vals[0]]]
        for v in vals[1:]:
            if v - clusters[-1][-1] <= gap:
                clusters[-1].append(v)
            else:
                clusters.append([v])
        return [int(round(sum(c) / len(c))) for c in clusters]

    h_guides = _cluster_1d(h_lines)
    v_guides = _cluster_1d(v_lines)

    top_candidates = [y for y in h_guides if 20 <= y <= int(h * 0.30)]
    bottom_candidates = [y for y in h_guides if int(h * 0.78) <= y <= h - 16]
    left_candidates = [x for x in v_guides if 20 <= x <= int(w * 0.32)]
    right_candidates = [x for x in v_guides if int(w * 0.68) <= x <= w - 20]

    top_bar_h = top_candidates[-1] if top_candidates else 0
    bottom_bar_y = bottom_candidates[0] if bottom_candidates else h
    bottom_bar_h = h - bottom_bar_y
    left_w = left_candidates[-1] if left_candidates else 0
    right_x = right_candidates[0] if right_candidates else w
    right_w = w - right_x

    # Dominant vertical spacing rhythm between consecutive horizontal guides
    diffs = [h_guides[i + 1] - h_guides[i] for i in range(len(h_guides) - 1) if 4 <= h_guides[i + 1] - h_guides[i] <= 120]
    rhythm = int(np.median(diffs)) if diffs else 0

    return {
        "schema": "toolkit-visual-layout-grid-v1",
        "image_size": [int(w), int(h)],
        "top_bar_height_px": int(top_bar_h),
        "bottom_bar_height_px": int(bottom_bar_h),
        "left_sidebar_width_px": int(left_w),
        "right_sidebar_width_px": int(right_w),
        "canvas_bbox": [int(left_w), int(top_bar_h), int(max(0, right_x - left_w)), int(max(0, bottom_bar_y - top_bar_h))],
        "spacing_rhythm_px": int(rhythm),
        "horizontal_guides": h_guides[:40],
        "vertical_guides": v_guides[:40],
    }


def run_batch_compare(
    ref_dir: Path,
    actual_dir: Path,
    *,
    ref_prefix: str = "",
    actual_prefix: str = "",
    compute_metrics_fn: Any,
) -> dict[str, Any]:
    """Compare all paired PNG screenshots between `ref_dir` and `actual_dir`."""
    ref_map: dict[str, Path] = {}
    for p in sorted(ref_dir.glob("*.png")):
        key = p.stem
        if ref_prefix and key.startswith(ref_prefix):
            key = key[len(ref_prefix):]
        ref_map[key] = p

    act_map: dict[str, Path] = {}
    for p in sorted(actual_dir.glob("*.png")):
        key = p.stem
        if actual_prefix and key.startswith(actual_prefix):
            key = key[len(actual_prefix):]
        act_map[key] = p

    common = sorted(set(ref_map.keys()) & set(act_map.keys()))
    rows: list[dict[str, Any]] = []
    for key in common:
        ref_rgb = _load_rgb(ref_map[key])
        act_rgb = _load_rgb(act_map[key])
        m = compute_metrics_fn(ref_rgb, act_rgb, tol=0, allow_size_mismatch=True)
        walign = analyze_widget_alignment(ref_map[key], act_map[key])
        rows.append({
            "screen": key,
            "ref_file": ref_map[key].name,
            "actual_file": act_map[key].name,
            "ssim": m.get("ssim"),
            "edge_iou": m.get("edge_iou"),
            "rmse": m.get("rmse"),
            "changed_ratio": m.get("changed_ratio"),
            "widget_alignment_ratio": walign["alignment_ratio"],
            "missing_widgets": walign["missing_count"],
        })

    rows.sort(key=lambda r: float(r.get("ssim") or 0.0))
    mean_ssim = round(float(np.mean([r["ssim"] for r in rows])), 4) if rows else 0.0
    mean_edge = round(float(np.mean([r["edge_iou"] for r in rows])), 4) if rows else 0.0
    return {
        "schema": "toolkit-visual-batch-compare-v1",
        "paired_screens": len(rows),
        "mean_ssim": mean_ssim,
        "mean_edge_iou": mean_edge,
        "screens_ranked_worst_first": rows,
    }
