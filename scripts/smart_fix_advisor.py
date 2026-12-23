"""Smart Fix Advisor: Automated Sub-Region Shift (dx, dy) & Color Delta Reverser.
Given a reference PNG, an actual PNG, and a diff bounding box (x, y, w, h),
it searches shifts dx, dy in [-8, +8] to detect exact pixel misalignment
(e.g. 'shifted by dx=+2px, dy=-1px'), computes exact dominant RGB/Hex deltas,
and suggests concrete Rust/egui or Win32 DLU adjustments.
"""
import argparse
import json
from collections import Counter
from pathlib import Path
from PIL import Image, ImageChops

from vision_diff import load_png


def analyze_region(ref_im: Image.Image, act_im: Image.Image, box_xywh: list[int], search_range: int = 8) -> dict:
    x, y, w, h = box_xywh
    # Clamp region safely inside image
    x = max(0, min(x, ref_im.width - 1))
    y = max(0, min(y, ref_im.height - 1))
    w = max(1, min(w, ref_im.width - x))
    h = max(1, min(h, ref_im.height - y))

    ref_patch = ref_im.crop((x, y, x + w, y + h))
    act_patch = act_im.crop((x, y, x + w, y + h))

    # 1. Exact shift search (dx, dy): find if moving act_patch by (dx, dy) aligns it with ref_patch
    best_dx, best_dy = 0, 0
    best_score = float("inf")
    zero_score = 0.0

    ref_px = ref_patch.load()
    for dy in range(-search_range, search_range + 1):
        for dx in range(-search_range, search_range + 1):
            ax0, ay0 = x + dx, y + dy
            if ax0 < 0 or ay0 < 0 or ax0 + w > act_im.width or ay0 + h > act_im.height:
                continue
            cand = act_im.crop((ax0, ay0, ax0 + w, ay0 + h))
            diff = ImageChops.difference(ref_patch, cand)
            # Sum of mean L1 across channels via histogram
            hist = diff.convert("RGB").histogram()
            # Quick L1 score: weighted sum of channel histograms
            l1 = sum((i % 256) * cnt for i, cnt in enumerate(hist))
            if dx == 0 and dy == 0:
                zero_score = l1
            if l1 < best_score:
                best_score = l1
                best_dx, best_dy = dx, dy

    shift_confidence = 0.0
    if zero_score > 0 and best_score < zero_score:
        shift_confidence = round(1.0 - (best_score / zero_score), 3)

    # 2. Dominant RGB color comparison at differing pixels
    d = ImageChops.difference(ref_patch, act_patch).convert("RGB")
    ref_colors = Counter()
    act_colors = Counter()
    d_px = d.load()
    a_px = act_patch.load()
    step = max(1, (w * h) // 4000)
    idx = 0
    for py in range(h):
        for px in range(w):
            idx += 1
            if idx % step != 0:
                continue
            if d_px[px, py] != (0, 0, 0):
                rc = ref_px[px, py][:3]
                ac = a_px[px, py][:3]
                ref_colors[f"#{rc[0]:02X}{rc[1]:02X}{rc[2]:02X}"] += 1
                act_colors[f"#{ac[0]:02X}{ac[1]:02X}{ac[2]:02X}"] += 1

    diagnosis = []
    if shift_confidence >= 0.45 and (best_dx != 0 or best_dy != 0):
        diagnosis.append(
            f"LAYOUT_SHIFT: 偵測到元件位移 (dx={best_dx:+d}px, dy={best_dy:+d}px, 置信度={shift_confidence:.1%})，"
            f"建議將待測端座標向 ({-best_dx:+d}, {-best_dy:+d}) 修正。"
        )
    if ref_colors and act_colors:
        top_ref = ref_colors.most_common(1)[0][0]
        top_act = act_colors.most_common(1)[0][0]
        if top_ref != top_act:
            diagnosis.append(f"COLOR_MISMATCH: 主要色碼差異 參考={top_ref} vs 待測={top_act}")

    return {
        "roi_xywh": [x, y, w, h],
        "detected_shift_px": {"dx": best_dx, "dy": best_dy, "confidence": shift_confidence},
        "top_ref_colors": ref_colors.most_common(3),
        "top_actual_colors": act_colors.most_common(3),
        "diagnosis": diagnosis if diagnosis else ["CONTENT_OR_FONT_RENDERING_DELTA: 非單純平移或底色差異，檢查字型/圓角/圖示細節"],
    }


def main():
    p = argparse.ArgumentParser(description="Smart Fix Advisor: Sub-Pixel Shift & Color Reverser")
    p.add_argument("--ref", required=True)
    p.add_argument("--actual", required=True)
    p.add_argument("--roi", required=True, help="x,y,w,h")
    p.add_argument("--range", type=int, default=8, help="Max pixel shift search radius")
    args = p.parse_args()

    ref_im = load_png(Path(args.ref))
    act_im = load_png(Path(args.actual))
    roi = [int(v.strip()) for v in args.roi.split(",")]
    res = analyze_region(ref_im, act_im, roi, search_range=args.range)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
