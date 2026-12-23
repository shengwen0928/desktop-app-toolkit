#!/usr/bin/env python3
"""Compare two UI screenshots for exact background RGB L1 diffs and horizontal transition Y-coordinates."""

import argparse
import numpy as np
from PIL import Image


def crop_box(arr: np.ndarray, spec: str) -> np.ndarray:
    if not spec:
        return arr
    l, t, r, b = [int(x.strip()) for x in spec.split(",")]
    h, w = arr.shape[:2]
    r = w + r if r <= 0 else r
    b = h + b if b <= 0 else b
    return arr[t:b, l:r]


def sample_rgb(img: np.ndarray, y: int, x0: int, x1: int) -> tuple[int, int, int]:
    if y >= img.shape[0]:
        return (0, 0, 0)
    x1 = min(x1, img.shape[1])
    return tuple(int(v) for v in np.median(img[y, x0:x1], axis=0))


def main() -> None:
    ap = argparse.ArgumentParser(description="Audit UI pixel & color parity between two screenshots")
    ap.add_argument("--actual", required=True, help="Actual app screenshot path")
    ap.add_argument("--reference", required=True, help="Reference screenshot path")
    ap.add_argument("--ref-crop", default="", help="Optional l,t,r,b crop for reference (e.g. 8,8,-8,-8)")
    ap.add_argument("--band-x", default="500,700", help="X range x0,x1 for top transition scan")
    ap.add_argument("--top-h", type=int, default=200, help="Top scan height in px")
    args = ap.parse_args()

    act = np.array(Image.open(args.actual).convert("RGB"))
    ref = crop_box(np.array(Image.open(args.reference).convert("RGB")), args.ref_crop)

    print(f"Actual shape: {act.shape} | Reference shape: {ref.shape}")
    x0, x1 = [int(v.strip()) for v in args.band_x.split(",")]
    for label, img in [("ACTUAL   ", act), ("REFERENCE", ref)]:
        prof = img[0 : args.top_h, x0:x1].mean(axis=1)
        edges = [y for y in range(1, len(prof)) if np.abs(prof[y] - prof[y - 1]).sum() > 14]
        print(f"{label} top edges (0..{args.top_h}px): {edges}")

    h = min(act.shape[0], ref.shape[0])
    bands = [
        ("TitleBar", 18, 600, 800),
        ("TabBar", 44, 600, 800),
        ("PanelBody", 95, 1100, 1300),
        ("FileTabBar", 164, 500, 800),
        ("Canvas", h // 2, 400, 700),
        ("StatusBar", h - 16, 400, 600),
    ]
    print("\n--- Region Background RGB Comparison ---")
    for name, y, bx0, bx1 in bands:
        c1 = sample_rgb(act, y, bx0, bx1)
        c2 = sample_rgb(ref, y, bx0, bx1)
        diff = sum(abs(a - b) for a, b in zip(c1, c2))
        print(f"  {name:12s} y={y:4d} | ACTUAL={c1} | REF={c2} | L1_diff={diff}")


if __name__ == "__main__":
    main()
