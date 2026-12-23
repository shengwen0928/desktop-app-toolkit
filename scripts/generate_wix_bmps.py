#!/usr/bin/env python3
"""Generate standard Windows Installer (WiX v5) dialog.bmp (493x312) and banner.bmp (493x58) from any logo image."""

import argparse
import os
from PIL import Image, ImageDraw


def parse_rgb(text: str) -> tuple[int, int, int]:
    parts = [int(p.strip()) for p in text.split(",")]
    if len(parts) != 3:
        raise ValueError(f"Expected R,G,B color, got: {text}")
    return (parts[0], parts[1], parts[2])


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate WiX v5 dialog.bmp and banner.bmp assets")
    ap.add_argument("--logo", required=True, help="Path to source logo/splash PNG/JPG")
    ap.add_argument("--out-dir", required=True, help="Output directory for dialog.bmp and banner.bmp")
    ap.add_argument("--sidebar-rgb", default="10,26,48", help="Left sidebar background RGB (default: 10,26,48)")
    ap.add_argument("--accent-rgb", default="14,165,233", help="Accent divider rule RGB (default: 14,165,233)")
    args = ap.parse_args()

    sidebar_rgb = parse_rgb(args.sidebar_rgb)
    accent_rgb = parse_rgb(args.accent_rgb)
    grid_rgb = tuple(min(255, c + 16) for c in sidebar_rgb)

    os.makedirs(args.out_dir, exist_ok=True)
    src = Image.open(args.logo).convert("RGBA")
    sw, sh = src.size
    crop_size = min(sw, sh)
    crop = src.crop(((sw - crop_size) // 2, (sh - crop_size) // 2, (sw + crop_size) // 2, (sh + crop_size) // 2))

    # 1. dialog.bmp (493x312)
    dlg = Image.new("RGB", (493, 312), (245, 248, 252))
    draw = ImageDraw.Draw(dlg)
    draw.rectangle([0, 0, 163, 311], fill=sidebar_rgb)
    for x in range(0, 164, 24):
        draw.line([(x, 0), (x, 311)], fill=grid_rgb, width=1)
    for y in range(0, 312, 24):
        draw.line([(0, y), (163, y)], fill=grid_rgb, width=1)
    draw.line([(163, 0), (163, 311)], fill=accent_rgb, width=2)
    badge = crop.resize((136, 136), Image.Resampling.LANCZOS)
    dlg.paste(badge, (14, 72), badge)
    dlg.save(os.path.join(args.out_dir, "dialog.bmp"), format="BMP")

    # 2. banner.bmp (493x58)
    ban = Image.new("RGB", (493, 58), (246, 249, 253))
    bdraw = ImageDraw.Draw(ban)
    bdraw.line([(0, 56), (492, 56)], fill=accent_rgb, width=2)
    mini = crop.resize((42, 42), Image.Resampling.LANCZOS)
    ban.paste(mini, (441, 7), mini)
    ban.save(os.path.join(args.out_dir, "banner.bmp"), format="BMP")
    print(f"Generated dialog.bmp and banner.bmp in {args.out_dir}")


if __name__ == "__main__":
    main()
