#!/usr/bin/env python3
"""Verify that every UI icon file referenced in source code exists and decodes cleanly in dark/light directories."""

import argparse
import os
import re
from PIL import Image


def main() -> None:
    ap = argparse.ArgumentParser(description="Audit button/icon asset completeness and readability")
    ap.add_argument("--icons-rs", required=True, help="Path to source file referencing icon filenames")
    ap.add_argument("--assets-dir", required=True, help="Directory containing dark/ and light/ folders")
    args = ap.parse_args()

    src = open(args.icons_rs, encoding="utf-8").read()
    referenced = sorted(set(re.findall(r'"([^"]+\.(?:tif|tiff|png|ico|bmp))"', src, re.I)))

    for sub in ("dark", "light"):
        sub_dir = os.path.join(args.assets_dir, sub)
        if not os.path.isdir(sub_dir):
            print(f"[WARN] Missing subdirectory: {sub_dir}")
            continue
        existing = set(os.listdir(sub_dir))
        missing = [f for f in referenced if f not in existing]
        unreadable = []
        for f in referenced:
            if f in existing:
                try:
                    with Image.open(os.path.join(sub_dir, f)) as im:
                        _ = im.convert("RGBA")
                except Exception as exc:
                    unreadable.append((f, str(exc)))
        print(f"[{sub}] total_files={len(existing)} referenced={len(referenced)} missing={len(missing)} unreadable={len(unreadable)}")
        if missing:
            print("  Missing:", missing[:20])
        if unreadable:
            print("  Unreadable:", unreadable[:20])


if __name__ == "__main__":
    main()
