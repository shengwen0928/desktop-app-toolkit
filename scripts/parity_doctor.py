"""Parity Doctor: Fuses Pixel Diff (vision_diff) + UIA Tree (uia_snapshot) + Source Code Lookup (craft-anything).
Instead of just saying 'N pixels changed', it maps every changed pixel cluster to the exact
UIA control (Name, AutomationId, ControlType, Rect) and searches the target codebase for the
exact source file & line responsible for rendering that control.
"""
import argparse
import json
import os
import re
from pathlib import Path
from PIL import Image, ImageChops

from vision_diff import load_png


def rects_overlap(a: list[float], b: list[float]) -> bool:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax < bx + bw and ax + aw > bx and ay < by + bh and ay + ah > by


def iou_or_area(diff_box: list[float], uia_box: list[float]) -> float:
    ax, ay, aw, ah = diff_box
    bx, by, bw, bh = uia_box
    ix1, iy1 = max(ax, bx), max(ay, by)
    ix2, iy2 = min(ax + aw, bx + bw), min(ay + ah, by + bh)
    if ix2 <= ix1 or iy2 <= iy1:
        return 0.0
    inter = (ix2 - ix1) * (iy2 - iy1)
    return inter / max(1.0, bw * bh)


def find_source_hits(src_root: Path, keywords: list[str], limit: int = 5) -> list[dict]:
    hits = []
    skip = {".git", "target", "vendor", "node_modules"}
    clean_kw = [k for k in keywords if k and len(k) >= 3]
    if not clean_kw or not src_root.exists():
        return hits

    for dirpath, dirnames, filenames in os.walk(src_root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fname in filenames:
            if not fname.endswith((".rs", ".xaml", ".cs", ".py", ".ts")):
                continue
            fpath = Path(dirpath) / fname
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                for kw in clean_kw:
                    if kw in line:
                        hits.append({
                            "keyword": kw,
                            "file": str(fpath.relative_to(src_root)),
                            "line": lineno,
                            "snippet": line.strip()[:100],
                        })
                        if len(hits) >= limit:
                            return hits
    return hits


def diagnose(ref_png: Path, actual_png: Path, uia_json: Path | None, src_root: Path | None, origin_xy: tuple[int, int] = (0, 0)):
    a, b = load_png(ref_png), load_png(actual_png)
    if a.size != b.size:
        raise SystemExit(f"Resolution mismatch: {a.size} vs {b.size}")

    d = ImageChops.difference(a, b)
    rs, gs, bs, alpha = d.split()
    mask = ImageChops.lighter(ImageChops.lighter(rs, gs), ImageChops.lighter(bs, alpha))
    bbox = mask.getbbox()
    if not bbox:
        print(json.dumps({"status": "MATCH", "changed_pixels": 0, "suspects": []}, ensure_ascii=False))
        return

    ox, oy = origin_xy
    diff_rect = [bbox[0] + ox, bbox[1] + oy, bbox[2] - bbox[0], bbox[3] - bbox[1]]
    changed_pixels = a.width * a.height - mask.histogram()[0]

    suspects = []
    if uia_json and uia_json.exists():
        uia = json.loads(uia_json.read_text(encoding="utf-8"))
        nodes = uia.get("nodes", [])
        matched = []
        for n in nodes:
            r = n.get("rect")
            if not r or len(r) != 4 or r[2] <= 0 or r[3] <= 0:
                continue
            if rects_overlap(diff_rect, r):
                score = iou_or_area(diff_rect, r)
                # Prefer tighter leaf controls over huge container panels
                area = r[2] * r[3]
                matched.append((area, -score, n))
        matched.sort(key=lambda x: (x[0], x[1]))
        for _, _, n in matched[:8]:
            kws = [n.get("automationId", ""), n.get("name", "")]
            code_hits = find_source_hits(src_root, kws) if src_root else []
            suspects.append({
                "uia_path": n.get("path"),
                "control": n.get("control"),
                "name": n.get("name"),
                "automationId": n.get("automationId"),
                "rect": n.get("rect"),
                "source_candidates": code_hits,
            })

    report = {
        "status": "FAIL",
        "changed_pixels": changed_pixels,
        "diff_bbox_screen_xywh": diff_rect,
        "uia_suspects_count": len(suspects),
        "suspects": suspects,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description="Parity Doctor: Pixel Diff x UIA x Source Code Auto-Locator")
    p.add_argument("--ref", required=True)
    p.add_argument("--actual", required=True)
    p.add_argument("--uia", default=None, help="UIA snapshot JSON from uia_snapshot.ps1")
    p.add_argument("--src", default=None, help="Source code root to auto-locate suspect controls")
    p.add_argument("--origin", default="0,0", help="Client area top-left screen coordinates x,y (from capture.json bounds_ltrb[0..1])")
    args = p.parse_args()
    ox, oy = [int(v.strip()) for v in args.origin.split(",")]
    diagnose(
        Path(args.ref),
        Path(args.actual),
        Path(args.uia) if args.uia else None,
        Path(args.src) if args.src else None,
        (ox, oy),
    )


if __name__ == "__main__":
    main()
