"""Zero-tolerance pixel diff, scanline geometry profiler, and WCAG contrast checker.
Fuses strict pixel-by-pixel RGBA comparison (no resizing/masking/tolerance) with
interactive HTML inspection and 4x nearest-neighbor zoom.
"""
import argparse
import hashlib
import html
import json
import re
from pathlib import Path
from PIL import Image, ImageChops, ImageColor


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_png(path: Path) -> Image.Image:
    with Image.open(path) as im:
        if im.format != "PNG" or getattr(im, "n_frames", 1) != 1 or im.mode not in ("RGB", "RGBA"):
            raise ValueError(f"需單幀 RGB/RGBA PNG: {path}")
        if im.width * im.height > 40_000_000:
            raise ValueError("單圖限制 4000 萬像素")
        if im.getexif().get(274, 1) != 1:
            raise ValueError("請重新擷取未旋轉的畫面")
        return im.convert("RGBA")


def parse_roi(im: Image.Image, roi_str: str | None):
    if not roi_str:
        return (0, 0, im.width, im.height)
    parts = [int(x.strip()) for x in roi_str.split(",")]
    if len(parts) != 4:
        raise ValueError("ROI 必須為 x,y,w,h 四個整數")
    x, y, w, h = parts
    if x < 0 or y < 0 or w <= 0 or h <= 0 or x + w > im.width or y + h > im.height:
        raise ValueError(f"ROI 超出影像範圍: {parts} vs {im.size}")
    return (x, y, x + w, y + h)


def cmd_scan(path: Path, roi_str: str | None, axis: str, index: int, out_dir: Path):
    im = load_png(path)
    l, t, r, b = parse_roi(im, roi_str)
    horiz = axis == "row"
    if horiz and not (t <= index < b):
        raise ValueError(f"row index {index} 超出 [{t}, {b})")
    if not horiz and not (l <= index < r):
        raise ValueError(f"col index {index} 超出 [{l}, {r})")
    lo, hi = (l, r) if horiz else (t, b)
    runs = []
    for i in range(lo, hi):
        color = list(im.getpixel((i, index) if horiz else (index, i)))
        if not runs or color != runs[-1]["rgba"]:
            runs.append({"start": i, "end": i + 1, "rgba": color})
        else:
            runs[-1]["end"] = i + 1
    out_dir.mkdir(parents=True, exist_ok=True)
    crop = im.crop((l, t, r, b))
    if crop.width * crop.height <= 2_500_000:
        crop.resize((crop.width * 4, crop.height * 4), Image.Resampling.NEAREST).save(out_dir / "zoom4.png")
    result = {"image": sha256_file(path), "axis": axis, "index": index, "run_count": len(runs), "runs": runs}
    (out_dir / "runs.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Scanline {axis}={index}: {len(runs)} color runs -> {out_dir / 'runs.json'}")


def cmd_compare(ref_path: Path, actual_path: Path, out_dir: Path, roi_str: str | None = None):
    a, b = load_png(ref_path), load_png(actual_path)
    if a.size != b.size:
        raise ValueError(f"解析度不一致 ({a.size} vs {b.size})，禁止縮放後驗收")
    for key in ("icc_profile", "srgb", "gamma", "chromaticity"):
        if a.info.get(key) != b.info.get(key):
            raise ValueError(f"色彩描述不一致: {key}")

    l, t, r, bottom = parse_roi(a, roi_str)
    a_crop, b_crop = a.crop((l, t, r, bottom)), b.crop((l, t, r, bottom))
    d = ImageChops.difference(a_crop, b_crop)
    rs, gs, bs, alpha = d.split()
    mask = ImageChops.lighter(ImageChops.lighter(rs, gs), ImageChops.lighter(bs, alpha))
    h = mask.histogram()
    count = a_crop.width * a_crop.height - h[0]
    bd = mask.getbbox()
    coords = [l + bd[0], t + bd[1], bd[2] - bd[0], bd[3] - bd[1]] if bd else None
    stats = {
        "reference": sha256_file(ref_path),
        "candidate": sha256_file(actual_path),
        "area": [l, t, a_crop.width, a_crop.height],
        "pixels": a_crop.width * a_crop.height,
        "changed": count,
        "percent": 100.0 * count / (a_crop.width * a_crop.height),
        "bounds_xywh": coords,
        "peak_rgba": [mx for _, mx in d.getextrema()],
        "status": "FAIL" if count else "MATCH",
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    a_crop.save(out_dir / "reference.png")
    b_crop.save(out_dir / "candidate.png")
    Image.composite(
        Image.new("RGB", a_crop.size, "#ef1864"),
        a_crop.convert("L").convert("RGB").point(lambda v: v // 3),
        mask.point(lambda v: 255 if v else 0),
    ).save(out_dir / "changes.png")
    (out_dir / "metrics.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")

    html_doc = f"""<!doctype html><html lang="zh-Hant"><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Desktop UI ｜零容差像素檢視</title>
<style>body{{background:#0d1a29;color:#f1f5fb;font:16px system-ui;margin:24px}}button{{background:#204662;color:white;padding:.7em 1em;border:1px solid #577491;cursor:pointer;margin-right:6px}}button[aria-pressed=true]{{background:#107568}}div{{overflow:auto;max-height:72vh;margin-top:12px}}img{{display:block;image-rendering:pixelated}}strong{{color:#ff76a4}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}</style>
<h1>桌面介面｜零容差逐像素檢視</h1><p><strong>{count}</strong> 個像素有差異 ({stats['percent']:.4f}%)。粉紅色為 RGBA 差異。</p>
<button onclick="show(0)">參考圖</button><button onclick="show(1)">待測圖</button><button onclick="show(2)">差異標記</button>
<button onclick="zoom(1)">原尺寸 1x</button><button onclick="zoom(4)">近鄰放大 4x</button>
<div><img alt="局部圖像" id="view" src="changes.png"></div>
<script>const v=document.getElementById('view');function show(i){{v.src=['reference.png','candidate.png','changes.png'][i];document.querySelectorAll('button').forEach((e,j)=>e.setAttribute('aria-pressed',j==i))}}function zoom(n){{v.width=n*{a_crop.width}}}show(2)</script>
<details open><summary>精確數值與 SHA-256</summary><pre>{html.escape(json.dumps(stats,indent=2))}</pre></details></html>"""
    (out_dir / "index.html").write_text(html_doc, encoding="utf-8")
    print(json.dumps(stats, ensure_ascii=False))


def cmd_contrast(left: str, right: str, kind: str):
    def luminance(code: str) -> float:
        if not re.fullmatch(r"#[A-Fa-f0-9]{6}", code):
            raise ValueError("請用六位 #RRGGBB")
        rgb = [v / 255.0 for v in ImageColor.getrgb(code)]
        return sum(w * (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4) for w, v in zip((0.2126, 0.7152, 0.0722), rgb))

    a, b = sorted((luminance(left), luminance(right)))
    ratio = (b + 0.05) / (a + 0.05)
    threshold = {"text": 4.5, "control": 3.0}[kind]
    print(json.dumps({"ratio": round(ratio, 3), "threshold": threshold, "ok": ratio >= threshold}))


def main():
    p = argparse.ArgumentParser(description="Zero-Tolerance Pixel Diff, Scanline & Contrast Tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("compare", help="Compare two PNGs with 0-tolerance RGBA diff + HTML viewer")
    pc.add_argument("--ref", required=True)
    pc.add_argument("--actual", required=True)
    pc.add_argument("--out", required=True)
    pc.add_argument("--roi", default=None, help="Optional x,y,w,h ROI")

    ps = sub.add_parser("scan", help="Scan a single row or column to measure exact pixel run lengths")
    ps.add_argument("--image", required=True)
    ps.add_argument("--axis", choices=("row", "col"), required=True)
    ps.add_argument("--index", type=int, required=True)
    ps.add_argument("--out", required=True)
    ps.add_argument("--roi", default=None, help="Optional x,y,w,h ROI")

    pcon = sub.add_parser("contrast", help="Check WCAG contrast ratio between two #RRGGBB colors")
    pcon.add_argument("--left", required=True)
    pcon.add_argument("--right", required=True)
    pcon.add_argument("--kind", choices=("text", "control"), default="text")

    args = p.parse_args()
    if args.cmd == "compare":
        cmd_compare(Path(args.ref), Path(args.actual), Path(args.out), args.roi)
    elif args.cmd == "scan":
        cmd_scan(Path(args.image), args.roi, args.axis, args.index, Path(args.out))
    elif args.cmd == "contrast":
        cmd_contrast(args.left, args.right, args.kind)


if __name__ == "__main__":
    main()
