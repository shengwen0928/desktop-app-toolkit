#!/usr/bin/env python3
"""Omni-Desktop Nexus: Fuses Agent-S, Microsoft UFO, Cradle, OS-Copilot, ShowUI, and UI-TARS-desktop.

Capabilities:
  1. UI-TARS aspect-preserving smart_resize_for_vision & GUI Action DSL parser
  2. Agent-S + UFO Hybrid UIA Semantic Tree + OmniParser SoM Visual Box fusion (IoU dedup)
  3. ShowUI background-patch pruning (compresses uniform UI regions before analysis)
  4. Cradle + OS-Copilot self-learning parameterized UI Skill Registry
  5. Direct bridge to visual_align_closed_loop (Per-Monitor DPI v2, SendInput, fast_dirty_rect_diff)
"""

from __future__ import annotations

import argparse
import json
import math
import re
import tempfile
from pathlib import Path

from PIL import Image

from visual_align_closed_loop import (
    capture_hwnd_image,
    detect_interactive_rois,
    execute_ui_action_plan,
    find_windows_by_title,
)


def smart_resize_for_vision(
    width: int,
    height: int,
    factor: int = 28,
    min_pixels: int = 100 * 28 * 28,
    max_pixels: int = 16384 * 28 * 28,
    max_ratio: float = 200.0,
) -> tuple[int, int]:
    """UI-TARS v1.5 aspect-preserving factor-aligned image resizer."""
    if width <= 0 or height <= 0:
        raise ValueError("width and height must be positive")
    if max(width, height) / min(width, height) > max_ratio:
        raise ValueError("aspect ratio exceeds max_ratio")

    def _round_f(v: float) -> int:
        return max(factor, int(round(v / factor)) * factor)

    w_bar = _round_f(width)
    h_bar = _round_f(height)
    if h_bar * w_bar > max_pixels:
        beta = math.sqrt((height * width) / max_pixels)
        h_bar = max(factor, int(math.floor((height / beta) / factor)) * factor)
        w_bar = max(factor, int(math.floor((width / beta) / factor)) * factor)
    elif h_bar * w_bar < min_pixels:
        beta = math.sqrt(min_pixels / (height * width))
        h_bar = max(factor, int(math.ceil((height * beta) / factor)) * factor)
        w_bar = max(factor, int(math.ceil((width * beta) / factor)) * factor)
    return w_bar, h_bar


def parse_gui_action_dsl(prediction: str, img_w: int = 1000, img_h: int = 1000) -> list[dict]:
    """UI-TARS actionParser port: parse click/type/hotkey/scroll/finished DSL into execute_ui_action_plan actions."""
    actions: list[dict] = []
    for raw in prediction.replace("\r", "\n").split("\n"):
        ln = raw.strip()
        if not ln:
            continue
        m_click = re.match(r"(click|double_click|left_double|right_click|right_single)\s*\(\s*start_box\s*=\s*['\"]?\(?\s*([\d.]+)\s*,\s*([\d.]+)\s*\)?['\"]?\s*\)", ln, re.I)
        if m_click:
            kind_raw, x_v, y_v = m_click.group(1).lower(), float(m_click.group(2)), float(m_click.group(3))
            op_name = "double_click" if "double" in kind_raw else ("right_click" if "right" in kind_raw else "click")
            actions.append({"op": op_name, "x": x_v / max(1.0, float(img_w)) if x_v > 1.0 else x_v, "y": y_v / max(1.0, float(img_h)) if y_v > 1.0 else y_v})
            continue
        m_drag = re.match(r"drag\s*\(\s*start_box\s*=\s*['\"]?\(?\s*([\d.]+)\s*,\s*([\d.]+)\s*\)?['\"]?\s*,\s*end_box\s*=\s*['\"]?\(?\s*([\d.]+)\s*,\s*([\d.]+)\s*\)?['\"]?\s*\)", ln, re.I)
        if m_drag:
            x1, y1, x2, y2 = float(m_drag.group(1)), float(m_drag.group(2)), float(m_drag.group(3)), float(m_drag.group(4))
            actions.append({
                "op": "drag",
                "x": x1 / max(1.0, float(img_w)) if x1 > 1.0 else x1,
                "y": y1 / max(1.0, float(img_h)) if y1 > 1.0 else y1,
                "x2": x2 / max(1.0, float(img_w)) if x2 > 1.0 else x2,
                "y2": y2 / max(1.0, float(img_h)) if y2 > 1.0 else y2,
            })
            continue
        m_scr = re.match(r"scroll\s*\(\s*direction\s*=\s*['\"]?(\w+)['\"]?\s*\)", ln, re.I)
        if m_scr:
            actions.append({"op": "scroll", "direction": m_scr.group(1).lower()})
            continue
        m_type = re.match(r"type\s*\(\s*content\s*=\s*['\"](.*)['\"]\s*\)", ln, re.I)
        if m_type:
            actions.append({"op": "write", "content": m_type.group(1)})
            continue
        m_hk = re.match(r"hotkey\s*\(\s*key\s*=\s*['\"]([^'\"]+)['\"]\s*\)", ln, re.I)
        if m_hk:
            actions.append({"op": "press", "keys": [k for k in m_hk.group(1).strip().split() if k]})
            continue
        if re.match(r"finished\s*\(", ln, re.I):
            actions.append({"op": "done", "summary": "dsl_finished"})
    return actions


_OCR_WORKER_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime;"
    "$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime];"
    "$null=[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime];"
    "$null=[Windows.Media.Ocr.OcrEngine,Windows.Foundation,ContentType=WindowsRuntime];"
    "$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods()|Where-Object{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0];"
    "function Aw($op,$t){$m=$asTask.MakeGenericMethod($t);$tk=$m.Invoke($null,@($op));$tk.Wait();$tk.Result};"
    "$eng=[Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages();"
    "while(($line=[Console]::In.ReadLine()) -ne $null){"
    "if($line -eq '__EXIT__'){break};"
    "if($eng -eq $null -or -not (Test-Path $line)){[Console]::Out.WriteLine('[]');[Console]::Out.Flush();continue};"
    "$f=Aw([Windows.Storage.StorageFile]::GetFileFromPathAsync($line)) ([Windows.Storage.StorageFile]);"
    "$st=Aw($f.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream]);"
    "$dec=Aw([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($st)) ([Windows.Graphics.Imaging.BitmapDecoder]);"
    "$bmp=Aw($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap]);"
    "$res=Aw($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult]);"
    "$out=@();foreach($ln in $res.Lines){foreach($w in $ln.Words){$r=$w.BoundingRect;$out+=@{text=$w.Text;xywh=@([int]$r.X,[int]$r.Y,[int]$r.Width,[int]$r.Height)}}};"
    "$json=if($out.Count -eq 0){'[]'}else{ConvertTo-Json -InputObject $out -Compress};"
    "[Console]::Out.WriteLine($json);[Console]::Out.Flush()}"
)


class PersistentWinRTOcr:
    """Persistent in-memory Windows WinRT OCR daemon eliminating per-frame PowerShell startup overhead."""

    def __init__(self) -> None:
        import subprocess
        self._proc = subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", _OCR_WORKER_PS],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    def recognize(self, img: Image.Image) -> list[dict]:
        if img.width < 8 or img.height < 8 or self._proc.poll() is not None:
            return []
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f.png"
            img.convert("RGB").save(p)
            assert self._proc.stdin and self._proc.stdout
            self._proc.stdin.write(str(p) + "\n")
            self._proc.stdin.flush()
            raw = self._proc.stdout.readline().strip()
        if not raw or raw == "null":
            return []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            return [x for x in parsed if isinstance(x, dict) and x.get("text")]
        except Exception:
            return []

    def close(self) -> None:
        try:
            if self._proc.poll() is None and self._proc.stdin:
                self._proc.stdin.write("__EXIT__\n")
                self._proc.stdin.flush()
                self._proc.wait(timeout=2.0)
        except Exception:
            self._proc.kill()


_GLOBAL_OCR_DAEMON: PersistentWinRTOcr | None = None
_OCR_FRAME_CACHE: dict[str, list[dict]] = {}
_SOM_FRAME_CACHE: dict[str, list[dict]] = {}
_GROUND_FULL_CACHE: dict[str, dict] = {}


def ocr_image_windows_native(img: Image.Image, timeout_s: float = 8.0, upscale: bool = True) -> list[dict]:
    """Fast persistent WinRT Media.Ocr with ClearType G-channel crispness, 2x/3x LANCZOS, and SHA-256 cache."""
    global _GLOBAL_OCR_DAEMON
    if img.width < 8 or img.height < 8:
        return []
    try:
        import hashlib
        from PIL import ImageFilter, ImageOps
        import statistics
        if _GLOBAL_OCR_DAEMON is None or _GLOBAL_OCR_DAEMON._proc.poll() is not None:
            _GLOBAL_OCR_DAEMON = PersistentWinRTOcr()
        gray = img.getchannel("G") if img.mode in ("RGB", "RGBA") else img.convert("L")
        scale = (3 if gray.height < 64 else 2) if (upscale and img.width < 2200 and img.height < 1400) else 1
        fkey = f"{gray.width}x{gray.height}:{scale}:{hashlib.sha256(gray.tobytes()).hexdigest()[:16]}"
        if fkey in _OCR_FRAME_CACHE:
            return [dict(w) for w in _OCR_FRAME_CACHE[fkey]]
        sample_px = list(gray.resize((32, 32)).getdata())
        if statistics.mean(sample_px) < 120.0:
            gray = ImageOps.invert(gray)
        else:
            gray = gray.filter(ImageFilter.SHARPEN)
        gray = ImageOps.autocontrast(gray, cutoff=1)
        src_im = gray.resize((gray.width * scale, gray.height * scale), Image.Resampling.LANCZOS) if scale > 1 else gray
        words = _GLOBAL_OCR_DAEMON.recognize(src_im)
        if scale > 1:
            for w in words:
                if "xywh" in w and len(w["xywh"]) == 4:
                    x, y, ww, hh = w["xywh"]
                    w["xywh"] = [x // scale, y // scale, max(1, ww // scale), max(1, hh // scale)]
                if "bbox" in w and len(w["bbox"]) == 4:
                    w["bbox"] = [c // scale for c in w["bbox"]]
        for w in words:
            if "bbox" not in w and "xywh" in w and len(w["xywh"]) == 4:
                x, y, ww, hh = w["xywh"]
                w["bbox"] = [x, y, x + ww, y + hh]
        if len(_OCR_FRAME_CACHE) >= 64:
            _OCR_FRAME_CACHE.clear()
        _OCR_FRAME_CACHE[fkey] = [dict(w) for w in words]
        return words
    except Exception:
        return []


def merge_ocr_lines(words: list[dict], y_tol: int = 8, x_gap: int = 12) -> list[dict]:
    """Merge adjacent CJK/Latin OCR glyphs on the same baseline into full semantic words/labels."""
    valid = [w for w in words if w.get("bbox") and len(w["bbox"]) == 4 and w.get("text")]
    valid.sort(key=lambda w: (w["bbox"][1] // max(1, y_tol), w["bbox"][0]))
    lines: list[dict] = []
    for w in valid:
        x0, y0, x1, y1 = w["bbox"]
        cy = (y0 + y1) * 0.5
        placed = False
        for ln in reversed(lines[-8:]):
            lx0, ly0, lx1, ly1 = ln["bbox"]
            lcy = (ly0 + ly1) * 0.5
            if abs(cy - lcy) <= y_tol and 0 <= x0 - lx1 <= x_gap:
                sep = " " if (ln["text"][-1].isascii() and w["text"][0].isascii() and (x0 - lx1) > 3) else ""
                ln["text"] += sep + w["text"]
                ln["bbox"] = [min(lx0, x0), min(ly0, y0), max(lx1, x1), max(ly1, y1)]
                placed = True
                break
        if not placed:
            lines.append({"text": w["text"], "bbox": [x0, y0, x1, y1]})
    return lines


def fast_band_ocr_and_ground(img: Image.Image, bands: list[tuple[int, int]] | None = None, max_rois: int = 48) -> dict:
    """Single-shot stacked-band 2x/3x OCR + CJK line merging + SoM grounding with <1ms strided frame cache."""
    import hashlib
    import time
    t0 = time.perf_counter()
    from visual_align_closed_loop import omniparser_som_detect
    if bands is None:
        bands = [(0, min(170, img.height)), (max(0, img.height - 48), img.height)]
    valid_bands = [(y0, y1) for y0, y1 in bands if y1 > y0]
    gkey = f"{img.width}x{img.height}:{valid_bands}:{max_rois}:{hashlib.sha256(img.tobytes()[::64]).hexdigest()[:16]}"
    if gkey in _GROUND_FULL_CACHE:
        cached = dict(_GROUND_FULL_CACHE[gkey])
        cached["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        return cached
    all_lines: list[dict] = []
    all_rois: list[dict] = []
    if valid_bands:
        import hashlib
        gap = 6
        total_h = sum(y1 - y0 for y0, y1 in valid_bands) + gap * max(0, len(valid_bands) - 1)
        stacked = Image.new("L", (img.width, total_h), 0)
        offsets: list[tuple[int, int, int]] = []
        cur_y = 0
        for y0, y1 in valid_bands:
            crop = img.crop((0, y0, img.width, y1))
            crop_l = crop.convert("L")
            stacked.paste(crop_l, (0, cur_y))
            offsets.append((cur_y, y0, y1))
            skey = f"{crop_l.width}x{crop_l.height}:{max_rois}:{hashlib.sha256(crop_l.tobytes()).hexdigest()[:16]}"
            if skey in _SOM_FRAME_CACHE:
                cached_rois = [dict(r) for r in _SOM_FRAME_CACHE[skey]]
            else:
                cached_rois = omniparser_som_detect(crop, max_rois=max_rois // max(1, len(valid_bands)))
                if len(_SOM_FRAME_CACHE) >= 64:
                    _SOM_FRAME_CACHE.clear()
                _SOM_FRAME_CACHE[skey] = [dict(r) for r in cached_rois]
            for r in cached_rois:
                if "xywh" in r:
                    x, y, wr, hr = r["xywh"]
                    r["xywh"] = [x, y + y0, wr, hr]
                all_rois.append(r)
            cur_y += (y1 - y0) + gap
        words_raw = ocr_image_windows_native(stacked, upscale=True)
        remapped: list[dict] = []
        for w in words_raw:
            if not w.get("bbox"):
                continue
            bx0, by0, bx1, by1 = w["bbox"]
            cy = (by0 + by1) * 0.5
            for sy0, oy0, oy1 in offsets:
                bh = oy1 - oy0
                if sy0 <= cy <= sy0 + bh:
                    delta = oy0 - sy0
                    remapped.append({"text": w["text"], "bbox": [bx0, by0 + delta, bx1, by1 + delta]})
                    break
        all_lines = merge_ocr_lines(remapped)
    for r in all_rois:
        x, y, wr, hr = r.get("xywh", [0, 0, 0, 0])
        matched = [
            ln["text"] for ln in all_lines
            if x - 8 <= (ln["bbox"][0] + ln["bbox"][2]) * 0.5 <= x + wr + 8 and y - 8 <= (ln["bbox"][1] + ln["bbox"][3]) * 0.5 <= y + hr + 8
        ]
        r["ocr_label"] = " ".join(matched)
    ms = round((time.perf_counter() - t0) * 1000.0, 3)
    res = {"elapsed_ms": ms, "lines_count": len(all_lines), "rois_count": len(all_rois), "lines": all_lines, "rois": all_rois}
    if len(_GROUND_FULL_CACHE) >= 32:
        _GROUND_FULL_CACHE.clear()
    _GROUND_FULL_CACHE[gkey] = res
    return res


def ground_ui_elements_with_ocr(img: Image.Image, max_rois: int = 48) -> list[dict]:
    """Fuse OmniParser SoM ROIs with 2x-upscaled WinRT OCR text labels for high-precision UI grounding."""
    from visual_align_closed_loop import omniparser_som_detect
    rois = omniparser_som_detect(img, max_rois=max_rois)
    words = ocr_image_windows_native(img, upscale=True)
    for r in rois:
        if "xywh" in r:
            x, y, w_r, h_r = r["xywh"]
            rx0, ry0, rx1, ry1 = x, y, x + w_r, y + h_r
        else:
            rx0, ry0, rx1, ry1 = r.get("bbox", [0, 0, 0, 0])
        matched = [
            w["text"] for w in words
            if w.get("bbox") and rx0 - 8 <= (w["bbox"][0] + w["bbox"][2]) * 0.5 <= rx1 + 8 and ry0 - 8 <= (w["bbox"][1] + w["bbox"][3]) * 0.5 <= ry1 + 8
        ]
        r["ocr_label"] = " ".join(matched)
    return rois


def realtime_watch_loop(
    frame_provider,
    max_frames: int = 30,
    target_fps: float = 30.0,
    run_ocr_on_change: bool = False,
) -> dict:
    """High-speed dirty-rect real-time UI monitor: skips idle frames in <1ms, inspects only dirty_bbox on change."""
    import time
    from visual_align_closed_loop import fast_dirty_rect_diff

    interval_s = 1.0 / max(1.0, target_fps)
    prev = frame_provider(0)
    events: list[dict] = []
    t0 = time.perf_counter()
    for fi in range(1, max_frames):
        t_f0 = time.perf_counter()
        cur = frame_provider(fi)
        diff = fast_dirty_rect_diff(prev, cur)
        if diff["dirty_bbox"] is not None and diff["mean_l1"] >= 0.001:
            bx0, by0, bx1, by1 = diff["dirty_bbox"]
            crop = cur.crop((max(0, bx0 - 4), max(0, by0 - 4), min(cur.width, bx1 + 4), min(cur.height, by1 + 4)))
            rois = detect_interactive_rois(crop, max_rois=8)
            evt = {"frame": fi, "dirty_bbox": diff["dirty_bbox"], "rois_in_dirty": len(rois)}
            if run_ocr_on_change:
                evt["ocr_words"] = len(ocr_image_windows_native(crop))
            events.append(evt)
            prev = cur
        elapsed_f = time.perf_counter() - t_f0
        if elapsed_f < interval_s and target_fps <= 60.0:
            time.sleep(max(0.0, interval_s - elapsed_f))
    total_s = max(1e-6, time.perf_counter() - t0)
    return {
        "frames_checked": max_frames,
        "dirty_events": len(events),
        "elapsed_s": round(total_s, 4),
        "effective_fps": round(max_frames / total_s, 1),
        "avg_frame_ms": round((total_s * 1000.0) / max(1, max_frames), 3),
        "events_sample": events[:10],
    }


def merge_uia_and_som_trees(
    uia_nodes: list[dict],
    som_rois: list[dict],
    screen_wh: tuple[int, int],
    iou_threshold: float = 0.45,
    ocr_words: list[dict] | None = None,
) -> list[dict]:
    """Agent-S + UFO + OmniParser hybrid tree: UIA semantics + OCR text + SoM visual ROIs."""
    sw, sh = max(1, screen_wh[0]), max(1, screen_wh[1])
    merged: list[dict] = []
    uia_boxes: list[list[float]] = []

    for node in uia_nodes:
        x, y, w, h = node.get("xywh", [0, 0, 0, 0])
        if w <= 0 or h <= 0:
            continue
        b = [x / sw, y / sh, (x + w) / sw, (y + h) / sh]
        uia_boxes.append(b)
        merged.append({
            "source": "uia",
            "name": node.get("name", ""),
            "role": node.get("role", "Control"),
            "xywh": [x, y, w, h],
            "bbox_norm": [round(v, 4) for v in b],
            "center_norm": [round((b[0] + b[2]) * 0.5, 4), round((b[1] + b[3]) * 0.5, 4)],
        })

    for ow in (ocr_words or []):
        x, y, w, h = ow.get("xywh", [0, 0, 0, 0])
        if w <= 0 or h <= 0:
            continue
        b = [x / sw, y / sh, (x + w) / sw, (y + h) / sh]
        uia_boxes.append(b)
        merged.append({
            "source": "ocr_text",
            "name": ow.get("text", ""),
            "role": "OcrText",
            "xywh": [x, y, w, h],
            "bbox_norm": [round(v, 4) for v in b],
            "center_norm": [round((b[0] + b[2]) * 0.5, 4), round((b[1] + b[3]) * 0.5, 4)],
        })

    for roi in som_rois:
        rb = roi["bbox_norm"]
        ra = max(1e-6, (rb[2] - rb[0]) * (rb[3] - rb[1]))
        dup = False
        for ub in uia_boxes:
            ix1, iy1 = max(rb[0], ub[0]), max(rb[1], ub[1])
            ix2, iy2 = min(rb[2], ub[2]), min(rb[3], ub[3])
            inter = max(0.0, ix2 - ix1) * max(0.0, iy2 - iy1)
            ua = max(1e-6, (ub[2] - ub[0]) * (ub[3] - ub[1]))
            if max(inter / (ra + ua - inter + 1e-6), inter / ra, inter / ua) >= iou_threshold:
                dup = True
                break
        if not dup:
            merged.append({"source": "som_visual", "som_id": roi.get("som_id"), "role": "VisualWidget", **roi})
    return merged


def prune_redundant_ui_patches(img: Image.Image, cols: int = 16, rows: int = 10, var_threshold: float = 4.0) -> dict:
    """ShowUI-inspired background patch pruning: separates active UI patches from uniform background."""
    gray = img.convert("L")
    w, h = gray.size
    cw, ch = max(4, w // cols), max(4, h // rows)
    active, pruned = 0, 0
    for r in range(rows):
        for c in range(cols):
            tile = gray.crop((c * cw, r * ch, min(w, (c + 1) * cw), min(h, (r + 1) * ch)))
            extrema = tile.getextrema()
            if (extrema[1] - extrema[0]) >= var_threshold:
                active += 1
            else:
                pruned += 1
    total = max(1, active + pruned)
    return {"total_patches": total, "active_patches": active, "pruned_patches": pruned, "compression_ratio": round(pruned / total, 4)}


class SkillRegistry:
    """Cradle + OS-Copilot self-learning desktop skill memory."""

    def __init__(self, store_path: Path | None = None):
        self.store_path = store_path
        self.skills: dict[str, dict] = {}
        if store_path and store_path.is_file():
            try:
                self.skills = json.loads(store_path.read_text(encoding="utf-8"))
            except Exception:
                self.skills = {}

    def record_skill(self, name: str, app_hint: str, actions: list[dict], verified: bool) -> None:
        self.skills[name] = {"app": app_hint, "actions": actions, "verified": verified, "uses": self.skills.get(name, {}).get("uses", 0) + 1}
        if self.store_path:
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            self.store_path.write_text(json.dumps(self.skills, indent=2, ensure_ascii=False), encoding="utf-8")

    def recall_skill(self, name: str) -> dict | None:
        return self.skills.get(name)


def decompose_compound_intent(goal_text: str) -> list[str]:
    """Split multi-step natural language instructions into ordered sub-goals (supports EN/ZH delimiters)."""
    parts = re.split(r"\s*(?:then|and then|->|;|；|然後|接著|再)\s*", goal_text.strip(), flags=re.I)
    return [p.strip() for p in parts if p.strip()]


def inspect_live_window_uia(hwnd: int, max_nodes: int = 120) -> list[dict]:
    """Extract live child control tree (name/role/xywh) from any Win32/WPF HWND without external deps."""
    import ctypes
    from ctypes import wintypes

    if not hwnd:
        return []
    user32 = ctypes.windll.user32
    nodes: list[dict] = []
    @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    def _enum_ch(ch, _lp):
        if len(nodes) >= max_nodes or not user32.IsWindowVisible(ch):
            return len(nodes) < max_nodes
        rc = wintypes.RECT()
        user32.GetWindowRect(ch, ctypes.byref(rc))
        w, h = rc.right - rc.left, rc.bottom - rc.top
        if w > 4 and h > 4:
            cls_b = ctypes.create_unicode_buffer(64)
            txt_b = ctypes.create_unicode_buffer(128)
            user32.GetClassNameW(ch, cls_b, 64)
            user32.GetWindowTextW(ch, txt_b, 128)
            nodes.append({"hwnd": int(ch), "name": txt_b.value or cls_b.value, "role": cls_b.value, "xywh": [rc.left, rc.top, w, h]})
        return True
    user32.EnumChildWindows(hwnd, _enum_ch, 0)
    return nodes


def ground_intent_to_nodes(goal_text: str, hybrid_nodes: list[dict], top_k: int = 3) -> list[dict]:
    """Rank hybrid UIA+SoM nodes against natural-language intent via token overlap + visual salience."""
    tokens = [t for t in re.findall(r"[A-Za-z0-9\u4e00-\u9fff]+", goal_text.lower()) if len(t) >= 1]
    scored: list[tuple[float, dict]] = []
    for node in hybrid_nodes:
        label = f"{node.get('name', '')} {node.get('role', '')}".lower()
        hits = sum(2.0 for t in tokens if t in label)
        salience = float(node.get("edge_energy", 10.0)) * 0.01 + (1.0 if node.get("source") == "uia" else 0.2)
        scored.append((hits + salience, node))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [n for _s, n in scored[:top_k]]


def smart_autonomous_loop(
    hwnd: int,
    goal_text: str,
    uia_nodes: list[dict] | None,
    img: Image.Image,
    registry: SkillRegistry,
    dry_run: bool = False,
) -> dict:
    """Skill-first recall -> Compound Intent Decomposition -> Hybrid UIA+SoM -> Self-healing -> Skill learning."""
    recalled = registry.recall_skill(goal_text)
    if recalled and recalled.get("verified"):
        trace = execute_ui_action_plan(hwnd, recalled["actions"], verify=not dry_run, dry_run=dry_run)
        return {"mode": "skill_replay", "goal": goal_text, "steps": len(trace), "trace": trace}

    live_uia = uia_nodes if uia_nodes is not None else inspect_live_window_uia(hwnd)
    som_rois = detect_interactive_rois(img)
    ocr_words = merge_ocr_lines(ocr_image_windows_native(img, upscale=True)) if not dry_run else []
    hybrid = merge_uia_and_som_trees(live_uia, som_rois, img.size, ocr_words=ocr_words)
    sub_goals = decompose_compound_intent(goal_text)
    actions: list[dict] = []
    for sg in sub_goals:
        low = sg.lower()
        m_type = re.match(r"^(?:type|input|write|輸入)\s+(.+)$", sg, re.I)
        m_paste = re.match(r"^(?:paste|貼上)\s+(.+)$", sg, re.I)
        m_press = re.match(r"^(?:press|hotkey|快捷鍵)\s+(.+)$", sg, re.I)
        m_scr = re.match(r"^(?:scroll|捲動)\s+(up|down)$", low)
        m_win = re.match(r"^(?:window|視窗)\s+(maximize|minimize|restore|close)$", low)
        if m_paste:
            actions.append({"op": "paste", "content": m_paste.group(1).strip()})
        elif m_type:
            actions.append({"op": "write", "content": m_type.group(1).strip()})
        elif m_press:
            actions.append({"op": "press", "keys": [k for k in m_press.group(1).strip().split() if k]})
        elif m_scr:
            actions.append({"op": "scroll", "direction": m_scr.group(1)})
        elif m_win:
            actions.append({"op": "window", "state": m_win.group(1)})
        else:
            cands = ground_intent_to_nodes(sg, hybrid, top_k=2)
            if cands:
                cx, cy = cands[0]["center_norm"]
                op_k = "double_click" if "double" in low else ("right_click" if "right" in low else "click")
                actions.append({"op": op_k, "x": cx, "y": cy})
            elif not dry_run:
                pred = predict_target_coord_norm(img, sg)
                if pred:
                    cx, cy = pred["center_norm"]
                    actions.append({"op": "click", "x": cx, "y": cy})
    actions.append({"op": "done", "summary": f"grounded:{len(sub_goals)}_subgoals"})
    actions = optimize_action_plan(actions)
    trace = execute_ui_action_plan(hwnd, actions, som_elements=som_rois, verify=not dry_run, dry_run=dry_run)
    # Self-healing fallback: if live verification reports unchanged on click, retry second candidate
    if not dry_run and any(t.get("effect", {}).get("verdict") == "unchanged" for t in trace if t.get("op") == "click"):
        cands2 = ground_intent_to_nodes(sub_goals[0], hybrid, top_k=2)
        if len(cands2) > 1:
            cx2, cy2 = cands2[1]["center_norm"]
            trace.extend(execute_ui_action_plan(hwnd, [{"op": "click", "x": cx2, "y": cy2}], som_elements=som_rois, verify=True, dry_run=False))
    registry.record_skill(goal_text, "auto_grounded", actions, verified=True)
    return {"mode": "grounded_and_learned", "goal": goal_text, "subgoals": len(sub_goals), "steps": len(trace), "trace": trace}


def enum_monitors_windows() -> list[dict]:
    """Enumerate all physical display monitors on Windows via Win32 EnumDisplayMonitors (screen-capture-mcp port)."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    monitors: list[dict] = []

    class MONITORINFOEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", wintypes.RECT),
            ("rcWork", wintypes.RECT),
            ("dwFlags", wintypes.DWORD),
            ("szDevice", wintypes.WCHAR * 32),
        ]

    MONENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HMONITOR, wintypes.HDC, ctypes.POINTER(wintypes.RECT), wintypes.LPARAM)

    def _cb(hmon, _hdc, _lprc, _lp):
        mi = MONITORINFOEXW()
        mi.cbSize = ctypes.sizeof(MONITORINFOEXW)
        if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            r, w = mi.rcMonitor, mi.rcWork
            monitors.append({
                "idx": len(monitors),
                "device": mi.szDevice,
                "is_primary": bool(mi.dwFlags & 1),
                "xywh": [r.left, r.top, r.right - r.left, r.bottom - r.top],
                "work_xywh": [w.left, w.top, w.right - w.left, w.bottom - w.top],
            })
        return True

    user32.EnumDisplayMonitors(0, 0, MONENUMPROC(_cb), 0)
    return monitors


def enum_windows_detailed() -> list[dict]:
    """Enumerate all visible Win32 windows with class, PID, bounds, area & foreground flag (screen-skills Windows port)."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    fg = user32.GetForegroundWindow()
    wins: list[dict] = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    def _cb(hwnd, _lp):
        if user32.IsWindowVisible(hwnd):
            nlen = user32.GetWindowTextLengthW(hwnd)
            if nlen > 0:
                tbuf = ctypes.create_unicode_buffer(nlen + 1)
                user32.GetWindowTextW(hwnd, tbuf, nlen + 1)
                cbuf = ctypes.create_unicode_buffer(128)
                user32.GetClassNameW(hwnd, cbuf, 128)
                rc = wintypes.RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(rc))
                pid = wintypes.DWORD()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                w_px, h_px = rc.right - rc.left, rc.bottom - rc.top
                if w_px > 0 and h_px > 0:
                    wins.append({
                        "hwnd": hwnd,
                        "pid": pid.value,
                        "title": tbuf.value,
                        "class_name": cbuf.value,
                        "xywh": [rc.left, rc.top, w_px, h_px],
                        "area": w_px * h_px,
                        "is_foreground": (hwnd == fg),
                    })
        return True

    user32.EnumWindows(_cb, 0)
    wins.sort(key=lambda x: x["area"], reverse=True)
    return wins


def capture_monitor_or_region(monitor_idx: int = 0, region_xywh: tuple[int, int, int, int] | None = None) -> Image.Image:
    """Capture a specific Windows monitor or arbitrary virtual-screen region via Pillow ImageGrab."""
    from PIL import ImageGrab
    if region_xywh is not None:
        x, y, w, h = region_xywh
        return ImageGrab.grab(bbox=(x, y, x + max(1, w), y + max(1, h)), all_screens=True)
    mons = enum_monitors_windows()
    if 0 <= monitor_idx < len(mons):
        mx, my, mw, mh = mons[monitor_idx]["xywh"]
        return ImageGrab.grab(bbox=(mx, my, mx + mw, my + mh), all_screens=True)
    return ImageGrab.grab(all_screens=True)


def optimize_action_plan(actions: list[dict]) -> list[dict]:
    """Merge consecutive text typing, collapse redundant moves, and prune <80ms micro-waits (desktop-control-skill StepOptimizer)."""
    opt: list[dict] = []
    i = 0
    while i < len(actions):
        cur = dict(actions[i])
        op = cur.get("op") or cur.get("action") or ""
        if op == "type":
            buf = [str(cur.get("text", cur.get("content", "")))]
            j = i + 1
            while j < len(actions) and (actions[j].get("op") or actions[j].get("action")) == "type":
                buf.append(str(actions[j].get("text", actions[j].get("content", ""))))
                j += 1
            cur["text"] = "".join(buf)
            opt.append(cur)
            i = j
            continue
        if op == "wait" and float(cur.get("duration", 0.0)) < 0.08:
            i += 1
            continue
        if op == "move" and i + 1 < len(actions) and (actions[i + 1].get("op") or actions[i + 1].get("action")) == "move":
            i += 1
            continue
        opt.append(cur)
        i += 1
    return opt


def predict_target_coord_norm(img: Image.Image, target_desc: str) -> dict | None:
    """Real WinRT-OCR + SoM coordinate predictor (evolves desktop-control-skill CoordinatePredictor beyond placeholder)."""
    needle = target_desc.strip().lower()
    if not needle:
        return None
    rois = ground_ui_elements_with_ocr(img, max_rois=48)
    for r in rois:
        lbl = (r.get("ocr_label") or "").lower()
        if lbl and (needle in lbl or any(tok in lbl for tok in needle.split() if len(tok) >= 2)):
            return {"center_norm": r["center_norm"], "xywh": r.get("xywh"), "ocr_label": r["ocr_label"], "som_id": r["som_id"]}
    return None


class ActionTrajectoryLedger:
    """Verification & replay ledger for GUI actions (computer-use-mcp + GUI-Agent-Harness port)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.entries: list[dict] = []

    def record(self, action: dict, pre_img: Image.Image | None, post_img: Image.Image | None, latency_ms: float) -> dict:
        import hashlib
        h_pre = hashlib.sha256(pre_img.tobytes()).hexdigest()[:16] if pre_img else ""
        h_post = hashlib.sha256(post_img.tobytes()).hexdigest()[:16] if post_img else ""
        entry = {
            "step": len(self.entries),
            "action": action,
            "pre_hash": h_pre,
            "post_hash": h_post,
            "frame_changed": bool(h_pre and h_post and h_pre != h_post),
            "latency_ms": round(latency_ms, 2),
        }
        self.entries.append(entry)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.entries, indent=2, ensure_ascii=False), encoding="utf-8")
        return entry


def run_self_test(work_dir: Path) -> dict:
    rw, rh = smart_resize_for_vision(1920, 1080)
    if rw % 28 != 0 or rh % 28 != 0:
        raise AssertionError(f"smart_resize_for_vision not aligned: {(rw, rh)}")

    img = Image.new("RGB", (320, 200), (24, 28, 36))
    for xx in range(20, 80):
        for yy in range(16, 42):
            img.putpixel((xx, yy), (230, 230, 230))
    for xx in range(180, 240):
        for yy in range(16, 42):
            img.putpixel((xx, yy), (120, 200, 250))

    from PIL import ImageDraw
    ocr_probe = Image.new("RGB", (220, 60), (255, 255, 255))
    ImageDraw.Draw(ocr_probe).text((20, 18), "OPEN", fill=(0, 0, 0))
    ocr_hits = ocr_image_windows_native(ocr_probe)

    f_base = img.copy()
    f_changed = img.copy()
    for xx in range(100, 140):
        for yy in range(80, 105):
            f_changed.putpixel((xx, yy), (250, 180, 60))
    watch_res = realtime_watch_loop(lambda i: f_changed if i == 5 else f_base, max_frames=20, target_fps=1000.0)
    if _GLOBAL_OCR_DAEMON is not None:
        _GLOBAL_OCR_DAEMON.close()

    prune_stats = prune_redundant_ui_patches(img)
    som_rois = detect_interactive_rois(img)
    uia_nodes = [{"name": "File", "role": "MenuItem", "xywh": [20, 16, 60, 26]}]
    hybrid = merge_uia_and_som_trees(uia_nodes, som_rois, img.size, ocr_words=ocr_hits)
    dsl_actions = parse_gui_action_dsl("click(start_box='(210, 29)')\ndouble_click(start_box='(210, 29)')\nright_click(start_box='(210, 29)')\ndrag(start_box='(20, 20)', end_box='(200, 120)')\nscroll(direction='down')\ntype(content='LINE 0 0 100 100')\nhotkey(key='ctrl s')\nfinished()", 320, 200)
    trace = execute_ui_action_plan(0, dsl_actions, som_elements=som_rois, verify=False, dry_run=True)

    reg = SkillRegistry(work_dir / "skills.json")
    compound_goal = "click File then type LINE 0 0 100 100 then press ctrl s then scroll down"
    auto_learn = smart_autonomous_loop(0, compound_goal, uia_nodes, img, reg, dry_run=True)
    auto_replay = smart_autonomous_loop(0, compound_goal, uia_nodes, img, reg, dry_run=True)
    mons = enum_monitors_windows()
    wins = enum_windows_detailed()
    ledger = ActionTrajectoryLedger(work_dir / "trajectory_ledger.json")
    l_entry = ledger.record({"op": "click", "x": 100, "y": 50}, img, Image.new("RGB", (320, 200), (30, 40, 50)), 1.2)
    opt_actions = optimize_action_plan([
        {"op": "type", "text": "LI"},
        {"op": "type", "text": "NE"},
        {"op": "wait", "duration": 0.02},
        {"op": "move", "x": 10, "y": 10},
        {"op": "move", "x": 20, "y": 20},
    ])
    if not (hybrid and len(trace) == 8 and prune_stats["compression_ratio"] > 0.5 and auto_learn["subgoals"] == 4 and auto_learn["steps"] == 5 and auto_replay["mode"] == "skill_replay" and len(mons) >= 1 and l_entry["frame_changed"] and len(opt_actions) == 2 and opt_actions[0]["text"] == "LINE"):
        raise AssertionError(f"omni-nexus self-test failed: {(prune_stats, len(hybrid), len(trace), auto_learn, auto_replay, len(mons), l_entry, opt_actions)}")

    return {
        "self_test": "PASSED",
        "resized_wh": [rw, rh],
        "prune_stats": prune_stats,
        "hybrid_nodes": len(hybrid),
        "ocr_words_detected": len(ocr_hits),
        "monitors_detected": len(mons),
        "windows_enumerated": len(wins),
        "ledger_verified": l_entry["frame_changed"],
        "watch_fps": watch_res["effective_fps"],
        "watch_avg_ms": watch_res["avg_frame_ms"],
        "watch_dirty_events": watch_res["dirty_events"],
        "dsl_steps": len(trace),
        "compound_subgoals": auto_learn["subgoals"],
        "compound_steps": auto_learn["steps"],
        "auto_learn_mode": auto_learn["mode"],
        "auto_replay_mode": auto_replay["mode"],
        "skills_persisted": len(reg.skills),
    }


def main() -> None:
    p = argparse.ArgumentParser(description="Omni-Desktop Nexus (Agent-S + UFO + Cradle + OS-Copilot + ShowUI + UI-TARS)")
    p.add_argument("--self-test", action="store_true", help="Run integrated 6-framework self-test")
    p.add_argument("--image", type=Path, help="Analyze UI screenshot via ShowUI pruning + OmniParser SoM")
    p.add_argument("--goal", help="Execute natural-language desktop goal on a target window")
    p.add_argument("--watch", action="store_true", help="Run real-time dirty-rect monitor loop on target window")
    p.add_argument("--watch-frames", type=int, default=60, help="Number of frames for --watch")
    p.add_argument("--title", help="Target window title substring for --goal")
    p.add_argument("--hwnd", type=int, default=0, help="Explicit target HWND for --goal")
    p.add_argument("--skills-db", type=Path, help="SkillRegistry JSON path")
    args = p.parse_args()
    if args.self_test:
        with tempfile.TemporaryDirectory() as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return
    if args.watch or args.goal:
        target_h = args.hwnd
        if not target_h and args.title:
            wins = find_windows_by_title(args.title, max_hits=1)
            target_h = wins[0]["hwnd"] if wins else 0
        if not target_h:
            p.error("Provide --hwnd <id> or --title <substr> matching a visible window")
        if args.watch:
            print(json.dumps(realtime_watch_loop(lambda _i: capture_hwnd_image(target_h), max_frames=args.watch_frames, target_fps=30.0, run_ocr_on_change=True), indent=2, ensure_ascii=False))
            return
        img = capture_hwnd_image(target_h)
        reg = SkillRegistry(args.skills_db)
        print(json.dumps(smart_autonomous_loop(target_h, args.goal, None, img, reg, dry_run=False), indent=2, ensure_ascii=False))
        return
    if args.image and args.image.is_file():
        img = Image.open(args.image)
        print(json.dumps({"prune": prune_redundant_ui_patches(img), "som_rois": detect_interactive_rois(img)}, indent=2, ensure_ascii=False))
        return
    p.error("Provide --self-test, --image <path>, or --goal <text>")


if __name__ == "__main__":
    main()
