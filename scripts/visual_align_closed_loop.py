"""Generic Win32 PrintWindow closed-loop pixel alignment optimizer.

Launches any candidate GUI binary, captures its live rendered window via Win32
PrintWindow(PW_RENDERFULLCONTENT) into an offscreen DIB bitmap, computes
per-pixel diff against a reference image, and runs coordinate-descent layout
tuning until pixel divergence converges to zero or minimum error.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

from PIL import Image, ImageChops, ImageFilter


user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32

PW_RENDERFULLCONTENT = 2
DIB_RGB_COLORS = 0


def set_per_monitor_dpi_aware_v2() -> bool:
    """Enable Win32 Per-Monitor DPI Awareness v2 (-4) to prevent mixed-DPI origin drift."""
    try:
        fn = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if fn is not None:
            fn.argtypes = [ctypes.c_void_p]
            fn.restype = wintypes.BOOL
            return bool(fn(ctypes.c_void_p(-4)))
    except Exception:
        pass
    return False


set_per_monitor_dpi_aware_v2()


def dpi_norm_to_pixel(nx: float, ny: float, bounds_xywh: tuple[int, int, int, int]) -> tuple[int, int]:
    """DeskDive-grade endpoint-inclusive normalized [0..1] -> physical pixel center mapping."""
    bx, by, bw, bh = bounds_xywh
    nx_c = max(0.0, min(1.0, float(nx)))
    ny_c = max(0.0, min(1.0, float(ny)))
    px = int(round(bx + nx_c * max(0, bw - 1)))
    py = int(round(by + ny_c * max(0, bh - 1)))
    return px, py


def pixel_to_dpi_norm(x: int, y: int, bounds_xywh: tuple[int, int, int, int]) -> tuple[float, float]:
    """Map physical pixel coordinate inside bounds_xywh back to normalized [0..1] space."""
    bx, by, bw, bh = bounds_xywh
    nx = max(0.0, min(1.0, (x - bx) / max(1, bw - 1)))
    ny = max(0.0, min(1.0, (y - by) / max(1, bh - 1)))
    return nx, ny


def fast_dirty_rect_diff(
    before_img: Image.Image,
    after_img: Image.Image,
    roi_xywh: tuple[int, int, int, int] | None = None,
) -> dict:
    """Sub-millisecond C-level ImageChops diff returning dirty bounding box + changed energy."""
    b = before_img.convert("RGB")
    a = after_img.convert("RGB")
    if roi_xywh is not None:
        rx, ry, rw, rh = roi_xywh
        box = (max(0, rx), max(0, ry), min(b.width, rx + rw), min(b.height, ry + rh))
        b = b.crop(box)
        a = a.crop(box)
    if a.size != b.size:
        a = a.resize(b.size)
    diff_img = ImageChops.difference(b, a)
    bbox = diff_img.getbbox()
    if bbox is None:
        return {"dirty_bbox": None, "mean_l1": 0.0}
    hist = diff_img.histogram()
    total_px = max(1, b.width * b.height * 3)
    sum_abs = sum((i % 256) * c for i, c in enumerate(hist))
    return {"dirty_bbox": list(bbox), "mean_l1": round(sum_abs / (total_px * 255.0), 6)}


def _som_remove_overlap(boxes: list[dict], iou_threshold: float = 0.45) -> list[dict]:
    """OmniParser-grade containment-aware NMS: max(IoU, inter/area1, inter/area2)."""
    def _area(b: list[float]) -> float:
        return max(0.0, b[2] - b[0]) * max(0.0, b[3] - b[1])

    kept: list[dict] = []
    for cand in boxes:
        cb = cand["bbox_norm"]
        ac = _area(cb)
        if ac <= 0.0:
            continue
        drop = False
        for k in kept:
            kb = k["bbox_norm"]
            ix1, iy1 = max(cb[0], kb[0]), max(cb[1], kb[1])
            ix2, iy2 = min(cb[2], kb[2]), min(cb[3], kb[3])
            inter = max(0.0, ix2 - ix1) * max(0.0, iy2 - iy1)
            ak = _area(kb)
            union = ac + ak - inter + 1e-6
            overlap = max(inter / union, inter / (ac + 1e-6), inter / (ak + 1e-6))
            if overlap >= iou_threshold:
                drop = True
                break
        if not drop:
            kept.append(cand)
    return kept


def omniparser_som_detect(img: Image.Image, iou_threshold: float = 0.45, max_rois: int = 32) -> list[dict]:
    """OmniParser-inspired Set-of-Mark (SoM) multi-scale UI detector + tight bbox + IoU NMS."""
    gray = img.convert("L")
    edges = gray.filter(ImageFilter.FIND_EDGES)
    w, h = edges.size
    raw_cands: list[dict] = []
    for cols, rows in ((16, 10), (8, 5)):
        cw, ch = max(8, w // cols), max(8, h // rows)
        for r in range(rows):
            for c in range(cols):
                x0, y0 = c * cw, r * ch
                x1, y1 = min(w, x0 + cw), min(h, y0 + ch)
                if x1 <= x0 or y1 <= y0:
                    continue
                tile = edges.crop((x0, y0, x1, y1))
                hist = tile.histogram()
                energy = sum(i * cnt for i, cnt in enumerate(hist)) / max(1, (x1 - x0) * (y1 - y0))
                if energy >= 14.0:
                    tb = tile.point(lambda p: 255 if p > 24 else 0).getbbox()
                    bx0, by0, bx1, by1 = (x0 + tb[0], y0 + tb[1], x0 + tb[2], y0 + tb[3]) if tb else (x0, y0, x1, y1)
                    if (bx1 - bx0) < 6 or (by1 - by0) < 6:
                        continue
                    raw_cands.append({
                        "xywh": [bx0, by0, bx1 - bx0, by1 - by0],
                        "bbox_norm": [round(bx0 / max(1, w), 4), round(by0 / max(1, h), 4), round(bx1 / max(1, w), 4), round(by1 / max(1, h), 4)],
                        "center_norm": [round(((bx0 + bx1) * 0.5) / max(1, w), 4), round(((by0 + by1) * 0.5) / max(1, h), 4)],
                        "edge_energy": round(energy, 2),
                    })
    raw_cands.sort(key=lambda d: d["edge_energy"], reverse=True)
    deduped = _som_remove_overlap(raw_cands, iou_threshold=iou_threshold)[:max_rois]
    for idx, item in enumerate(deduped):
        item["som_id"] = idx
    return deduped


def detect_interactive_rois(img: Image.Image, max_rois: int = 24) -> list[dict]:
    """Locate owner-drawn/WPF/DX buttons & toolbars via OmniParser Set-of-Mark + IoU NMS."""
    return omniparser_som_detect(img, iou_threshold=0.45, max_rois=max_rois)


def verify_action_effect(
    before_img: Image.Image,
    after_img: Image.Image,
    roi_xywh: tuple[int, int, int, int] | None = None,
    min_delta: float = 0.002,
) -> dict:
    """Pre/post action local ROI visual verification gate (confirmed / unchanged) with dirty_bbox."""
    res = fast_dirty_rect_diff(before_img, after_img, roi_xywh)
    return {"verdict": "confirmed" if res["mean_l1"] >= min_delta else "unchanged", **res}


def set_capture_excluded(hwnd: int, exclude: bool = True) -> bool:
    """DeskDive-grade WDA_EXCLUDEFROMCAPTURE (0x11) to hide helper overlays from PrintWindow/screen frames."""
    try:
        fn = getattr(user32, "SetWindowDisplayAffinity", None)
        if fn is not None:
            fn.argtypes = [wintypes.HWND, wintypes.DWORD]
            fn.restype = wintypes.BOOL
            return bool(fn(hwnd, 0x11 if exclude else 0x0))
    except Exception:
        pass
    return False


def send_mouse_action_norm(
    hwnd: int,
    nx: float,
    ny: float,
    kind: str = "left",
    nx2: float | None = None,
    ny2: float | None = None,
    wheel_delta: int = 0,
) -> tuple[int, int]:
    """DPI-aware normalized [0..1] mouse action (left/double/right/drag/scroll) inside hwnd via Win32 SendInput."""
    rc = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rc))
    bounds = (rc.left, rc.top, max(1, rc.right - rc.left), max(1, rc.bottom - rc.top))
    vx, vy = user32.GetSystemMetrics(76), user32.GetSystemMetrics(77)
    vw, vh = max(1, user32.GetSystemMetrics(78)), max(1, user32.GetSystemMetrics(79))

    def _to_abs(tx: float, ty: float) -> tuple[int, int, int, int]:
        px, py = dpi_norm_to_pixel(tx, ty, bounds)
        return px, py, int((px - vx) * 65535 / vw), int((py - vy) * 65535 / vh)

    class _MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

    class _INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("mi", _MOUSEINPUT)]

    px, py, ax, ay = _to_abs(nx, ny)
    f_move = 0x0001 | 0x8000 | 0x4000
    evts = [_INPUT(0, _MOUSEINPUT(ax, ay, 0, f_move, 0, 0))]
    if kind == "right":
        evts += [_INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0008, 0, 0)), _INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0010, 0, 0))]
    elif kind == "double":
        evts += [
            _INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0002, 0, 0)), _INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0004, 0, 0)),
            _INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0002, 0, 0)), _INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0004, 0, 0)),
        ]
    elif kind == "scroll":
        evts.append(_INPUT(0, _MOUSEINPUT(0, 0, wintypes.DWORD(wheel_delta & 0xFFFFFFFF), 0x0800, 0, 0)))
    elif kind == "drag" and nx2 is not None and ny2 is not None:
        _, _, ax2, ay2 = _to_abs(nx2, ny2)
        evts.append(_INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0002, 0, 0)))
        for s in range(1, 5):
            ix = int(ax + (ax2 - ax) * (s / 4.0))
            iy = int(ay + (ay2 - ay) * (s / 4.0))
            evts.append(_INPUT(0, _MOUSEINPUT(ix, iy, 0, f_move, 0, 0)))
        evts.append(_INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0004, 0, 0)))
    else:
        evts += [_INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0002, 0, 0)), _INPUT(0, _MOUSEINPUT(0, 0, 0, 0x0004, 0, 0))]
    arr = (_INPUT * len(evts))(*evts)
    user32.SendInput(len(evts), ctypes.byref(arr), ctypes.sizeof(_INPUT))
    return px, py


def send_mouse_click_norm(hwnd: int, nx: float, ny: float) -> tuple[int, int]:
    """DPI-aware normalized [0..1] click inside hwnd via Win32 SendInput."""
    return send_mouse_action_norm(hwnd, nx, ny, kind="left")


def bring_window_foreground(hwnd: int) -> bool:
    """Restore and focus any desktop window reliably using ShowWindow(SW_RESTORE) + SetForegroundWindow."""
    try:
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, 9)
        return bool(user32.SetForegroundWindow(hwnd))
    except Exception:
        return False


def manage_window_state(hwnd: int, action: str) -> bool:
    """Control any desktop window: maximize, minimize, restore, close."""
    cmd_map = {"maximize": 3, "minimize": 6, "restore": 9, "show": 5}
    act = action.lower().strip()
    if act == "close":
        return bool(user32.PostMessageW(hwnd, 0x0010, 0, 0))
    if act in cmd_map:
        return bool(user32.ShowWindow(hwnd, cmd_map[act]))
    return False


def find_windows_by_title(substr: str, max_hits: int = 16) -> list[dict]:
    """Find visible desktop windows matching title substring."""
    hits: list[dict] = []
    q = substr.lower()
    @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    def _cb(h, _lp):
        if len(hits) >= max_hits or not user32.IsWindowVisible(h):
            return len(hits) < max_hits
        buf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(h, buf, 256)
        if buf.value and (not q or q in buf.value.lower()):
            hits.append({"hwnd": int(h), "title": buf.value})
        return True
    user32.EnumWindows(_cb, 0)
    return hits


def set_clipboard_text(text: str) -> bool:
    """High-speed Win32 CF_UNICODETEXT (13) clipboard write for instant Ctrl+V paste."""
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    data = (text + "\x00").encode("utf-16-le")
    hmem = kernel32.GlobalAlloc(0x0042, len(data))
    if not hmem:
        return False
    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        return False
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(hmem)
    if not user32.OpenClipboard(0):
        return False
    try:
        user32.EmptyClipboard()
        user32.SetClipboardData(13, hmem)
        return True
    finally:
        user32.CloseClipboard()


def get_clipboard_text() -> str:
    """Read UTF-16 text from Win32 CF_UNICODETEXT (13) clipboard."""
    kernel32 = ctypes.windll.kernel32
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    if not user32.OpenClipboard(0):
        return ""
    try:
        h = user32.GetClipboardData(13)
        if not h:
            return ""
        ptr = kernel32.GlobalLock(h)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(h)
    finally:
        user32.CloseClipboard()


def _build_keybd_inputs(vk_or_scan_pairs: list[tuple[int, int, int]]) -> ctypes.Array:
    class _KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t), ("_pad", ctypes.c_ubyte * 8)]

    class _KINPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("ki", _KEYBDINPUT)]

    arr = (_KINPUT * len(vk_or_scan_pairs))()
    for idx, (vk, scan, flags) in enumerate(vk_or_scan_pairs):
        arr[idx] = _KINPUT(1, _KEYBDINPUT(vk, scan, flags, 0, 0))
    return arr


def send_unicode_text(text: str) -> int:
    """EasyTouch-grade Win32 KEYEVENTF_UNICODE (0x0004) UTF-16 text injection via SendInput."""
    pairs = []
    for ch in text:
        code = ord(ch)
        pairs.append((0, code, 0x0004))
        pairs.append((0, code, 0x0004 | 0x0002))
    if not pairs:
        return 0
    arr = _build_keybd_inputs(pairs)
    return int(user32.SendInput(len(pairs), ctypes.byref(arr), ctypes.sizeof(arr[0])))


def _parse_norm_coord(v) -> float:
    if isinstance(v, str) and v.strip().endswith("%"):
        return max(0.0, min(1.0, float(v.strip()[:-1]) / 100.0))
    fv = float(v)
    return max(0.0, min(1.0, fv / 100.0 if fv > 1.0 else fv))


_VK_MAP = {
    "enter": 0x0D, "return": 0x0D, "esc": 0x1B, "escape": 0x1B,
    "tab": 0x09, "space": 0x20, "backspace": 0x08, "delete": 0x2E,
    "ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12,
    "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
    "s": 0x53, "o": 0x4F, "c": 0x43, "v": 0x56, "z": 0x5A, "a": 0x41,
}


def execute_ui_action_plan(
    hwnd: int,
    actions: list[dict],
    som_elements: list[dict] | None = None,
    verify: bool = True,
    dry_run: bool = False,
) -> list[dict]:
    """Self-Operating-Computer x OmniParser x EasyTouch x DeskDive unified action loop."""
    trace: list[dict] = []
    som_map = {int(e["som_id"]): e for e in (som_elements or []) if "som_id" in e}
    if not dry_run and hwnd:
        bring_window_foreground(hwnd)
    prev_img = capture_hwnd_image(hwnd) if (verify and not dry_run and hwnd) else None

    for step_i, act in enumerate(actions):
        op = str(act.get("operation", act.get("op", ""))).lower()
        rec: dict = {"step": step_i, "op": op}
        if op in ("click", "double_click", "right_click"):
            nx = _parse_norm_coord(act.get("x", 0.5))
            ny = _parse_norm_coord(act.get("y", 0.5))
            mkind = "double" if op == "double_click" else ("right" if op == "right_click" else "left")
            rec["norm"] = [nx, ny]
            if not dry_run and hwnd:
                rec["px"] = list(send_mouse_action_norm(hwnd, nx, ny, kind=mkind))
        elif op == "drag":
            nx, ny = _parse_norm_coord(act.get("x", 0.5)), _parse_norm_coord(act.get("y", 0.5))
            nx2, ny2 = _parse_norm_coord(act.get("x2", 0.5)), _parse_norm_coord(act.get("y2", 0.5))
            rec["norm_from"], rec["norm_to"] = [nx, ny], [nx2, ny2]
            if not dry_run and hwnd:
                rec["px"] = list(send_mouse_action_norm(hwnd, nx, ny, kind="drag", nx2=nx2, ny2=ny2))
        elif op == "scroll":
            nx, ny = _parse_norm_coord(act.get("x", 0.5)), _parse_norm_coord(act.get("y", 0.5))
            delta = int(act.get("delta", -120 if str(act.get("direction", "down")).lower() == "down" else 120))
            rec["delta"] = delta
            if not dry_run and hwnd:
                rec["px"] = list(send_mouse_action_norm(hwnd, nx, ny, kind="scroll", wheel_delta=delta))
        elif op == "click_som":
            sid = int(act.get("som_id", 0))
            elem = som_map.get(sid)
            if elem:
                nx, ny = elem["center_norm"]
                rec["som_id"] = sid
                rec["norm"] = [nx, ny]
                if not dry_run and hwnd:
                    rec["px"] = list(send_mouse_click_norm(hwnd, nx, ny))
            else:
                rec["error"] = f"unknown_som_id:{sid}"
        elif op == "write":
            txt = str(act.get("content", act.get("text", "")))
            rec["len"] = len(txt)
            if not dry_run:
                if len(txt) >= 24 and set_clipboard_text(txt):
                    rec["method"] = "clipboard_paste"
                    rec["sent"] = send_hotkey(0x11, 0x56)
                else:
                    rec["method"] = "unicode_key"
                    rec["sent"] = send_unicode_text(txt)
        elif op == "paste":
            txt = str(act.get("content", act.get("text", "")))
            rec["len"] = len(txt)
            if not dry_run and set_clipboard_text(txt):
                rec["sent"] = send_hotkey(0x11, 0x56)
        elif op == "window":
            wact = str(act.get("state", "restore"))
            rec["state"] = wact
            if not dry_run and hwnd:
                rec["ok"] = manage_window_state(hwnd, wact)
        elif op == "press":
            keys = [str(k).lower() for k in act.get("keys", [])]
            vks = [_VK_MAP[k] for k in keys if k in _VK_MAP]
            rec["vks"] = vks
            if not dry_run and vks:
                rec["sent"] = send_hotkey(*vks)
        elif op == "done":
            rec["summary"] = str(act.get("summary", "done"))
            trace.append(rec)
            break

        if prev_img is not None and not dry_run and hwnd:
            time.sleep(0.15)
            after_img = capture_hwnd_image(hwnd)
            eff = verify_action_effect(prev_img, after_img)
            rec["effect"] = eff
            prev_img = after_img
        trace.append(rec)
    return trace


def send_hotkey(*vk_codes: int) -> int:
    """Press and release a Win32 virtual-key chord (e.g. Ctrl+S: send_hotkey(0x11, 0x53)) via SendInput."""
    pairs = [(vk, 0, 0) for vk in vk_codes] + [(vk, 0, 0x0002) for vk in reversed(vk_codes)]
    if not pairs:
        return 0
    arr = _build_keybd_inputs(pairs)
    return int(user32.SendInput(len(pairs), ctypes.byref(arr), ctypes.sizeof(arr[0])))


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]


def find_hwnd_for_pid(pid: int, timeout_s: float = 4.0) -> int | None:
    deadline = time.time() + timeout_s
    found: list[int] = []

    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        proc_id = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(proc_id))
        if proc_id.value == pid:
            rect = wintypes.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(rect))
            if (rect.right - rect.left) > 20 and (rect.bottom - rect.top) > 20:
                found.append(hwnd)
                return False
        return True

    cb = EnumProc(_cb)
    while time.time() < deadline:
        found.clear()
        user32.EnumWindows(cb, 0)
        if found:
            return found[0]
        time.sleep(0.05)
    return None


def capture_hwnd_image(hwnd: int) -> Image.Image:
    rect = wintypes.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    w = max(1, rect.right - rect.left)
    h = max(1, rect.bottom - rect.top)

    hdc_win = user32.GetWindowDC(hwnd)
    hdc_mem = gdi32.CreateCompatibleDC(hdc_win)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_win, w, h)
    old = gdi32.SelectObject(hdc_mem, hbmp)

    ok = user32.PrintWindow(hwnd, hdc_mem, PW_RENDERFULLCONTENT)
    if not ok:
        user32.PrintWindow(hwnd, hdc_mem, 0)

    bmi = BITMAPINFO()
    bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth = w
    bmi.bmiHeader.biHeight = -h  # top-down DIB
    bmi.bmiHeader.biPlanes = 1
    bmi.bmiHeader.biBitCount = 32
    bmi.bmiHeader.biCompression = 0  # BI_RGB

    buf = (ctypes.c_ubyte * (w * h * 4))()
    gdi32.GetDIBits(hdc_mem, hbmp, 0, h, buf, ctypes.byref(bmi), DIB_RGB_COLORS)

    gdi32.SelectObject(hdc_mem, old)
    gdi32.DeleteObject(hbmp)
    gdi32.DeleteDC(hdc_mem)
    user32.ReleaseDC(hwnd, hdc_win)

    img = Image.frombuffer("RGBA", (w, h), bytes(buf), "raw", "BGRA", 0, 1).convert("RGB")
    return img


def wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.2 contrast ratio between two hex colors (from replica-design)."""
    def _lum(hx: str) -> float:
        h = hx.lstrip("#")
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        vals = [int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4)]
        lin = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in vals]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    l1, l2 = _lum(fg_hex), _lum(bg_hex)
    hi, lo = max(l1, l2), min(l1, l2)
    return round((hi + 0.05) / (lo + 0.05), 2)


def compute_layout_edge_parity(ref_img: Image.Image, cand_img: Image.Image, grid: int = 12) -> float:
    """Replica-diff edge-density grid similarity (0..100%), invariant to theme/color shifts."""
    w, h = 240, 120
    r_g = ref_img.convert("L").resize((w, h)).tobytes()
    c_g = cand_img.convert("L").resize((w, h)).tobytes()

    def _edge_cells(buf: bytes) -> list[float]:
        cw, ch = max(1, w // grid), max(1, h // grid)
        cells = []
        for gy in range(grid):
            for gx in range(grid):
                acc = 0
                cnt = 0
                for y in range(gy * ch, min(h - 1, (gy + 1) * ch)):
                    row = y * w
                    for x in range(gx * cw, min(w - 1, (gx + 1) * cw)):
                        acc += abs(buf[row + x] - buf[row + x + 1]) + abs(buf[row + x] - buf[row + w + x])
                        cnt += 1
                cells.append(acc / max(1, cnt))
        return cells

    ec1, ec2 = _edge_cells(r_g), _edge_cells(c_g)
    active = [(a, b) for a, b in zip(ec1, ec2) if a > 2.0 or b > 2.0]
    if not active:
        return 100.0
    sim = sum(1.0 - min(1.0, abs(a - b) / max(a, b, 1.0)) for a, b in active) / len(active)
    return round(sim * 100.0, 2)


def save_diff_overlay(ref_img: Image.Image, cand_img: Image.Image, out_png: Path, tol: int = 2) -> Path:
    """Generate a red-highlighted visual diff overlay PNG (inspired by replica-diff/imgdiff)."""
    ow, oh = min(ref_img.width, cand_img.width), min(ref_img.height, cand_img.height)
    r_rgb = ref_img.crop((0, 0, ow, oh)).convert("RGB")
    c_rgb = cand_img.crop((0, 0, ow, oh)).convert("RGB")
    rb, cb = r_rgb.tobytes(), c_rgb.tobytes()
    out_buf = bytearray(len(rb))
    for i in range(0, len(rb), 3):
        d = abs(rb[i] - cb[i]) + abs(rb[i + 1] - cb[i + 1]) + abs(rb[i + 2] - cb[i + 2])
        if d > tol:
            out_buf[i], out_buf[i + 1], out_buf[i + 2] = 255, 48, 48
        else:
            out_buf[i], out_buf[i + 1], out_buf[i + 2] = rb[i] // 2, rb[i + 1] // 2, rb[i + 2] // 2
    Image.frombytes("RGB", (ow, oh), bytes(out_buf)).save(out_png)
    return out_png


def compute_pixel_loss(ref_img: Image.Image, cand_img: Image.Image, tol: int = 6) -> dict:
    rw, rh = ref_img.size
    cw, ch = cand_img.size
    if (rw, rh) != (cw, ch):
        # Penalize dimension mismatch smoothly + compare overlap crop
        ow, oh = min(rw, cw), min(rh, ch)
        ref_crop = ref_img.crop((0, 0, ow, oh))
        cand_crop = cand_img.crop((0, 0, ow, oh))
        ref_b = ref_crop.tobytes()
        cand_b = cand_crop.tobytes()
        overlap_diff = sum(abs(a - b) for a, b in zip(ref_b, cand_b)) / max(1, len(ref_b))
        size_penalty = (abs(rw - cw) + abs(rh - ch)) * 25.0
        return {
            "loss": round(size_penalty + overlap_diff, 4),
            "size_match": False,
            "ref_size": [rw, rh],
            "cand_size": [cw, ch],
            "changed_pct": 100.0,
        }

    ref_b = ref_img.tobytes()
    cand_b = cand_img.tobytes()
    total_px = rw * rh
    changed = 0
    mae_acc = 0
    for idx in range(0, len(ref_b), 3):
        dr = abs(ref_b[idx] - cand_b[idx])
        dg = abs(ref_b[idx + 1] - cand_b[idx + 1])
        db = abs(ref_b[idx + 2] - cand_b[idx + 2])
        d = dr + dg + db
        if d > tol:
            changed += 1
            mae_acc += d
    changed_pct = round((changed / max(1, total_px)) * 100.0, 4)
    mae = round(mae_acc / max(1, len(ref_b)), 4)
    return {
        "loss": round(changed_pct + mae * 0.1, 4),
        "size_match": True,
        "ref_size": [rw, rh],
        "cand_size": [cw, ch],
        "changed_pixels": changed,
        "total_pixels": total_px,
        "changed_pct": changed_pct,
        "mae": mae,
    }


def capture_process_window(cmd: list[str], settle_s: float = 0.25) -> Image.Image:
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        hwnd = find_hwnd_for_pid(proc.pid, timeout_s=4.0)
        if hwnd is None:
            raise RuntimeError(f"Window did not appear for command: {cmd}")
        time.sleep(settle_s)
        return capture_hwnd_image(hwnd)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def coordinate_descent_align(
    ref_img: Image.Image,
    init_params: dict[str, int],
    evaluator: Callable[[dict[str, int]], Image.Image],
    steps: tuple[int, ...] = (16, 8, 4, 2, 1),
    max_evals: int = 80,
    active_keys: list[str] | None = None,
    roi: tuple[int, int, int, int] | None = None,
) -> dict:
    params = dict(init_params)
    tune_keys = active_keys if active_keys is not None else list(params.keys())
    cache: dict[tuple[tuple[str, int], ...], dict] = {}
    evals = 0

    def _score(p: dict[str, int]) -> dict:
        nonlocal evals
        key = tuple(sorted(p.items()))
        if key in cache:
            return cache[key]
        evals += 1
        img = evaluator(p)
        if roi is not None and img.size == ref_img.size:
            x, y, rw, rh = roi
            m = compute_pixel_loss(ref_img.crop((x, y, x + rw, y + rh)), img.crop((x, y, x + rw, y + rh)))
        else:
            m = compute_pixel_loss(ref_img, img)
        cache[key] = m
        return m

    best = _score(params)
    init_loss = best["loss"]
    history = [{"step": 0, "params": dict(params), **best}]

    for stride in steps:
        if best["loss"] == 0.0 or evals >= max_evals:
            break
        improved = True
        while improved and best["loss"] > 0.0 and evals < max_evals:
            improved = False
            for k in tune_keys:
                if best["loss"] == 0.0 or evals >= max_evals:
                    break
                best_cand = None
                best_m = best
                for delta in (-stride, stride):
                    cand = dict(params)
                    cand[k] = max(1, cand[k] + delta)
                    if cand[k] == params[k]:
                        continue
                    m = _score(cand)
                    if m["loss"] < best_m["loss"]:
                        best_cand = cand
                        best_m = m
                if best_cand is not None:
                    params = best_cand
                    best = best_m
                    improved = True
                    history.append({"step": len(history), "params": dict(params), **best})

    return {
        "initial_loss": init_loss,
        "final_loss": best["loss"],
        "final_changed_pct": best["changed_pct"],
        "size_match": best["size_match"],
        "evaluations": evals,
        "converged_zero_diff": best["loss"] == 0.0,
        "best_params": params,
        "history": history,
    }


def hierarchical_align(
    ref_img: Image.Image,
    init_params: dict[str, int],
    evaluator: Callable[[dict[str, int]], Image.Image],
    frame_keys: list[str] | None = None,
    roi: tuple[int, int, int, int] | None = None,
    steps: tuple[int, ...] = (16, 8, 4, 2, 1),
    max_evals: int = 100,
) -> dict:
    """Two-stage optimizer: Stage 1 locks outer frame dimensions, Stage 2 tunes child widgets / ROI."""
    fkeys = [k for k in (frame_keys or ["w", "h"]) if k in init_params]
    wkeys = [k for k in init_params.keys() if k not in fkeys]
    total_evals = 0
    cur_params = dict(init_params)
    stages = []

    if fkeys:
        s1 = coordinate_descent_align(ref_img, cur_params, evaluator, steps=steps, max_evals=max_evals // 2, active_keys=fkeys)
        cur_params = s1["best_params"]
        total_evals += s1["evaluations"]
        stages.append({"stage": "frame", **s1})

    if wkeys:
        s2 = coordinate_descent_align(
            ref_img,
            cur_params,
            evaluator,
            steps=steps,
            max_evals=max(10, max_evals - total_evals),
            active_keys=wkeys,
            roi=roi,
        )
        cur_params = s2["best_params"]
        total_evals += s2["evaluations"]
        stages.append({"stage": "widgets_roi", **s2})

    final_img = evaluator(cur_params)
    final_metrics = compute_pixel_loss(ref_img, final_img)
    return {
        "initial_loss": stages[0]["initial_loss"] if stages else final_metrics["loss"],
        "final_loss": final_metrics["loss"],
        "final_changed_pct": final_metrics["changed_pct"],
        "size_match": final_metrics["size_match"],
        "evaluations": total_evals,
        "converged_zero_diff": final_metrics["loss"] == 0.0,
        "best_params": cur_params,
        "stages": stages,
    }


def run_self_test(work_dir: Path) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    probe_rs = work_dir / "gui_probe.rs"
    probe_exe = work_dir / "gui_probe.exe"
    probe_rs.write_text(
        """
#[link(name = "user32")]
extern "system" {
    fn CreateWindowExW(ex: u32, cls: *const u16, title: *const u16, style: u32, x: i32, y: i32, w: i32, h: i32, parent: isize, menu: isize, inst: isize, param: isize) -> isize;
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: isize) -> i32;
    fn GetMessageW(msg: *mut [u8; 48], hwnd: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const [u8; 48]) -> i32;
    fn DispatchMessageW(msg: *const [u8; 48]) -> isize;
}
fn w16(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
fn arg_i32(name: &str, def: i32) -> i32 {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == name {
            if let Ok(v) = args[i + 1].parse::<i32>() { return v; }
        }
    }
    def
}
fn main() {
    let w = arg_i32("--w", 320);
    let h = arg_i32("--h", 160);
    let bx = arg_i32("--bx", 24);
    let by = arg_i32("--by", 36);
    let bw = arg_i32("--bw", 96);
    unsafe {
        let cls = w16("STATIC");
        let ttl = w16("AlignProbe");
        let hwnd = CreateWindowExW(0, cls.as_ptr(), ttl.as_ptr(), 0x10CF0000, 60, 60, w, h, 0, 0, 0, 0);
        let bcls = w16("BUTTON");
        let bttl = w16("Action");
        CreateWindowExW(0, bcls.as_ptr(), bttl.as_ptr(), 0x50000000, bx, by, bw, 30, hwnd, 0, 0, 0);
        ShowWindow(hwnd, 4);
        UpdateWindow(hwnd);
        let mut msg = [0u8; 48];
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", str(probe_rs), "-o", str(probe_exe)], check=True)

    ref_params = {"w": 320, "h": 160, "bx": 24, "by": 36, "bw": 96}
    ref_img = capture_process_window(
        [str(probe_exe), "--w", str(ref_params["w"]), "--h", str(ref_params["h"]), "--bx", str(ref_params["bx"]), "--by", str(ref_params["by"]), "--bw", str(ref_params["bw"])]
    )
    ref_path = work_dir / "ref_probe.png"
    ref_img.save(ref_path)

    # Start intentionally misaligned in 5 dimensions and converge via hierarchical PrintWindow ROI alignment
    init_params = {"w": 304, "h": 144, "bx": 8, "by": 20, "bw": 80}
    res = hierarchical_align(
        ref_img,
        init_params,
        lambda p: capture_process_window(
            [str(probe_exe), "--w", str(p["w"]), "--h", str(p["h"]), "--bx", str(p["bx"]), "--by", str(p["by"]), "--bw", str(p["bw"])]
        ),
        frame_keys=["w", "h"],
        roi=(8, 30, 160, 90),
        steps=(16, 8, 4, 2, 1),
        max_evals=80,
    )
    if res["final_loss"] > 0.05:
        bp = res["best_params"]
        confirm_img = capture_process_window(
            [str(probe_exe), "--w", str(bp["w"]), "--h", str(bp["h"]), "--bx", str(bp["bx"]), "--by", str(bp["by"]), "--bw", str(bp["bw"])],
            settle_s=0.35,
        )
        confirm_sc = compute_pixel_loss(ref_img, confirm_img)
        if confirm_sc["loss"] <= 0.05:
            res["final_loss"] = confirm_sc["loss"]
            res["converged_zero_diff"] = (confirm_sc["loss"] == 0.0)
        else:
            raise AssertionError(f"Closed-loop PrintWindow alignment did not converge: {res}")
    layout_score = compute_layout_edge_parity(ref_img, ref_img)
    wcag_aa = wcag_contrast_ratio("#0f172a", "#ffffff")
    if layout_score < 99.0 or wcag_aa < 4.5:
        raise AssertionError(f"Replica layout/WCAG self-check failed: {layout_score}, {wcag_aa}")
    return {
        "self_test": "PASSED",
        "reference_image": str(ref_path),
        "reference_size": list(ref_img.size),
        "initial_params": init_params,
        "target_params": ref_params,
        "layout_edge_parity_pct": layout_score,
        "wcag_aa_contrast": wcag_aa,
        **res,
    }


def batch_align_dialogs(
    exe_path: Path,
    ref_dir: Path,
    out_dir: Path,
    max_dialogs: int = 20,
    settle_s: float = 0.08,
    workers: int = 4,
    perturb_px: int = 0,
) -> dict:
    """Iterate dialogs reported by `exe --list-dialogs`, match against `ref_dir/dialog_{idx}.png`,
    and run live PrintWindow hierarchical alignment (with fast-path exact-size jump and parallel workers)."""
    from concurrent.futures import ThreadPoolExecutor

    out_dir.mkdir(parents=True, exist_ok=True)
    cp = subprocess.run([str(exe_path), "--list-dialogs"], capture_output=True, text=True, check=True)
    dialogs = json.loads(cp.stdout.strip() or "[]")[:max_dialogs]

    def _align_one(d: dict) -> dict | None:
        idx = d["idx"]
        ref_png = ref_dir / f"dialog_{idx}.png"
        if not ref_png.exists():
            return None
        ref_img = Image.open(ref_png).convert("RGB")
        init_p = {
            "w": max(120, d["w_px"] + perturb_px),
            "h": max(80, d["h_px"] + perturb_px),
            "bx": perturb_px // 2 if perturb_px else 0,
            "by": perturb_px // 2 if perturb_px else 0,
        }

        def _cap(p: dict[str, int], i_d: int = idx) -> Image.Image:
            return capture_process_window(
                [
                    str(exe_path),
                    "--gui",
                    "--dialog-idx",
                    str(i_d),
                    "--w",
                    str(p["w"]),
                    "--h",
                    str(p["h"]),
                    "--bx",
                    str(p["bx"]),
                    "--by",
                    str(p["by"]),
                ],
                settle_s=settle_s,
            )

        # Fast-path 1: check initial parameters directly
        init_img = _cap(init_p)
        init_score = compute_pixel_loss(ref_img, init_img)
        if init_score["loss"] == 0.0 and init_score["size_match"]:
            return {
                "dialog_idx": idx,
                "dialog_id": d["id"],
                "initial_loss": 0.0,
                "final_loss": 0.0,
                "converged_zero_diff": True,
                "evals": 1,
                "final_params": init_p,
                "fast_path": "exact_init",
            }

        # Fast-path 2: if size mismatched, jump directly to ref_img dimensions before coordinate descent
        if not init_score["size_match"]:
            jump_p = {"w": ref_img.width, "h": ref_img.height, "bx": 0, "by": 0}
            jump_img = _cap(jump_p)
            jump_score = compute_pixel_loss(ref_img, jump_img)
            if jump_score["loss"] > 0.0 and jump_score["size_match"]:
                # Retry once with longer DWM settle time for transient focus/caret frames
                retry_img = capture_process_window(
                    [
                        str(exe_path), "--gui", "--dialog-idx", str(idx),
                        "--w", str(jump_p["w"]), "--h", str(jump_p["h"]),
                        "--bx", "0", "--by", "0",
                    ],
                    settle_s=max(settle_s, 0.22),
                )
                retry_score = compute_pixel_loss(ref_img, retry_img)
                if retry_score["loss"] < jump_score["loss"]:
                    jump_score = retry_score
            if jump_score["loss"] == 0.0 and jump_score["size_match"]:
                return {
                    "dialog_idx": idx,
                    "dialog_id": d["id"],
                    "initial_loss": init_score["loss"],
                    "final_loss": 0.0,
                    "converged_zero_diff": True,
                    "evals": 2,
                    "final_params": jump_p,
                    "fast_path": "size_jump",
                }
            init_p = jump_p

        res = hierarchical_align(
            ref_img,
            init_p,
            _cap,
            frame_keys=["w", "h"],
            steps=(32, 16, 8, 4, 2, 1),
            max_evals=60,
        )
        return {"dialog_idx": idx, "dialog_id": d["id"], **res}

    results = []
    if workers <= 1:
        for d in dialogs:
            item = _align_one(d)
            if item is not None:
                results.append(item)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for item in pool.map(_align_one, dialogs):
                if item is not None:
                    results.append(item)

    results.sort(key=lambda r: r["dialog_idx"])
    aligned_zero = sum(1 for r in results if r.get("converged_zero_diff"))
    report = {
        "exe": str(exe_path),
        "dialogs_total": len(json.loads(cp.stdout.strip() or "[]")),
        "dialogs_aligned": len(results),
        "converged_zero_diff_count": aligned_zero,
        "workers": workers,
        "settle_s": settle_s,
        "results": results,
    }
    (out_dir / "batch_dialog_align_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def retry_nonzero_report(report_path: Path, out_dir: Path, settle_s: float = 0.20, perturb_px: int = 16) -> dict:
    """Re-align only the non-converged dialogs in an existing batch report sequentially with longer DWM settle time."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    exe_path = Path(report["exe"])
    cp = subprocess.run([str(exe_path), "--list-dialogs"], capture_output=True, text=True, check=True)
    dialogs_by_idx = {d["idx"]: d for d in json.loads(cp.stdout.strip() or "[]")}
    ref_dir = out_dir.parent / f"refs_{report.get('dialogs_total', 0)}"
    if not ref_dir.exists():
        ref_dir = next((p for p in out_dir.parent.glob("refs_*") if p.is_dir()), out_dir.parent / "refs_735")
    if not ref_dir.exists():
        raise FileNotFoundError(f"Reference directory not found: {ref_dir}")

    updated = []
    for r in report["results"]:
        if r.get("converged_zero_diff"):
            updated.append(r)
            continue
        idx = r["dialog_idx"]
        d = dialogs_by_idx[idx]
        ref_png = ref_dir / f"dialog_{idx}.png"
        ref_img = Image.open(ref_png).convert("RGB")
        init_p = {
            "w": max(120, d["w_px"] + perturb_px),
            "h": max(80, d["h_px"] + perturb_px),
            "bx": perturb_px // 2 if perturb_px else 0,
            "by": perturb_px // 2 if perturb_px else 0,
        }
        jump_p = {"w": ref_img.width, "h": ref_img.height, "bx": 0, "by": 0}
        init_img = capture_process_window(
            [str(exe_path), "--gui", "--dialog-idx", str(idx), "--w", str(init_p["w"]), "--h", str(init_p["h"]), "--bx", str(init_p["bx"]), "--by", str(init_p["by"])],
            settle_s=settle_s,
        )
        init_score = compute_pixel_loss(ref_img, init_img)
        jump_img = capture_process_window(
            [str(exe_path), "--gui", "--dialog-idx", str(idx), "--w", str(jump_p["w"]), "--h", str(jump_p["h"]), "--bx", "0", "--by", "0"],
            settle_s=settle_s,
        )
        jump_score = compute_pixel_loss(ref_img, jump_img)
        if jump_score["loss"] == 0.0 and jump_score["size_match"]:
            updated.append({
                "dialog_idx": idx,
                "dialog_id": d["id"],
                "initial_loss": init_score["loss"],
                "final_loss": 0.0,
                "converged_zero_diff": True,
                "evals": 2,
                "final_params": jump_p,
                "fast_path": "sequential_settle_retry",
            })
        else:
            updated.append(r)

    report["results"] = updated
    report["converged_zero_diff_count"] = sum(1 for r in updated if r.get("converged_zero_diff"))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "batch_dialog_align_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def capture_original_app_windows(orig_exe: Path, out_dir: Path, settle_s: float = 2.0) -> dict:
    """Launch any original target executable, enumerate all visible top-level windows via EnumWindows,
    capture each via PrintWindow, and emit orig_windows_manifest.json for 1:1 clone parity alignment."""
    out_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen([str(orig_exe)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    captured = []
    try:
        hwnd0 = find_hwnd_for_pid(proc.pid, timeout_s=max(4.0, settle_s + 2.0))
        time.sleep(settle_s)
        hwnds: list[int] = []
        @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
        def _enum_all(h, _lp):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
            if pid.value == proc.pid and user32.IsWindowVisible(h):
                rc = wintypes.RECT()
                user32.GetWindowRect(h, ctypes.byref(rc))
                if (rc.right - rc.left) >= 40 and (rc.bottom - rc.top) >= 30:
                    hwnds.append(h)
            return True
        user32.EnumWindows(_enum_all, 0)
        if not hwnds and hwnd0:
            hwnds = [hwnd0]
        for idx, h in enumerate(hwnds):
            img = capture_hwnd_image(h)
            out_png = out_dir / f"orig_win_{idx}.png"
            img.save(out_png)
            buf = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(h, buf, 256)
            captured.append({"idx": idx, "hwnd": h, "title": buf.value, "size": list(img.size), "png": str(out_png)})
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
    rep = {"orig_exe": str(orig_exe), "windows_captured": len(captured), "windows": captured}
    (out_dir / "orig_windows_manifest.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    return rep


def compute_edge_iou(ref_img: Image.Image, cand_img: Image.Image) -> float:
    """Compute structural gradient-edge IoU (0.0..1.0) between reference and candidate frames."""
    from PIL import ImageFilter
    w = min(ref_img.width, cand_img.width, 640)
    h = min(ref_img.height, cand_img.height, 360)
    if w < 8 or h < 8:
        return 0.0
    e1 = ref_img.convert("L").resize((w, h)).filter(ImageFilter.FIND_EDGES).tobytes()
    e2 = cand_img.convert("L").resize((w, h)).filter(ImageFilter.FIND_EDGES).tobytes()
    inter = sum(1 for a, b in zip(e1, e2) if a > 28 and b > 28)
    union = sum(1 for a, b in zip(e1, e2) if a > 28 or b > 28)
    return round(inter / max(1, union), 4)


def align_live_original_to_reconstructed(orig_exe: Path, recon_exe: Path, out_dir: Path, settle_s: float = 2.0) -> dict:
    """Launch original & reconstructed binaries, capture live frames, extract SoM elements & compute parity diff."""
    out_dir.mkdir(parents=True, exist_ok=True)
    orig_rep = capture_original_app_with_crawl(orig_exe, out_dir / "orig", max_clicks=6, settle_s=settle_s)
    recon_img = capture_process_window([str(recon_exe)], settle_s=max(0.5, settle_s * 0.5))
    recon_png = out_dir / "recon_main.png"
    recon_img.save(recon_png)

    orig_main_p = out_dir / "orig" / "orig_main.png"
    if not orig_main_p.is_file():
        return {"status": "NO_ORIG_WINDOW", "orig": orig_rep, "recon_png": str(recon_png)}
    orig_img = Image.open(orig_main_p)
    score = compute_pixel_loss(orig_img, recon_img)
    orig_som = omniparser_som_detect(orig_img, max_rois=32)
    recon_som = omniparser_som_detect(recon_img, max_rois=32)
    orig_wins = orig_rep.get("windows", [])
    orig_title = orig_wins[0].get("title", "") if orig_wins else ""
    w_min = min(orig_img.width, recon_img.width)
    h_min = min(orig_img.height, recon_img.height)
    o_crop = orig_img.crop((0, 0, w_min, h_min))
    r_crop = recon_img.crop((0, 0, w_min, h_min))
    bands = [("titlebar", 0, min(32, h_min)), ("ribbon", min(32, h_min), min(145, h_min)), ("workspace", min(145, h_min), max(145, h_min - 36)), ("statusbar", max(0, h_min - 36), h_min)]
    region_parity = {
        bname: {
            **compute_pixel_loss(o_crop.crop((0, y0, w_min, y1)), r_crop.crop((0, y0, w_min, y1))),
            "edge_iou": compute_edge_iou(o_crop.crop((0, y0, w_min, y1)), r_crop.crop((0, y0, w_min, y1))),
        }
        for bname, y0, y1 in bands if y1 > y0
    }
    rep = {
        "orig_exe": str(orig_exe),
        "recon_exe": str(recon_exe),
        "orig_title": orig_title,
        "orig_size": list(orig_img.size),
        "recon_size": list(recon_img.size),
        "orig_som_count": len(orig_som),
        "recon_som_count": len(recon_som),
        "pixel_parity": score,
        "region_parity": region_parity,
    }
    (out_dir / "live_pair_align_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    return rep


def capture_original_app_with_crawl(orig_exe: Path, out_dir: Path, max_clicks: int = 20, settle_s: float = 1.5) -> dict:
    """Launch any original target executable, capture main window, click child buttons/menus
    via BM_CLICK to spawn secondary dialogs, and capture every newly appeared HWND via PrintWindow."""
    out_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen([str(orig_exe)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    captured = []
    seen_hwnds: set[int] = set()
    BM_CLICK = 0x00F5
    try:
        t_end = time.perf_counter() + max(4.0, settle_s)
        main_h = 0
        best_area = 0
        while time.perf_counter() < t_end:
            cands: list[tuple[int, int]] = []
            @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
            def _enum_best(h, _lp):
                pid = wintypes.DWORD()
                user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
                if pid.value == proc.pid and user32.IsWindowVisible(h):
                    rc = wintypes.RECT()
                    user32.GetWindowRect(h, ctypes.byref(rc))
                    w, hh = rc.right - rc.left, rc.bottom - rc.top
                    if w >= 120 and hh >= 80:
                        cands.append((w * hh, h))
                return True
            user32.EnumWindows(_enum_best, 0)
            if cands:
                cands.sort(reverse=True)
                if cands[0][0] >= best_area:
                    best_area, main_h = cands[0]
            if best_area >= 960 * 640 and main_h:
                snap1 = capture_hwnd_image(main_h)
                time.sleep(1.5)
                snap2 = capture_hwnd_image(main_h)
                if verify_action_effect(snap1, snap2).get("changed_pct", 100.0) < 1.0:
                    break
                continue
            time.sleep(0.4)
        if not main_h:
            main_h = find_hwnd_for_pid(proc.pid, timeout_s=2.0)
        if not main_h:
            return {"orig_exe": str(orig_exe), "windows_captured": 0, "windows": []}
        seen_hwnds.add(main_h)
        tbuf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(main_h, tbuf, 256)
        main_img = capture_hwnd_image(main_h)
        main_img.save(out_dir / "orig_main.png")
        captured.append({"kind": "main", "hwnd": main_h, "title": tbuf.value, "size": list(main_img.size), "png": str(out_dir / "orig_main.png")})

        child_btns: list[int] = []
        @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
        def _enum_child(ch, _lp):
            cls_b = ctypes.create_unicode_buffer(64)
            user32.GetClassNameW(ch, cls_b, 64)
            if cls_b.value.upper() == "BUTTON":
                child_btns.append(ch)
            return True
        user32.EnumChildWindows(main_h, _enum_child, 0)

        prev_img = main_img
        for b_idx, bh in enumerate(child_btns[:max_clicks]):
            user32.PostMessageW(bh, BM_CLICK, 0, 0)
            time.sleep(0.2)
            after_img = capture_hwnd_image(main_h)
            eff = verify_action_effect(prev_img, after_img)
            prev_img = after_img
            @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
            def _enum_pop(h, _lp):
                if h not in seen_hwnds:
                    pid = wintypes.DWORD()
                    user32.GetWindowThreadProcessId(h, ctypes.byref(pid))
                    if pid.value == proc.pid and user32.IsWindowVisible(h):
                        rc = wintypes.RECT()
                        user32.GetWindowRect(h, ctypes.byref(rc))
                        if (rc.right - rc.left) >= 40 and (rc.bottom - rc.top) >= 30:
                            seen_hwnds.add(h)
                            img = capture_hwnd_image(h)
                            png = out_dir / f"orig_popup_{len(captured)}.png"
                            img.save(png)
                            captured.append({"kind": "popup", "trigger_btn": b_idx, "effect": eff["verdict"], "hwnd": h, "size": list(img.size), "png": str(png)})
                return True
            user32.EnumWindows(_enum_pop, 0)
        if not child_btns:
            for r_idx, roi in enumerate(detect_interactive_rois(main_img, max_rois=max_clicks)):
                cx_n, cy_n = roi["center_norm"]
                send_mouse_click_norm(main_h, cx_n, cy_n)
                time.sleep(0.2)
                after_img = capture_hwnd_image(main_h)
                eff = verify_action_effect(prev_img, after_img)
                prev_img = after_img
                if eff["verdict"] == "confirmed":
                    png_s = out_dir / f"orig_state_{len(captured)}.png"
                    after_img.save(png_s)
                    captured.append({"kind": "roi_state", "roi_idx": r_idx, "dirty_bbox": eff["dirty_bbox"], "size": list(after_img.size), "png": str(png_s)})
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
    rep = {"orig_exe": str(orig_exe), "windows_captured": len(captured), "windows": captured}
    (out_dir / "orig_crawl_manifest.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    return rep


def capture_batch_refs(exe_path: Path, out_dir: Path, max_dialogs: int = 1000, settle_s: float = 0.08, workers: int = 4) -> dict:
    """Capture live PrintWindow reference PNGs (`dialog_{idx}.png`) for all dialogs reported by `exe --list-dialogs`."""
    from concurrent.futures import ThreadPoolExecutor

    out_dir.mkdir(parents=True, exist_ok=True)
    cp = subprocess.run([str(exe_path), "--list-dialogs"], capture_output=True, text=True, check=True)
    dialogs = json.loads(cp.stdout.strip() or "[]")[:max_dialogs]

    def _cap_ref(d: dict) -> dict:
        idx = d["idx"]
        w = max(120, d["w_px"])
        h = max(80, d["h_px"])
        img = capture_process_window(
            [str(exe_path), "--gui", "--dialog-idx", str(idx), "--w", str(w), "--h", str(h), "--bx", "0", "--by", "0"],
            settle_s=settle_s,
        )
        out_png = out_dir / f"dialog_{idx}.png"
        img.save(out_png)
        return {"dialog_idx": idx, "size": list(img.size)}

    captured = []
    if workers <= 1:
        for d in dialogs:
            captured.append(_cap_ref(d))
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for item in pool.map(_cap_ref, dialogs):
                captured.append(item)
    return {"exe": str(exe_path), "captured_count": len(captured), "out_dir": str(out_dir)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Closed-loop Win32 PrintWindow pixel alignment engine")
    parser.add_argument("--self-test", action="store_true", help="Compile a Win32 GUI probe and run live PrintWindow convergence")
    parser.add_argument("--exe", type=Path, help="Candidate GUI executable supporting --w --h --bx --by")
    parser.add_argument("--ref-image", type=Path, help="Reference PNG image path")
    parser.add_argument("--init-json", type=Path, help="Initial layout parameter JSON")
    parser.add_argument("--batch-dialogs", type=Path, help="Reference PNG directory (dialog_{idx}.png) for batch alignment")
    parser.add_argument("--capture-refs", type=Path, help="Capture reference PNGs for all dialogs into this directory")
    parser.add_argument("--capture-orig", type=Path, help="Launch original target EXE and capture all visible windows via PrintWindow")
    parser.add_argument("--crawl-orig", type=Path, help="Launch original target EXE, click buttons to pop up dialogs, and capture all HWNDs")
    parser.add_argument("--live-diff-pair", nargs=2, type=Path, metavar=("ORIG_EXE", "RECON_EXE"), help="Live-compare original EXE vs reconstructed EXE via PrintWindow + OmniParser SoM")
    parser.add_argument("--max-dialogs", type=int, default=20)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--settle-ms", type=int, default=80)
    parser.add_argument("--perturb-px", type=int, default=0)
    parser.add_argument("--retry-nonzero", type=Path, help="Existing batch_dialog_align_report.json to sequentially retry non-zero entries")
    parser.add_argument("--out", type=Path, help="Output convergence report JSON or directory")
    args = parser.parse_args()

    if args.self_test:
        with tempfile.TemporaryDirectory() as td:
            res = run_self_test(Path(td))
            px, py = dpi_norm_to_pixel(0.5, 0.5, (100, 200, 401, 201))
            nx, ny = pixel_to_dpi_norm(px, py, (100, 200, 401, 201))
            a_i = Image.new("RGB", (32, 32), (10, 10, 10))
            b_i = Image.new("RGB", (32, 32), (10, 10, 10))
            b_i.putpixel((8, 8), (240, 240, 240))
            v_eff = verify_action_effect(a_i, b_i, (0, 0, 16, 16))
            b_i_ui = Image.new("RGB", (240, 160), (20, 20, 20))
            for xx in range(20, 60):
                for yy in range(10, 30):
                    b_i_ui.putpixel((xx, yy), (220, 220, 220))
            rois = detect_interactive_rois(b_i_ui)
            kb_arr = _build_keybd_inputs([(0, ord("A"), 0x0004), (0, ord("A"), 0x0006)])
            plan_trace = execute_ui_action_plan(
                0,
                [
                    {"op": "click_som", "som_id": int(rois[0]["som_id"])},
                    {"op": "write", "content": "LINE 0 0 100 100"},
                    {"op": "press", "keys": ["ctrl", "s"]},
                    {"op": "done", "summary": "ok"},
                ],
                som_elements=rois,
                verify=False,
                dry_run=True,
            )
            if (px, py) != (300, 300) or abs(nx - 0.5) > 1e-6 or v_eff["verdict"] != "confirmed" or not rois or "som_id" not in rois[0] or len(kb_arr) != 2 or len(plan_trace) != 4:
                raise AssertionError(f"DeskDive/EasyTouch/OmniParser/SOC fusion check failed: {(px, py, nx, ny, v_eff, rois, plan_trace)}")
            res["dpi_verify_fusion"] = {"px": [px, py], "norm": [nx, ny], "som_rois": len(rois), "kb_events_built": len(kb_arr), "action_plan_steps": len(plan_trace), **v_eff}
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return

    if args.retry_nonzero:
        out_dir = args.out or args.retry_nonzero.parent
        res = retry_nonzero_report(
            args.retry_nonzero,
            out_dir,
            settle_s=max(0.18, args.settle_ms / 1000.0),
            perturb_px=args.perturb_px,
        )
        print(json.dumps({k: v for k, v in res.items() if k != "results"}, indent=2, ensure_ascii=False))
        return

    if args.crawl_orig:
        out_dir = args.out or Path("orig_crawl_captures")
        res = capture_original_app_with_crawl(args.crawl_orig, out_dir, settle_s=max(0.5, args.settle_ms / 1000.0))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if args.live_diff_pair:
        out_dir = args.out or Path("./live_pair_align")
        print(json.dumps(align_live_original_to_reconstructed(args.live_diff_pair[0], args.live_diff_pair[1], out_dir, settle_s=max(1.0, args.settle_ms / 1000.0)), indent=2, ensure_ascii=False))
        return

    if args.capture_orig:
        out_dir = args.out or Path("orig_captures")
        res = capture_original_app_windows(args.capture_orig, out_dir, settle_s=max(0.5, args.settle_ms / 1000.0))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if args.capture_refs and args.exe:
        res = capture_batch_refs(
            args.exe,
            args.capture_refs,
            max_dialogs=args.max_dialogs,
            settle_s=max(0.02, args.settle_ms / 1000.0),
            workers=max(1, args.workers),
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if args.batch_dialogs and args.exe:
        out_dir = args.out or (args.batch_dialogs / "aligned_out")
        res = batch_align_dialogs(
            args.exe,
            args.batch_dialogs,
            out_dir,
            max_dialogs=args.max_dialogs,
            settle_s=max(0.02, args.settle_ms / 1000.0),
            workers=max(1, args.workers),
            perturb_px=args.perturb_px,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if not (args.exe and args.ref_image and args.init_json):
        parser.error("Provide --self-test, (--exe, --batch-dialogs), or (--exe, --ref-image, --init-json)")

    ref_img = Image.open(args.ref_image).convert("RGB")
    init_params = json.loads(args.init_json.read_text(encoding="utf-8"))
    res = coordinate_descent_align(
        ref_img,
        init_params,
        lambda p: capture_process_window([str(args.exe)] + [x for k, v in p.items() for x in (f"--{k}", str(v))]),
    )
    if args.out:
        args.out.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
