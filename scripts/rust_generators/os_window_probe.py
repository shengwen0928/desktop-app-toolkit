#!/usr/bin/env python3
"""Generic Win32 OS-window probe: enumerate visible windows of any running process.

Lists every visible top-level window (optionally filtered by process name / PID / title regex)
with HWND, PID, title, class name, window rect and client size.  A matched window's exact
`[width, height]` can be recorded into a `--reference-sizes-json` map `{dialog_key: [w, h]}`
(merged, never clobbering other keys) so `interactive_click_parity_auditor.py
--reference-sizes-json` can verify 1:1 size parity against the original application.
Optionally saves a PNG screenshot of the matched window.  Stdlib only (ctypes Win32 API);
on non-Windows hosts it exits 2 with a clear message.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import tempfile
import zlib
from typing import Any, Dict, List, Optional

IS_WINDOWS = os.name == "nt"


def _api():
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [enum_proc, wintypes.LPARAM]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.GetDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteDC.argtypes = [wintypes.HDC]
    return ctypes, wintypes, user32, kernel32, gdi32, enum_proc


def process_image_name(pid: int, kernel32, ctypes, wintypes) -> str:
    h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        kernel32.CloseHandle(h)


def enumerate_windows() -> List[Dict[str, Any]]:
    """Return all visible top-level windows with geometry, owner pid and exe name."""
    ctypes, wintypes, user32, kernel32, _gdi, enum_proc = _api()
    out: List[Dict[str, Any]] = []
    exe_cache: Dict[int, str] = {}

    def cb(hwnd, _lparam):
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            n = user32.GetWindowTextLengthW(hwnd)
            tbuf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, tbuf, n + 1)
            cbuf = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cbuf, 256)
            wr, cr = wintypes.RECT(), wintypes.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(wr))
            user32.GetClientRect(hwnd, ctypes.byref(cr))
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            p = int(pid.value)
            if p not in exe_cache:
                exe_cache[p] = process_image_name(p, kernel32, ctypes, wintypes)
            out.append({
                "hwnd": int(hwnd or 0),
                "pid": p,
                "process_name": os.path.basename(exe_cache[p]),
                "title": tbuf.value,
                "class_name": cbuf.value,
                "rect": [wr.left, wr.top, wr.right - wr.left, wr.bottom - wr.top],
                "client_size": [cr.right - cr.left, cr.bottom - cr.top],
            })
        except Exception:
            pass
        return True

    user32.EnumWindows(enum_proc(cb), 0)
    return out


def filter_windows(wins: List[Dict[str, Any]], process_name: Optional[str], pid: Optional[int],
                   title_regex: Optional[str]) -> List[Dict[str, Any]]:
    rx = re.compile(title_regex, re.IGNORECASE) if title_regex else None
    pname = process_name.lower() if process_name else None
    res = []
    for w in wins:
        if pid is not None and w["pid"] != pid:
            continue
        if pname and w["process_name"].lower() != pname:
            continue
        if rx and not rx.search(w["title"]):
            continue
        res.append(w)
    return res


def pick_window(matched: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Pick the first titled, non-empty window among the matches (else the first match)."""
    for w in matched:
        if w["title"] and w["rect"][2] > 0 and w["rect"][3] > 0:
            return w
    return matched[0] if matched else None


# Wave 287: generic window-chrome actions (Minimize / Maximize / Restore / Close).
WM_SYSCOMMAND = 0x0112
SC_CLOSE, SC_MAXIMIZE, SC_MINIMIZE, SC_RESTORE = 0xF060, 0xF030, 0xF020, 0xF120
_CHROME_OPS = {"minimize": SC_MINIMIZE, "maximize": SC_MAXIMIZE, "restore": SC_RESTORE, "close": SC_CLOSE}
# Wave 294: borderless custom-chrome windows (winit `with_decorations(false)`) may ignore
# WM_SYSCOMMAND; fall back to ShowWindowAsync(SW_*) which the shell honours for any top-level window.
SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE = 3, 6, 9
_SHOW_OPS = {"minimize": SW_MINIMIZE, "maximize": SW_MAXIMIZE, "restore": SW_RESTORE}


def window_state(hwnd: int) -> Dict[str, Any]:
    """Report IsIconic / IsZoomed for a window handle."""
    _ctypes, wintypes, user32, _k, _g, _e = _api()
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.IsZoomed.argtypes = [wintypes.HWND]
    user32.IsWindow.argtypes = [wintypes.HWND]
    alive = bool(user32.IsWindow(hwnd))
    minimized = bool(alive and user32.IsIconic(hwnd))
    maximized = bool(alive and user32.IsZoomed(hwnd))
    return {"exists": alive, "minimized": minimized, "maximized": maximized,
            "restored": bool(alive and not minimized and not maximized)}


def _restore_done(before: Dict[str, Any], state: Dict[str, Any]) -> bool:
    """SC_RESTORE un-minimizes to the previous show state, which for a maximized window is
    maximized (standard Win32); a maximized window restores to the normal size."""
    if not state.get("exists"):
        return False
    if before.get("minimized"):
        return not state.get("minimized")
    return bool(state.get("restored"))


def window_chrome_action(pid: int, op: str, hwnd: Optional[int] = None) -> Dict[str, Any]:
    """Post a WM_SYSCOMMAND (minimize/maximize/restore/close) to a window of `pid`.

    Returns {"ok", "op", "hwnd", "before", "after"}; `after` is polled briefly so callers can verify
    the minimized / maximized / restored state actually took effect.
    """
    import time
    res: Dict[str, Any] = {"ok": False, "op": op, "hwnd": hwnd}
    if op not in _CHROME_OPS:
        res["error"] = f"unsupported op {op!r}; expected one of {sorted(_CHROME_OPS)}"
        return res
    if not IS_WINDOWS:
        res["error"] = "window chrome actions require Windows"
        return res
    try:
        _ctypes, wintypes, user32, _k, _g, _e = _api()
        if hwnd is None:
            wins = [w for w in enumerate_windows() if w["pid"] == pid]
            picked = pick_window(wins)
            if picked is None:
                res["error"] = f"no visible window for pid {pid}"
                return res
            hwnd = picked["hwnd"]
            res["hwnd"] = hwnd
        else:
            user32.IsWindow.argtypes = [wintypes.HWND]
            if not user32.IsWindow(hwnd):
                res["error"] = f"hwnd {hwnd} is not a valid window"
                return res
            owner = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, _ctypes.POINTER(wintypes.DWORD)]
            user32.GetWindowThreadProcessId(hwnd, _ctypes.byref(owner))
            if int(owner.value) != int(pid):
                res["error"] = f"hwnd {hwnd} belongs to pid {int(owner.value)}, not {pid}"
                return res
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        res["before"] = window_state(hwnd)
        if not user32.PostMessageW(hwnd, WM_SYSCOMMAND, _CHROME_OPS[op], 0):
            res["error"] = "PostMessageW failed"
            return res
        want = {"minimize": "minimized", "maximize": "maximized", "restore": "restored"}.get(op)
        deadline = time.time() + 1.5
        while True:
            state = window_state(hwnd)
            if (want and state.get(want)) or (op == "close" and not state["exists"]):
                break
            if op == "restore" and _restore_done(res["before"], state):
                break
            if time.time() >= deadline:
                break
            time.sleep(0.1)
        def _done(st: Dict[str, Any]) -> bool:
            if op == "restore":
                return _restore_done(res["before"], st)
            return bool(st.get(want)) if want else not st["exists"]

        if not _done(state) and op in _SHOW_OPS:
            user32.ShowWindowAsync.argtypes = [wintypes.HWND, _ctypes.c_int]
            user32.ShowWindowAsync(hwnd, _SHOW_OPS[op])
            res["fallback"] = "ShowWindowAsync"
            deadline = time.time() + 1.5
            while time.time() < deadline:
                state = window_state(hwnd)
                if _done(state):
                    break
                time.sleep(0.1)
        res["after"] = state
        res["effective"] = _done(state)
        res["ok"] = bool(res["effective"])
    except Exception as e:  # noqa: BLE001
        res["error"] = f"{type(e).__name__}: {e}"
    return res


def record_size(path: str, key: str, size: List[int]) -> Dict[str, Any]:
    """Merge `{key: [w, h]}` into a JSON map file (atomic replace; other keys preserved)."""
    data: Dict[str, Any] = {}
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8-sig") as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise ValueError(f"{path}: expected a JSON object map")
        data = loaded
    data[key] = [int(size[0]), int(size[1])]
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return data


def _png_bytes(w: int, h: int, rgb: bytes) -> bytes:
    def chunk(tag: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + tag + body + struct.pack(
            ">I", zlib.crc32(tag + body) & 0xFFFFFFFF)
    stride = w * 3
    raw = b"".join(b"\x00" + rgb[y * stride:(y + 1) * stride] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))


def screenshot_window(hwnd: int, w: int, h: int, out_png: str) -> None:
    """Capture a window via PrintWindow(PW_RENDERFULLCONTENT) into a PNG (stdlib only)."""
    if w <= 0 or h <= 0:
        raise ValueError("window has empty size")
    ctypes, wintypes, user32, _k, gdi32, _e = _api()

    class BIH(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", ctypes.c_long),
                    ("biHeight", ctypes.c_long), ("biPlanes", wintypes.WORD),
                    ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", ctypes.c_long),
                    ("biYPelsPerMeter", ctypes.c_long), ("biClrUsed", wintypes.DWORD),
                    ("biClrImportant", wintypes.DWORD)]

    gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT,
                                ctypes.c_void_p, ctypes.POINTER(BIH), wintypes.UINT]
    hwnd_h = wintypes.HWND(hwnd)
    wdc = mdc = bmp = old = None
    try:
        wdc = user32.GetDC(hwnd_h)
        if not wdc:
            raise OSError("GetDC failed")
        mdc = gdi32.CreateCompatibleDC(wdc)
        if not mdc:
            raise OSError("CreateCompatibleDC failed")
        bmp = gdi32.CreateCompatibleBitmap(wdc, w, h)
        if not bmp:
            raise OSError("CreateCompatibleBitmap failed")
        old = gdi32.SelectObject(mdc, bmp)
        if not user32.PrintWindow(hwnd_h, mdc, 2):
            raise OSError("PrintWindow failed")
        # GetDIBits requires the bitmap to not be selected into any DC.
        gdi32.SelectObject(mdc, old)
        old = None
        bih = BIH(ctypes.sizeof(BIH), w, -h, 1, 32, 0, 0, 0, 0, 0, 0)
        buf = ctypes.create_string_buffer(w * h * 4)
        if not gdi32.GetDIBits(mdc, bmp, 0, h, buf, ctypes.byref(bih), 0):
            raise OSError("GetDIBits failed")
        bgra = buf.raw
        rgb = bytearray(w * h * 3)
        rgb[0::3] = bgra[2::4]
        rgb[1::3] = bgra[1::4]
        rgb[2::3] = bgra[0::4]
    finally:
        if old is not None and mdc:
            gdi32.SelectObject(mdc, old)
        if bmp:
            gdi32.DeleteObject(bmp)
        if mdc:
            gdi32.DeleteDC(mdc)
        if wdc:
            user32.ReleaseDC(hwnd_h, wdc)
    with open(out_png, "wb") as f:
        f.write(_png_bytes(w, h, bytes(rgb)))


def capture_window_png(out_png: str, pid: Optional[int] = None, title_regex: Optional[str] = None,
                       process_name: Optional[str] = None, exclude_hwnd: Optional[int] = None,
                       exclude_hwnds: Optional[set] = None, prefer_smallest: bool = False
                       ) -> Optional[Dict[str, Any]]:
    """Capture the best matching visible window to `out_png`; return its info dict or None.

    Prefers a window other than `exclude_hwnd` (e.g. the main window) so a child/dialog
    window of the target process is chosen when one exists. `exclude_hwnds` drops a set of
    pre-existing HWNDs; `prefer_smallest` picks the smallest reasonable window (w >= 120,
    h >= 80) over a huge main frame. Never raises."""
    if not IS_WINDOWS:
        return None
    try:
        matched = filter_windows(enumerate_windows(), process_name, pid, title_regex)
        if exclude_hwnd is not None:
            matched = [w for w in matched if w["hwnd"] != exclude_hwnd] or matched
        if exclude_hwnds:
            matched = [w for w in matched if w["hwnd"] not in exclude_hwnds]
        if prefer_smallest and len(matched) > 1:
            sized = [w for w in matched if w["rect"][2] >= 120 and w["rect"][3] >= 80]
            if sized:
                matched = sorted(sized, key=lambda w: w["rect"][2] * w["rect"][3])
        target = pick_window(matched)
        if target is None:
            return None
        screenshot_window(target["hwnd"], target["rect"][2], target["rect"][3], out_png)
        return target
    except Exception:
        return None


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Enumerate visible Win32 windows of any process; record dialog sizes "
                    "into a reference-sizes map for 1:1 size-parity checks.")
    ap.add_argument("--process-name", metavar="NAME", default=None,
                    help="Match windows owned by this executable (e.g. acad.exe), case-insensitive.")
    ap.add_argument("--pid", type=int, default=None, help="Match windows owned by this PID.")
    ap.add_argument("--title-regex", metavar="REGEX", default=None,
                    help="Only windows whose title matches (case-insensitive search).")
    ap.add_argument("--list", action="store_true",
                    help="Print matched windows as JSON lines "
                         "{hwnd,pid,title,class_name,rect:[x,y,w,h],client_size:[cw,ch]}.")
    ap.add_argument("--record-key", metavar="KEY", default=None,
                    help="Record the matched window's [w, h] under KEY in --reference-sizes-json.")
    ap.add_argument("--reference-sizes-json", metavar="PATH", default=None,
                    help="Reference-size map {dialog_key: [w, h]} to create/merge into.")
    ap.add_argument("--size-source", choices=("window", "client"), default="window",
                    help="Which size to record (default: window outer size).")
    ap.add_argument("--screenshot-png", metavar="PATH", default=None,
                    help="Save a PNG of the matched window.")
    ap.add_argument("--output-json", metavar="PATH", default=None, help="Write the full JSON report.")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.record_key and not args.reference_sizes_json:
        print("error: --record-key requires --reference-sizes-json", file=sys.stderr)
        return 2
    if args.title_regex:
        try:
            re.compile(args.title_regex)
        except re.error as e:
            print(f"error: invalid --title-regex: {e}", file=sys.stderr)
            return 2
    if not IS_WINDOWS:
        print("error: os-window-probe requires Windows (Win32 API)", file=sys.stderr)
        return 2

    matched = filter_windows(enumerate_windows(), args.process_name, args.pid, args.title_regex)
    report: Dict[str, Any] = {"count": len(matched), "windows": matched}
    rc = 0

    if args.list:
        for w in matched:
            print(json.dumps(w, ensure_ascii=False))

    if args.record_key or args.screenshot_png:
        target = pick_window(matched)
        if target is None:
            print("error: no window matched the given filters", file=sys.stderr)
            rc = 1
        else:
            report["selected"] = target
            if args.record_key:
                size = target["client_size"] if args.size_source == "client" else target["rect"][2:]
                try:
                    record_size(args.reference_sizes_json, args.record_key, size)
                    report["recorded"] = {"key": args.record_key, "size": [int(size[0]), int(size[1])],
                                          "source": args.size_source}
                    print(f"recorded {args.record_key} = {report['recorded']['size']}")
                except (OSError, ValueError) as e:
                    print(f"error: cannot record size: {e}", file=sys.stderr)
                    rc = 1
            if args.screenshot_png:
                try:
                    screenshot_window(target["hwnd"], target["rect"][2], target["rect"][3],
                                      args.screenshot_png)
                    report["screenshot_png"] = args.screenshot_png
                except (OSError, ValueError) as e:
                    print(f"error: screenshot failed: {e}", file=sys.stderr)
                    rc = 1

    if args.output_json:
        try:
            parent = os.path.dirname(os.path.abspath(args.output_json))
            os.makedirs(parent, exist_ok=True)
            with open(args.output_json, "w", encoding="utf-8", newline="\n") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
                f.write("\n")
        except OSError as e:
            print(f"error: cannot write --output-json: {e}", file=sys.stderr)
            rc = 1
    if not (args.list or args.record_key or args.screenshot_png or args.output_json):
        print(f"{len(matched)} window(s) matched (use --list to print them)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
