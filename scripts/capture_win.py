"""Universal Windows window capture tool (PrintWindow background or Foreground ImageGrab).
Supports arbitrary target executables, DPI awareness (-4), auto-cropping of maximized
Windows invisible 8px borders, and SHA-256 provenance JSON output.
"""
import argparse
import ctypes as c
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes as w
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image, ImageChops, ImageGrab


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _window_title_class(u, hwnd: int) -> tuple[str, str]:
    tb = c.create_unicode_buffer(512)
    cb = c.create_unicode_buffer(256)
    u.GetWindowTextW(hwnd, tb, 512)
    u.GetClassNameW(hwnd, cb, 256)
    return tb.value, cb.value


def _monitor_info(u, hwnd: int) -> dict | None:
    try:
        class MONITORINFO(c.Structure):
            _fields_ = [("cbSize", w.DWORD), ("rcMonitor", w.RECT),
                        ("rcWork", w.RECT), ("dwFlags", w.DWORD)]
        u.MonitorFromWindow.argtypes = [w.HWND, w.DWORD]
        u.MonitorFromWindow.restype = w.HANDLE
        u.GetMonitorInfoW.argtypes = [w.HANDLE, c.POINTER(MONITORINFO)]
        u.GetMonitorInfoW.restype = w.BOOL
        mon = u.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
        if not mon:
            return None
        mi = MONITORINFO()
        mi.cbSize = c.sizeof(MONITORINFO)
        if not u.GetMonitorInfoW(mon, c.byref(mi)):
            return None
        r = mi.rcMonitor
        wk = mi.rcWork
        return {
            "monitor_ltrb": [r.left, r.top, r.right, r.bottom],
            "work_ltrb": [wk.left, wk.top, wk.right, wk.bottom],
            "primary": bool(mi.dwFlags & 1),
        }
    except Exception:
        return None


def find_windows(u, k, exe_name: str | None = None, pid_filter: int | None = None,
                 title_contains: str | None = None, include_hidden: bool = False) -> list[dict]:
    """Enumerate top-level windows with provenance (no interaction, read-only)."""
    matches = []

    @c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    def enum_cb(hwnd, lparam):
        if not include_hidden and (not u.IsWindowVisible(hwnd) or u.IsIconic(hwnd)):
            return True
        pid = w.DWORD()
        u.GetWindowThreadProcessId(hwnd, c.byref(pid))
        if pid_filter and pid.value != pid_filter:
            return True
        handle = k.OpenProcess(0x1000, False, pid.value)
        if not handle:
            return True
        try:
            buf = c.create_unicode_buffer(32768)
            n = w.DWORD(len(buf))
            if not k.QueryFullProcessImageNameW(handle, 0, buf, c.byref(n)):
                return True
            p = Path(buf.value)
            title, cls = _window_title_class(u, hwnd)
            if exe_name and p.name.lower() != exe_name.lower():
                return True
            if title_contains and title_contains.lower() not in title.lower():
                return True
            rc = w.RECT()
            u.GetWindowRect(hwnd, c.byref(rc))
            area = max(0, rc.right - rc.left) * max(0, rc.bottom - rc.top)
            if area <= 0:
                return True
            matches.append({
                "hwnd": int(hwnd), "pid": pid.value, "exe": p.name, "exe_path": str(p),
                "title": title, "class": cls, "area": area,
                "rect_ltrb": [rc.left, rc.top, rc.right, rc.bottom],
                "minimized": bool(u.IsIconic(hwnd)),
                "maximized": bool(u.IsZoomed(hwnd)),
                "foreground": int(hwnd) == int(u.GetForegroundWindow()),
                "visible": bool(u.IsWindowVisible(hwnd)),
            })
        except Exception:
            pass
        finally:
            k.CloseHandle(handle)
        return True

    u.EnumWindows(enum_cb, 0)
    matches.sort(reverse=True, key=lambda x: x["area"])
    return matches


def find_window_by_exe(u, k, exe_name: str, pid_filter: int | None = None):
    matches = [m for m in find_windows(u, k, exe_name, pid_filter) if m["area"] > 10000]
    if not matches:
        return None
    wnd = matches[0]
    return wnd["hwnd"], wnd["pid"], Path(wnd["exe_path"])


def print_window_capture(u, hwnd: int) -> Image.Image:
    gdi = c.WinDLL("gdi32", use_last_error=True)
    rc = w.RECT()
    if not u.GetWindowRect(hwnd, c.byref(rc)):
        raise RuntimeError("無法讀取視窗矩形")
    width = rc.right - rc.left
    height = rc.bottom - rc.top
    if width <= 0 or height <= 0:
        raise RuntimeError("視窗尺寸無效")

    hdc_win = u.GetWindowDC(hwnd)
    if not hdc_win:
        raise RuntimeError("GetWindowDC 失敗")
    hdc_mem = gdi.CreateCompatibleDC(hdc_win)
    hbmp = gdi.CreateCompatibleBitmap(hdc_win, width, height)
    old = gdi.SelectObject(hdc_mem, hbmp)
    try:
        class BITMAPINFOHEADER(c.Structure):
            _fields_ = [
                ("biSize", w.DWORD),
                ("biWidth", w.LONG),
                ("biHeight", w.LONG),
                ("biPlanes", w.WORD),
                ("biBitCount", w.WORD),
                ("biCompression", w.DWORD),
                ("biSizeImage", w.DWORD),
                ("biXPelsPerMeter", w.LONG),
                ("biYPelsPerMeter", w.LONG),
                ("biClrUsed", w.DWORD),
                ("biClrImportant", w.DWORD),
            ]

        bmi = BITMAPINFOHEADER()
        bmi.biSize = c.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = width
        bmi.biHeight = -height  # top-down DIB
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB

        def read_dib():
            buf = (c.c_ubyte * (width * height * 4))()
            lines = gdi.GetDIBits(hdc_mem, hbmp, 0, height, buf, c.byref(bmi), 0)
            if lines != height:
                raise RuntimeError("GetDIBits 擷取行數不符")
            return Image.frombuffer("RGBA", (width, height), bytes(buf), "raw", "BGRA", 0, 1)

        # PW_RENDERFULLCONTENT = 2 first; if that yields a blank frame, retry with 0.
        ok = u.PrintWindow(hwnd, hdc_mem, 2)
        if not ok:
            ok = u.PrintWindow(hwnd, hdc_mem, 0)
        if not ok:
            raise RuntimeError("PrintWindow 失敗")
        im = read_dib()
        rgb = im.convert("RGB")
        if all(lo == hi for lo, hi in rgb.getextrema()):
            if u.PrintWindow(hwnd, hdc_mem, 0):
                alt = read_dib()
                if not all(lo == hi for lo, hi in alt.convert("RGB").getextrema()):
                    return alt
        return im
    finally:
        gdi.SelectObject(hdc_mem, old)
        gdi.DeleteObject(hbmp)
        gdi.DeleteDC(hdc_mem)
        u.ReleaseDC(hwnd, hdc_win)


def _images_equal(a: Image.Image, b: Image.Image) -> bool:
    if a.size != b.size:
        return False
    d = ImageChops.difference(a.convert("RGBA"), b.convert("RGBA"))
    return not any(band.getbbox() is not None for band in d.split())


def capture(
    out_dir: Path,
    exe_name: str | None = None,
    pid: int | None = None,
    area: str = "client",
    method: str = "printwindow",
    delay: int = 0,
    auto_crop_max: bool = True,
    hwnd: int | None = None,
    title_contains: str | None = None,
    stable_check: int = 1,
    allow_unstable: bool = False,
    allow_blank: bool = False,
    quiet: bool = False,
) -> dict:
    if sys.platform != "win32":
        raise SystemExit("擷取只適用 Windows")
    if not (0 <= delay <= 120):
        raise SystemExit("倒數必須在 0 到 120 秒")
    if not (1 <= int(stable_check) <= 10):
        raise SystemExit("stable-check 必須在 1 到 10")

    u = c.WinDLL("user32", use_last_error=True)
    k = c.WinDLL("kernel32", use_last_error=True)
    dw = c.WinDLL("dwmapi")

    prev_dpi = u.SetThreadDpiAwarenessContext(c.c_void_p(-4))
    if not prev_dpi:
        raise SystemExit("無法設定執行緒 DPI Awareness (-4)")

    try:
        if delay:
            time.sleep(delay)

        candidates_count = 0
        selector = "foreground"
        if hwnd is not None:
            selector = f"hwnd:{hwnd}"
            hwnd = int(hwnd)
            u.IsWindow.argtypes = [w.HWND]
            u.IsWindow.restype = w.BOOL
            u.IsWindowVisible.argtypes = [w.HWND]
            u.IsWindowVisible.restype = w.BOOL
            if not u.IsWindow(hwnd) or not u.IsWindowVisible(hwnd) or u.IsIconic(hwnd):
                raise SystemExit(f"找不到可見視窗 hwnd={hwnd}")
            all_w = find_windows(u, k, None, None, None, include_hidden=False)
            match = next((x for x in all_w if x["hwnd"] == int(hwnd)), None)
            if match is None:
                raise SystemExit(f"找不到可見視窗 hwnd={hwnd}")
            target_pid = match["pid"]
            exe_path = Path(match["exe_path"])
            hwnd = match["hwnd"]
            wnd_meta = match
        elif exe_name or title_contains or pid:
            selector = "filter"
            all_w = find_windows(u, k, exe_name, pid, title_contains)
            all_w = [x for x in all_w if x["area"] > 10000]
            candidates_count = len(all_w)
            if not all_w:
                parts = []
                if exe_name:
                    parts.append(f"exe={exe_name}")
                if title_contains:
                    parts.append(f"title~{title_contains}")
                if pid:
                    parts.append(f"pid={pid}")
                raise SystemExit(f"找不到符合條件的可見視窗: {', '.join(parts)}")
            wnd_meta = all_w[0]
            hwnd, target_pid = wnd_meta["hwnd"], wnd_meta["pid"]
            exe_path = Path(wnd_meta["exe_path"])
        else:
            hwnd = u.GetForegroundWindow()
            if not hwnd or u.IsIconic(hwnd):
                raise SystemExit("前景視窗不可用")
            p_dword = w.DWORD()
            u.GetWindowThreadProcessId(hwnd, c.byref(p_dword))
            target_pid = p_dword.value
            handle = k.OpenProcess(0x1000, False, target_pid)
            if not handle:
                raise SystemExit("無法辨識前景程式")
            try:
                buf = c.create_unicode_buffer(32768)
                n = w.DWORD(len(buf))
                if not k.QueryFullProcessImageNameW(handle, 0, buf, c.byref(n)):
                    raise SystemExit("無法讀取前景程式名稱")
                exe_path = Path(buf.value)
            finally:
                k.CloseHandle(handle)
            title, cls = _window_title_class(u, hwnd)
            rc = w.RECT()
            u.GetWindowRect(hwnd, c.byref(rc))
            wnd_meta = {"hwnd": int(hwnd), "pid": target_pid, "title": title, "class": cls,
                        "foreground": True, "visible": True, "minimized": False,
                        "maximized": bool(u.IsZoomed(hwnd)),
                        "rect_ltrb": [rc.left, rc.top, rc.right, rc.bottom]}

        dpi = u.GetDpiForWindow(hwnd)
        win_rc = w.RECT()
        u.GetWindowRect(hwnd, c.byref(win_rc))
        is_zoomed = bool(u.IsZoomed(hwnd))

        def grab_once():
            if method == "printwindow":
                im = print_window_capture(u, hwnd)
                bounds_ltrb = (win_rc.left, win_rc.top, win_rc.right, win_rc.bottom)
                if area == "client":
                    cl_rc = w.RECT()
                    pt = w.POINT()
                    if u.GetClientRect(hwnd, c.byref(cl_rc)) and u.ClientToScreen(hwnd, c.byref(pt)):
                        dx = pt.x - win_rc.left
                        dy = pt.y - win_rc.top
                        im = im.crop((dx, dy, dx + cl_rc.right, dy + cl_rc.bottom))
                        bounds_ltrb = (pt.x, pt.y, pt.x + cl_rc.right, pt.y + cl_rc.bottom)
                elif auto_crop_max and is_zoomed and win_rc.left < 0 and win_rc.top < 0:
                    pad_x = abs(win_rc.left)
                    pad_y = abs(win_rc.top)
                    im = im.crop((pad_x, pad_y, im.width - pad_x, im.height - pad_y))
                    bounds_ltrb = (win_rc.left + pad_x, win_rc.top + pad_y,
                                   win_rc.right - pad_x, win_rc.bottom - pad_y)
            else:
                rc = w.RECT()
                if area == "client":
                    if not u.GetClientRect(hwnd, c.byref(rc)):
                        raise SystemExit("用戶區不可讀")
                    pt = w.POINT()
                    if not u.ClientToScreen(hwnd, c.byref(pt)):
                        raise SystemExit("原點不可讀")
                    bounds_ltrb = (pt.x, pt.y, pt.x + rc.right, pt.y + rc.bottom)
                else:
                    if dw.DwmGetWindowAttribute(hwnd, 9, c.byref(rc), c.sizeof(rc)) != 0:
                        raise SystemExit("DWM 邊界不可讀")
                    bounds_ltrb = (rc.left, rc.top, rc.right, rc.bottom)
                im = ImageGrab.grab(bbox=bounds_ltrb, all_screens=True)
            return im.copy(), bounds_ltrb

        images = []
        bounds0 = None
        for i in range(int(stable_check)):
            if i > 0:
                time.sleep(0.05)
            shot, bounds = grab_once()
            if i == 0:
                bounds0 = bounds
            images.append(shot)
        im = images[0]
        stable = all(_images_equal(images[0], other) for other in images[1:])
        rgb = im.convert("RGB")
        extrema = rgb.getextrema()
        blank = all(lo == hi for lo, hi in extrema) or all(hi == 0 for _, hi in extrema)
        alpha_zero = im.mode == "RGBA" and im.getchannel("A").getextrema() == (0, 0)

        out_dir.mkdir(parents=True, exist_ok=True)
        png_path = out_dir / "capture.png"
        im.save(png_path)
        meta = {
            "exe": exe_path.name,
            "pid": target_pid,
            "hwnd": int(hwnd),
            "title": wnd_meta.get("title", ""),
            "class": wnd_meta.get("class", ""),
            "selector": selector,
            "candidate_windows": candidates_count,
            "foreground": bool(wnd_meta.get("foreground", False)),
            "exe_sha256": sha256_file(exe_path),
            "method": method,
            "area": area,
            "maximized": is_zoomed,
            "dpi": dpi,
            "bounds_ltrb": list(bounds0),
            "pixels": list(im.size),
            "sha256": sha256_file(png_path),
            "os_build": sys.getwindowsversion().build,
            "captured_utc": datetime.now(timezone.utc).isoformat(),
            "monitor": _monitor_info(u, hwnd),
            "stable_check_captures": int(stable_check),
            "stable": bool(stable),
            "blank_frame": bool(blank),
            "alpha_all_zero": bool(alpha_zero),
            "screen_method_occlusion_risk": bool(method == "screen" and not wnd_meta.get("foreground", False)),
        }
        problems = []
        if blank and not allow_blank:
            problems.append("blank_frame")
        if int(stable_check) > 1 and not stable and not allow_unstable:
            problems.append("unstable_capture")
        meta["problems"] = problems
        meta["status"] = "OK" if not problems else "FAIL"
        (out_dir / "capture.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        if not quiet:
            print(json.dumps(meta, ensure_ascii=False))
        if problems:
            raise SystemExit(2)
        return meta
    finally:
        u.SetThreadDpiAwarenessContext(prev_dpi)


def list_windows_cli(exe_name: str | None, pid: int | None, title_contains: str | None, include_hidden: bool) -> None:
    if sys.platform != "win32":
        raise SystemExit("視窗列舉只適用 Windows")
    u = c.WinDLL("user32", use_last_error=True)
    k = c.WinDLL("kernel32", use_last_error=True)
    prev = u.SetThreadDpiAwarenessContext(c.c_void_p(-4))
    try:
        windows = find_windows(u, k, exe_name, pid, title_contains, include_hidden)
        print(json.dumps({"count": len(windows), "windows": windows}, ensure_ascii=False))
    finally:
        if prev:
            u.SetThreadDpiAwarenessContext(prev)


def run_self_test() -> dict:
    if sys.platform != "win32":
        raise SystemExit("capture self-test 只適用 Windows")
    child_code = """
import ctypes as c
from ctypes import wintypes as w
u = c.WinDLL('user32', use_last_error=True)
g = c.WinDLL('gdi32', use_last_error=True)
k = c.WinDLL('kernel32', use_last_error=True)
WNDPROC = c.WINFUNCTYPE(c.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
class WNDCLASSEXW(c.Structure):
    _fields_ = [
        ('cbSize', w.UINT), ('style', w.UINT), ('lpfnWndProc', WNDPROC),
        ('cbClsExtra', c.c_int), ('cbWndExtra', c.c_int), ('hInstance', w.HINSTANCE),
        ('hIcon', w.HANDLE), ('hCursor', w.HANDLE), ('hbrBackground', w.HANDLE),
        ('lpszMenuName', w.LPCWSTR), ('lpszClassName', w.LPCWSTR), ('hIconSm', w.HANDLE),
    ]
u.DefWindowProcW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
u.DefWindowProcW.restype = c.c_ssize_t
u.CreateWindowExW.restype = w.HWND
g.CreateSolidBrush.argtypes = [w.DWORD]
g.CreateSolidBrush.restype = w.HANDLE
u.FillRect.argtypes = [w.HDC, c.POINTER(w.RECT), w.HANDLE]
u.FillRect.restype = c.c_int
class PAINTSTRUCT(c.Structure):
    _fields_ = [('hdc', w.HDC), ('fErase', w.BOOL), ('rcPaint', w.RECT),
                ('fRestore', w.BOOL), ('fIncUpdate', w.BOOL), ('rgbReserved', c.c_byte * 32)]
u.BeginPaint.argtypes = [w.HWND, c.POINTER(PAINTSTRUCT)]
u.BeginPaint.restype = w.HDC
u.EndPaint.argtypes = [w.HWND, c.POINTER(PAINTSTRUCT)]
u.GetClientRect.argtypes = [w.HWND, c.POINTER(w.RECT)]
u.ShowWindow.argtypes = [w.HWND, c.c_int]
u.UpdateWindow.argtypes = [w.HWND]
hinst = k.GetModuleHandleW(None)
hbrush = g.CreateSolidBrush(0x006699CC)
hbrush2 = g.CreateSolidBrush(0x00336699)
@WNDPROC
def wndproc(hwnd, msg, wp, lp):
    if msg == 0x0002:
        u.PostQuitMessage(0)
        return 0
    if msg == 0x000F:
        ps = PAINTSTRUCT()
        hdc = u.BeginPaint(hwnd, c.byref(ps))
        rc = w.RECT()
        u.GetClientRect(hwnd, c.byref(rc))
        u.FillRect(hdc, c.byref(rc), hbrush)
        box = w.RECT(24, 24, 150, 100)
        u.FillRect(hdc, c.byref(box), hbrush2)
        u.EndPaint(hwnd, c.byref(ps))
        return 0
    if msg == 0x0318:
        rc = w.RECT()
        u.GetClientRect(hwnd, c.byref(rc))
        u.FillRect(wp, c.byref(rc), hbrush)
        box = w.RECT(24, 24, 150, 100)
        u.FillRect(wp, c.byref(box), hbrush2)
        return 0
    if msg == 0x0014:
        return 1
    return u.DefWindowProcW(hwnd, msg, wp, lp)
wc = WNDCLASSEXW()
wc.cbSize = c.sizeof(WNDCLASSEXW); wc.lpfnWndProc = wndproc; wc.hInstance = hinst
wc.hbrBackground = hbrush; wc.lpszClassName = 'CaptureTestCls'
u.RegisterClassExW(c.byref(wc))
hwnd = u.CreateWindowExW(0, 'CaptureTestCls', 'CaptureTestWindow', 0x10CF0000, 100, 100, 360, 240, None, None, hinst, None)
u.ShowWindow(hwnd, 5)
u.UpdateWindow(hwnd)
msg = w.MSG()
while u.GetMessageW(c.byref(msg), None, 0, 0) > 0:
    u.TranslateMessage(c.byref(msg)); u.DispatchMessageW(c.byref(msg))
"""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        child = td_p / "capture_host.py"
        child.write_text(child_code.strip() + "\n", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(child)])
        try:
            meta = None
            last_err = None
            for _ in range(30):
                time.sleep(0.15)
                try:
                    meta = capture(out_dir=td_p / "cap", pid=proc.pid, area="client",
                                   method="printwindow", stable_check=2, quiet=True)
                    break
                except SystemExit as e:
                    last_err = str(e)
                    if "找不到" not in last_err:
                        raise
            if meta is None:
                raise AssertionError(f"capture self-test could not capture host window: {last_err}")
            checks = [
                ("captured_pixels_positive", meta["pixels"][0] > 50 and meta["pixels"][1] > 50, meta["pixels"]),
                ("not_blank", meta["blank_frame"] is False, meta["blank_frame"]),
                ("stable_two_captures", meta["stable"] is True, meta["stable"]),
                ("window_title_metadata", meta["title"] == "CaptureTestWindow", meta["title"]),
                ("status_ok", meta["status"] == "OK", meta["problems"]),
            ]
            failed = [c for c in checks if not c[1]]
            if failed:
                raise AssertionError(f"capture self-test checks failed: {failed}")
            return {"self_test": "PASSED", "checks_count": len(checks),
                    "checks": [{"test": n, "ok": ok, "detail": d} for n, ok, d in checks]}
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    p = argparse.ArgumentParser(description="Universal Windows Window Capture (PrintWindow / ImageGrab)")
    p.add_argument("--out", default=None, help="Output directory for capture.png and capture.json")
    p.add_argument("--exe", default=None, help="Target executable name (e.g. ref.exe, app.exe). Omit for foreground.")
    p.add_argument("--pid", type=int, default=None, help="Optional PID filter")
    p.add_argument("--hwnd", type=int, default=None, help="Exact top-level window handle")
    p.add_argument("--title-contains", default=None, help="Substring filter on window title")
    p.add_argument("--area", choices=("client", "frame"), default="client", help="Capture client area or window frame")
    p.add_argument("--method", choices=("printwindow", "screen"), default="printwindow", help="Non-intrusive PrintWindow or ImageGrab")
    p.add_argument("--delay", type=int, default=0, help="Countdown seconds before capture (0..120)")
    p.add_argument("--no-auto-crop-max", action="store_true", help="Disable auto-crop of invisible maximized border")
    p.add_argument("--stable-check", type=int, default=1, help="Capture N times and require pixel-identical frames (1..10)")
    p.add_argument("--allow-unstable", action="store_true")
    p.add_argument("--allow-blank", action="store_true")
    p.add_argument("--list", action="store_true", help="List matching top-level windows without capturing")
    p.add_argument("--include-hidden", action="store_true")
    p.add_argument("--self-test", action="store_true", help="Spawn a test window and prove capture checks")
    args = p.parse_args()
    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return
    if args.list:
        list_windows_cli(args.exe, args.pid, args.title_contains, args.include_hidden)
        return
    if not args.out:
        p.error("--out is required unless --list or --self-test is passed")
    capture(
        out_dir=Path(args.out),
        exe_name=args.exe,
        pid=args.pid,
        area=args.area,
        method=args.method,
        delay=args.delay,
        auto_crop_max=not args.no_auto_crop_max,
        hwnd=args.hwnd,
        title_contains=args.title_contains,
        stable_check=args.stable_check,
        allow_unstable=args.allow_unstable,
        allow_blank=args.allow_blank,
    )


if __name__ == "__main__":
    main()
