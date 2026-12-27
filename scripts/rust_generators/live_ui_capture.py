#!/usr/bin/env python3
"""Generic JSON-lines TCP control-channel driver: live UI capture + accessibility collector.

Drives any desktop app that exposes a loopback JSON-lines control port.  A plan file
describes how to launch (or attach to) the app, and an ordered list of steps
(rpc / sleep / wait_ready / screenshot).  A summary manifest is written with per-step results,
PNG sizes, accessibility element counts, timings and errors.  The spawned app is
always asked to quit and then reaped, so no GUI process is left behind.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def expand(text: str, port: int) -> str:
    """Substitute {port} and {localappdata}/{xdg_runtime_dir}/{home} placeholders."""
    home = str(Path.home())
    values = {
        "port": str(port),
        "localappdata": os.environ.get("LOCALAPPDATA", ""),
        "xdg_runtime_dir": os.environ.get("XDG_RUNTIME_DIR", "") or str(Path(home) / ".cache"),
        "home": home,
    }
    for key, val in values.items():
        text = text.replace("{" + key + "}", val)
    return text


class Channel:
    """One authenticated JSON-lines connection."""

    def __init__(self, host: str, port: int, token: Optional[str], timeout: float):
        self.token = token
        self.next_id = 1
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        # Authenticate with a short ping before any larger request.
        reply = self.call("ping", {})
        if not reply.get("ok", False):
            raise RuntimeError(f"ping/auth failed: {reply.get('error', reply)}")

    def call(self, method: str, params: Optional[Dict[str, Any]] = None,
             timeout: Optional[float] = None) -> Dict[str, Any]:
        req: Dict[str, Any] = {"id": self.next_id, "method": method, "params": params or {}}
        if self.token:
            req["token"] = self.token
        self.next_id += 1
        if timeout is not None:
            self.sock.settimeout(timeout)
        self.sock.sendall(json.dumps(req).encode("utf-8") + b"\n")
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("control channel closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line.decode("utf-8"))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def wait_token(path: Path, deadline: float, proc: Optional[subprocess.Popen]) -> str:
    while time.time() < deadline:
        if path.is_file():
            try:
                tok = path.read_text(encoding="utf-8-sig").strip()
            except OSError:
                tok = ""
            if tok:
                return tok
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"app exited (code {proc.returncode}) before token file appeared")
        time.sleep(0.1)
    raise TimeoutError(f"token file did not appear: {path}")


def connect(host: str, port: int, token: Optional[str], deadline: float,
            proc: Optional[subprocess.Popen]) -> Channel:
    last: Optional[Exception] = None
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"app exited (code {proc.returncode}) before control port opened")
        try:
            return Channel(host, port, token, timeout=10.0)
        except (OSError, RuntimeError, json.JSONDecodeError) as e:
            last = e
            time.sleep(0.25)
    raise TimeoutError(f"could not connect to {host}:{port}: {last}")


def save_png(result: Dict[str, Any], out_png: Optional[str]) -> Dict[str, Any]:
    """Resolve a screenshot result to bytes; return info (size, path, dimensions)."""
    data: Optional[bytes] = None
    src = result.get("path")
    if result.get("pngBase64"):
        data = base64.b64decode(result["pngBase64"])
    elif src and Path(src).is_file():
        data = Path(src).read_bytes()
    info: Dict[str, Any] = {"width": result.get("width"), "height": result.get("height")}
    if data is None:
        info["png_bytes"] = 0
        info["valid_png"] = False
        return info
    info["png_bytes"] = len(data)
    info["valid_png"] = data.startswith(PNG_MAGIC)
    if out_png:
        dst = Path(out_png)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not (src and Path(src).resolve() == dst.resolve()):
            dst.write_bytes(data)
        info["out_png"] = str(dst)
    return info


def count_elements(result: Any, _depth: int = 0) -> int:
    """Count elements in a bare list, {"elements": [...]} or a {"result": ...} wrapper."""
    if isinstance(result, list):
        return len(result)
    if isinstance(result, dict) and _depth < 4:
        for key in ("elements", "items", "nodes"):
            if isinstance(result.get(key), list):
                return len(result[key])
        if "result" in result:
            return count_elements(result["result"], _depth + 1)
    return 0


def element_list(result: Any, _depth: int = 0) -> List[Any]:
    """Return the element list from a bare list, {"elements": [...]} or {"result": ...}."""
    if isinstance(result, list):
        return result
    if isinstance(result, dict) and _depth < 4:
        for key in ("elements", "items", "nodes"):
            if isinstance(result.get(key), list):
                return result[key]
        if "result" in result:
            return element_list(result["result"], _depth + 1)
    return []


def element_rect(el: Dict[str, Any]) -> Optional[tuple]:
    """Return (x, y, w, h) from a [x, y, w, h] list or {x, y, w, h} dict, else None."""
    for key in ("rect", "bounds", "bbox"):
        r = el.get(key)
        try:
            if isinstance(r, (list, tuple)) and len(r) >= 4:
                x, y, w, h = (float(v) for v in r[:4])
            elif isinstance(r, dict):
                x, y, w, h = (float(r[k]) for k in ("x", "y", "w", "h"))
            else:
                continue
        except (KeyError, TypeError, ValueError):
            continue
        if w > 0 and h > 0:
            return x, y, w, h
    return None


def find_element(elements: List[Any], needles: List[str],
                 role: Optional[str]) -> Optional[tuple]:
    """First visible element whose label/name contains any needle (case-insensitive)."""
    needles = [n.casefold() for n in needles if n]
    for el in elements:
        if not isinstance(el, dict) or el.get("visible", True) is False:
            continue
        if role and str(el.get("role", "")).casefold() != role.casefold():
            continue
        text = " ".join(str(el.get(k, "")) for k in ("label", "name")).casefold()
        if needles and not any(n in text for n in needles):
            continue
        rect = element_rect(el)
        if rect is not None:
            return el, rect
    return None


def union_bounds(elements: List[Any], needles: List[str]) -> Optional[tuple]:
    """Union (x0, y0, x1, y1) of visible elements whose label/name contains any needle."""
    needles = [n.casefold() for n in needles if n]
    box: Optional[List[float]] = None
    for el in elements:
        if not isinstance(el, dict) or el.get("visible", True) is False:
            continue
        text = " ".join(str(el.get(k, "")) for k in ("label", "name")).casefold()
        if needles and not any(n in text for n in needles):
            continue
        rect = element_rect(el)
        if rect is None:
            continue
        x, y, w, h = rect
        if box is None:
            box = [x, y, x + w, y + h]
        else:
            box = [min(box[0], x), min(box[1], y), max(box[2], x + w), max(box[3], y + h)]
    return tuple(box) if box else None


def apply_crop(ch: Channel, step: Dict[str, Any], rec: Dict[str, Any], port: int,
               a11y_res: Any) -> None:
    """Crop the saved screenshot per crop_rect / crop_to_bounds_of; record size and box."""
    src = rec.get("out_png")
    if not src:
        rec["crop_error"] = "crop requires out_png"
        return
    try:
        from PIL import Image
    except ImportError:
        rec["crop_error"] = "Pillow not installed"
        return
    with Image.open(src) as img:
        img.load()
        iw, ih = img.size
        if step.get("crop_rect"):
            x, y, w, h = (float(v) for v in step["crop_rect"][:4])
            box = [x, y, x + w, y + h]
        else:
            spec = step["crop_to_bounds_of"]
            elements = element_list(a11y_res)
            if not elements:
                e_reply = ch.call(step.get("a11y_method", "ui.elements"),
                                  step.get("a11y_params", {}),
                                  timeout=float(step.get("timeout_sec", 60)))
                if e_reply.get("ok"):
                    elements = element_list(e_reply.get("result"))
            ub = union_bounds(elements, [str(n) for n in spec.get("any_contains", [])])
            if ub is None:
                rec["crop_error"] = "no visible element matched crop_to_bounds_of"
                return
            pl, pt, pr, pb = (list(spec.get("pad", [0, 0, 0, 0])) + [0, 0, 0, 0])[:4]
            scale = float(step.get("crop_scale", 1.0))
            box = [ub[0] * scale - pl, ub[1] * scale - pt, ub[2] * scale + pr, ub[3] * scale + pb]
        x0, y0 = max(0, int(box[0])), max(0, int(box[1]))
        x1, y1 = min(iw, int(round(box[2]))), min(ih, int(round(box[3])))
        if x1 <= x0 or y1 <= y0:
            rec["crop_error"] = f"empty crop box {[x0, y0, x1, y1]} for image {iw}x{ih}"
            return
        cropped = img.crop((x0, y0, x1, y1))
    dst = Path(expand(step["out_cropped_png"], port)) if step.get("out_cropped_png") else Path(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    cropped.save(dst, format="PNG")
    rec["crop_box"] = [x0, y0, x1, y1]
    rec["cropped_size"] = [x1 - x0, y1 - y0]
    rec["out_cropped_png"] = str(dst)


def element_key(el: Dict[str, Any]) -> Any:
    """Stable identity of an accessibility element: its id, else (role, label, rect)."""
    for k in ("id", "element_id", "node_id", "automation_id"):
        if el.get(k) not in (None, ""):
            return str(el[k])
    return (str(el.get("role", "")), str(el.get("label", el.get("name", ""))),
            element_rect(el))


def apply_new_elements_crop(step: Dict[str, Any], rec: Dict[str, Any], a11y_res: Any,
                            state: Optional[Dict[str, Any]]) -> None:
    """Crop to the padded bbox of elements absent from the `crop_to_new_elements_from` step."""
    base_name = str(step["crop_to_new_elements_from"])
    base_ids = (state or {}).get("a11y_ids", {}).get(base_name)
    # a11y_ids are recorded per named step; png_paths lets auto_trim_border diff pixels
    if base_ids is None:
        rec["crop_error"] = f"no a11y baseline recorded for step {base_name!r}"
        return
    if a11y_res is None:
        rec["crop_error"] = "crop_to_new_elements_from requires capture_a11y: true"
        return
    src = rec.get("out_png")
    if not src:
        rec["crop_error"] = "crop requires out_png"
        return
    try:
        from PIL import Image
    except ImportError:
        rec["crop_error"] = "Pillow not installed"
        return
    new = [e for e in element_list(a11y_res)
           if isinstance(e, dict) and e.get("visible", True) is not False
           and element_key(e) not in base_ids]
    rec["new_elements_count"] = len(new)
    box: Optional[List[float]] = None
    for e in new:
        r = element_rect(e)
        if r is None:
            continue
        x, y, w, h = r
        box = ([x, y, x + w, y + h] if box is None else
               [min(box[0], x), min(box[1], y), max(box[2], x + w), max(box[3], y + h)])
    if box is None:
        rec["crop_note"] = "no new elements"
        return
    pl, pt, pr, pb = (list(step.get("crop_pad", [12, 32, 12, 12])) + [0, 0, 0, 0])[:4]
    scale = float(step.get("crop_scale", 1.0))
    auto_trim = bool(step.get("auto_trim_border"))
    if auto_trim:  # widen the search region so the true window frame is inside it
        pad_min = int(step.get("trim_search_pad", 48))
        pl, pt, pr, pb = max(pl, pad_min), max(pt, pad_min), max(pr, pad_min), max(pb, pad_min)
    with Image.open(src) as img:
        img.load()
        iw, ih = img.size
        x0, y0 = max(0, int(box[0] * scale - pl)), max(0, int(box[1] * scale - pt))
        x1 = min(iw, int(round(box[2] * scale + pr)))
        y1 = min(ih, int(round(box[3] * scale + pb)))
        if x1 <= x0 or y1 <= y0:
            rec["crop_error"] = f"empty crop box {[x0, y0, x1, y1]} for image {iw}x{ih}"
            return
        rec["auto_trimmed"] = False
        if auto_trim:
            base_png = (state or {}).get("png_paths", {}).get(base_name)
            min_cov = min(1.0, max(0.0, float(step.get("auto_trim_min_coverage", 0.0))))
            tb = trim_box_by_baseline(img, base_png, (x0, y0, x1, y1),
                                      int(step.get("trim_diff_threshold", 8)), min_cov)
            if min_cov > 0:
                rec["auto_trim_min_coverage"] = min_cov
            if tb is not None:
                x0, y0, x1, y1 = tb
                rec["auto_trimmed"] = True
            else:
                # safe fallback: the plain a11y bbox + the step's own crop_pad
                spl, spt, spr, spb = (list(step.get("crop_pad", [12, 32, 12, 12]))
                                      + [0, 0, 0, 0])[:4]
                x0, y0 = max(0, int(box[0] * scale - spl)), max(0, int(box[1] * scale - spt))
                x1 = min(iw, int(round(box[2] * scale + spr)))
                y1 = min(ih, int(round(box[3] * scale + spb)))
                if x1 <= x0 or y1 <= y0:
                    rec["crop_error"] = f"empty crop box {[x0, y0, x1, y1]} for image {iw}x{ih}"
                    return
        cropped = img.crop((x0, y0, x1, y1))
    cropped.save(src, format="PNG")
    rec["cropped_bbox"] = [x0, y0, x1, y1]
    rec["crop_box"] = [x0, y0, x1, y1]
    rec["cropped_size"] = [x1 - x0, y1 - y0]


def trim_box_by_baseline(img: Any, base_png: Optional[str], region: tuple,
                         threshold: int, min_coverage: float = 0.0) -> Optional[tuple]:
    """Exact bbox (x0, y0, x1, y1; max exclusive) of pixels inside `region` that differ from the
    baseline PNG by more than `threshold`; None if baseline is unusable, size differs or no diff.

    min_coverage > 0: a row/column only counts when at least that fraction of its pixels differ,
    so 1px lines (e.g. canvas grid) outside the dialog cannot stop the trim."""
    if not base_png or not Path(base_png).is_file():
        return None
    try:
        from PIL import Image, ImageChops
        with Image.open(base_png) as b:
            b.load()
            if b.size != img.size:
                return None
            x0, y0, x1, y1 = region
            diff = ImageChops.difference(img.convert("RGB").crop(region),
                                         b.convert("RGB").crop(region))
            r, g, bl = diff.split()
            mx = ImageChops.lighter(ImageChops.lighter(r, g), bl)
            mask = mx.point(lambda v: 255 if v > threshold else 0)
            bb = mask.getbbox()
            if bb is not None and min_coverage > 0:
                w, h = mask.size
                need = min_coverage * 255.0 - 0.5  # BOX mean of 0/255 pixels = fraction * 255
                rows = list(mask.resize((1, h), Image.BOX).getdata())
                cols = list(mask.resize((w, 1), Image.BOX).getdata())
                ry = [i for i, v in enumerate(rows) if v >= need]
                cx = [i for i, v in enumerate(cols) if v >= need]
                bb = (cx[0], ry[0], cx[-1] + 1, ry[-1] + 1) if ry and cx else None
    except Exception:  # noqa: BLE001 - any failure falls back to the a11y crop
        return None
    if bb is None:
        return None
    return x0 + bb[0], y0 + bb[1], x0 + bb[2], y0 + bb[3]


def _png_size(path: Path) -> Optional[List[int]]:
    """[width, height] read from the PNG IHDR chunk (no Pillow needed), else None."""
    try:
        with open(path, "rb") as f:
            head = f.read(24)
    except OSError:
        return None
    if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
        return None
    return [int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")]


def _find_os_window(user32: Any, pattern: str, strict_regex: bool = False,
                    target_pid: Optional[int] = None,
                    same_pid: bool = False) -> Optional[tuple]:
    """Find a visible matching window, preferring (or requiring) target_pid.

    strict_regex=True treats pattern as a regular expression only (re.error propagates);
    otherwise it is a regex when valid, else a case-insensitive substring.
    """
    import ctypes
    from ctypes import wintypes
    try:
        rx = re.compile(pattern, re.IGNORECASE)
    except re.error:
        if strict_regex:
            raise
        rx = re.compile(re.escape(pattern), re.IGNORECASE)
    found: List[tuple] = []
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd: Any, _lparam: Any) -> bool:
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n > 0:
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if rx.search(buf.value):
                    pid = wintypes.DWORD()
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    found.append((int(hwnd), buf.value, int(pid.value)))
        return True

    user32.EnumWindows(enum_proc(_cb), 0)
    if target_pid is not None:
        matching = [item for item in found if item[2] == target_pid]
        if same_pid:
            found = matching
        else:
            found.sort(key=lambda item: item[2] != target_pid)
    return found[0] if found else None


def _visible_window_titles(user32: Any, limit: int = 15) -> List[str]:
    """Titles of the first `limit` non-empty visible top-level windows (diagnostics)."""
    import ctypes
    from ctypes import wintypes
    titles: List[str] = []
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _cb(hwnd: Any, _lparam: Any) -> bool:
        if len(titles) >= limit:
            return False
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            if n > 0:
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if buf.value.strip():
                    titles.append(buf.value)
        return True

    try:
        user32.EnumWindows(enum_proc(_cb), 0)
    except Exception:  # noqa: BLE001 - diagnostics only
        pass
    return titles[:limit]


def _grab_window(user32: Any, hwnd: int, client_only: bool) -> tuple:
    """Return (PIL image, bbox, method); PrintWindow first, ImageGrab fallback."""
    import ctypes
    from ctypes import wintypes
    from PIL import Image, ImageGrab
    rect = wintypes.RECT()
    if client_only:
        user32.GetClientRect(wintypes.HWND(hwnd), ctypes.byref(rect))
        pt = wintypes.POINT(0, 0)
        user32.ClientToScreen(wintypes.HWND(hwnd), ctypes.byref(pt))
        bbox = (pt.x, pt.y, pt.x + rect.right - rect.left, pt.y + rect.bottom - rect.top)
    else:
        user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rect))
        bbox = (rect.left, rect.top, rect.right, rect.bottom)
    w, h = bbox[2] - bbox[0], bbox[3] - bbox[1]
    if w <= 0 or h <= 0:
        raise RuntimeError(f"window has empty rectangle {bbox}")
    gdi32 = ctypes.windll.gdi32
    try:
        # PrintWindow renders the whole window; crop to the client area afterwards.
        wr = wintypes.RECT()
        user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(wr))
        fw, fh = wr.right - wr.left, wr.bottom - wr.top
        hdc = user32.GetDC(0)
        mdc = gdi32.CreateCompatibleDC(hdc)
        bmp = gdi32.CreateCompatibleBitmap(hdc, fw, fh)
        old = gdi32.SelectObject(mdc, bmp)
        ok = user32.PrintWindow(wintypes.HWND(hwnd), mdc, 2)  # PW_RENDERFULLCONTENT
        img = None
        if ok:
            class BIH(ctypes.Structure):
                _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                            ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                            ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                            ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                            ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                            ("biClrImportant", wintypes.DWORD)]
            bih = BIH(ctypes.sizeof(BIH), fw, -fh, 1, 32, 0, 0, 0, 0, 0, 0)
            raw = ctypes.create_string_buffer(fw * fh * 4)
            gdi32.GetDIBits(mdc, bmp, 0, fh, raw, ctypes.byref(bih), 0)
            img = Image.frombuffer("RGBA", (fw, fh), raw, "raw", "BGRA", 0, 1).convert("RGB")
            if client_only:
                ox, oy = bbox[0] - wr.left, bbox[1] - wr.top
                img = img.crop((ox, oy, ox + w, oy + h))
        gdi32.SelectObject(mdc, old)
        gdi32.DeleteObject(bmp)
        gdi32.DeleteDC(mdc)
        user32.ReleaseDC(0, hdc)
        if img is not None and img.getbbox() is not None and img.getextrema() != ((0, 0),) * 3:
            return img, bbox, "PrintWindow"
    except Exception:  # noqa: BLE001 - fall back to screen grab
        pass
    return ImageGrab.grab(bbox=bbox, all_screens=True).convert("RGB"), bbox, "ImageGrab"


def capture_os_window(step: Dict[str, Any], out_dir: Optional[Path],
                      proc: Optional[subprocess.Popen] = None) -> Dict[str, Any]:
    """Capture a visible top-level OS window by title pattern into a PNG (Windows only)."""
    rec: Dict[str, Any] = {"action": "capture_os_window"}
    if sys.platform != "win32":
        rec.update({"ok": False, "error": f"capture_os_window unsupported on {sys.platform}"})
        return rec
    title_regex = step.get("title_regex")
    pattern = title_regex or step.get("title_pattern")
    output = step.get("out_png") or step.get("output")
    if not pattern or not output:
        rec.update({"ok": False,
                    "error": "capture_os_window requires title_regex or title_pattern, "
                             "and out_png (or output)"})
        return rec
    if title_regex:
        try:
            re.compile(str(title_regex))
        except re.error as e:
            rec.update({"ok": False, "title_regex": title_regex,
                        "error": f"invalid title_regex: {e}"})
            return rec
    try:
        import ctypes
        from PIL import Image  # noqa: F401 - availability check
    except ImportError:
        rec.update({"ok": False, "error": "Pillow not installed"})
        return rec
    user32 = ctypes.windll.user32
    try:
        if not ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            raise OSError("SetProcessDpiAwarenessContext failed")
    except (AttributeError, OSError):
        try:
            user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            pass
    deadline = time.time() + float(step.get("timeout_s", 5.0))
    hit = None
    while True:
        target_pid = proc.pid if proc is not None else None
        same_pid = bool(step.get("same_pid", proc is not None))
        hit = _find_os_window(user32, str(pattern), strict_regex=bool(title_regex),
                              target_pid=target_pid, same_pid=same_pid)
        if hit or time.time() >= deadline:
            break
        time.sleep(0.1)
    if hit is None:
        rec.update({"ok": False, "title_pattern": pattern,
                    "error": f"no visible window matched {pattern!r}",
                    "visible_titles": _visible_window_titles(user32, 15)})
        return rec
    hwnd, title, win_pid = hit
    if step.get("bring_to_front", True):
        user32.ShowWindow(ctypes.c_void_p(hwnd), 9)  # SW_RESTORE
        user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
    time.sleep(max(0, int(step.get("wait_ms", 300))) / 1000.0)
    img, bbox, method = _grab_window(user32, hwnd, bool(step.get("client_area_only", True)))
    dst = Path(str(output))
    if not dst.is_absolute() and out_dir is not None:
        dst = out_dir / dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    img.save(dst, format="PNG")
    width, height = img.width, img.height
    saved = _png_size(dst)  # saved file is the source of truth for the inventory size
    if saved:
        width, height = saved
    rec.update({"ok": True, "matched_title": title, "hwnd": hwnd, "bbox": list(bbox),
                "win_pid": int(win_pid), "same_pid": bool(same_pid),
                "width": width, "height": height, "output": str(dst),
                "out_png": str(dst), "valid_png": True, "method": method})
    if step.get("name"):
        rec["name"] = step["name"]
    return rec


def close_dialog(ch: Channel, step: Dict[str, Any], rec: Dict[str, Any]) -> None:
    """Close the dialog a screenshot step opened ("close_after"), then settle 150ms.

    "close_command" (string) is sent through "command_method" (default cmdline.input);
    without it the Escape key is sent via ui.key. "close_params" overrides the ui.key params.
    A failed close is recorded as close_error but does not fail the capture itself.
    """
    timeout = float(step.get("timeout_sec", 60))
    if step.get("close_command"):
        method = step.get("command_method", "cmdline.input")
        params: Dict[str, Any] = {"text": str(step["close_command"])}
    else:
        method = step.get("close_method", "ui.key")
        params = dict(step.get("close_params", {"key": "Escape"}))
    reply = ch.call(method, params, timeout=timeout)
    rec["closed"] = bool(reply.get("ok"))
    if not rec["closed"]:
        rec["close_error"] = reply.get("error")
    time.sleep(max(0, int(step.get("close_wait_ms", 150))) / 1000.0)


def capture_step_window(step: Dict[str, Any], rec: Dict[str, Any], out_dir: Optional[Path],
                        proc: Optional[subprocess.Popen]) -> None:
    """"capture_window": also grab the native Win32 viewport of the dialog via capture_os_window.

    Reuses the PID-aware helper. Needs title_regex/title_pattern (default: the step "command");
    writes to "window_out_png" (default <out_png stem>_window.png). Result goes into
    rec["window_capture"]; a failure is recorded there and does not fail the screenshot.
    """
    out = step.get("window_out_png")
    if not out and step.get("out_png"):
        p = Path(str(step["out_png"]))
        out = str(p.with_name(p.stem + "_window.png"))
    sub: Dict[str, Any] = {k: step[k] for k in (
        "title_regex", "title_pattern", "timeout_s", "same_pid", "bring_to_front",
        "client_area_only") if k in step}
    if "title_regex" not in sub and "title_pattern" not in sub and step.get("command"):
        sub["title_pattern"] = str(step["command"])
    sub["out_png"] = out
    sub["wait_ms"] = step.get("window_wait_ms", step.get("wait_ms", 300))
    if step.get("name"):
        sub["name"] = f"{step['name']}_window"
    wrec = capture_os_window(sub, out_dir, proc)
    rec["window_capture"] = wrec


def run_step(ch: Optional[Channel], step: Dict[str, Any], port: int,
             out_dir: Optional[Path] = None,
             state: Optional[Dict[str, Any]] = None,
             proc: Optional[subprocess.Popen] = None) -> Dict[str, Any]:
    action = step.get("action")
    rec: Dict[str, Any] = {"action": action}
    t0 = time.time()
    try:
        if action == "capture_os_window":
            rec = capture_os_window(step, out_dir, proc)
        elif ch is None and action not in ("sleep",):
            rec["ok"] = False
            rec["error"] = f"action {action!r} requires a control channel"
        elif action == "sleep":
            time.sleep(float(step.get("seconds", 0.5)))
        elif action == "rpc":
            reply = ch.call(step["method"], step.get("params", {}),
                            timeout=float(step.get("timeout_sec", 60)))
            rec["method"] = step["method"]
            rec["ok"] = bool(reply.get("ok"))
            if not rec["ok"]:
                rec["error"] = reply.get("error")
        elif action == "click_element":
            needles = [str(n) for n in step.get("any_contains", [])]
            if step.get("contains"):
                needles.insert(0, str(step["contains"]))
            role = step.get("role")
            e_method = step.get("elements_method", "ui.elements")
            c_method = step.get("click_method", "ui.click")
            timeout = float(step.get("timeout_sec", 60))
            q_params: Dict[str, Any] = dict(step.get("params", {}))
            if len(needles) == 1 and "contains" not in q_params:
                q_params["contains"] = needles[0]
            rec["method"] = c_method
            reply = ch.call(e_method, q_params, timeout=timeout)
            if not reply.get("ok"):
                rec["ok"] = False
                rec["error"] = reply.get("error")
            else:
                found = find_element(element_list(reply.get("result")), needles, role)
                if found is None:
                    if step.get("optional"):
                        rec.update({"ok": True, "skipped": True, "reason": "not found"})
                    else:
                        rec["ok"] = False
                        rec["error"] = f"no visible element matching {needles!r} role={role!r}"
                else:
                    el, (x, y, w, h) = found
                    cx, cy = x + w / 2.0, y + h / 2.0
                    rec["clicked"] = {"label": el.get("label", el.get("name")), "x": cx, "y": cy}
                    c_reply = ch.call(c_method, {"x": cx, "y": cy, "button": "left"},
                                      timeout=timeout)
                    rec["ok"] = bool(c_reply.get("ok"))
                    if not rec["ok"]:
                        rec["error"] = c_reply.get("error")
        elif action == "wait_ready":
            method = step.get("method", "ui.elements")
            min_el = int(step.get("min_elements", 1))
            budget = float(step.get("timeout_sec", 20))
            poll = max(0.05, float(step.get("poll_interval_sec", 0.4)))
            deadline = time.time() + budget
            count = 0
            attempts = 0
            last_err: Any = None
            rec["method"] = method
            rec["min_elements"] = min_el
            while True:
                attempts += 1
                try:
                    remaining = max(1.0, deadline - time.time())
                    reply = ch.call(method, step.get("params", {}), timeout=min(remaining, 30.0))
                    if reply.get("ok"):
                        count = count_elements(reply.get("result"))
                        last_err = None
                    else:
                        last_err = reply.get("error")
                except (socket.timeout, json.JSONDecodeError) as e:
                    last_err = f"{type(e).__name__}: {e}"
                if count >= min_el:
                    break
                if time.time() + poll >= deadline:
                    break
                time.sleep(poll)
            rec["attempts"] = attempts
            rec["elements"] = count
            rec["ok"] = count >= min_el
            if not rec["ok"]:
                rec["error"] = (f"wait_ready timeout after {budget}s: {count} < {min_el} elements"
                                + (f" (last error: {last_err})" if last_err else ""))
        elif action == "screenshot":
            rec["name"] = step.get("name")
            # close_after must run even if screenshot/capture_window raises; a stray Escape
            # is never sent when neither "command" nor "close_command" opened something.
            opened = bool(step.get("command") or step.get("close_command"))
            try:
                if step.get("command"):  # open a dialog/command first, then let it settle
                    cmd_reply = ch.call(step.get("command_method", "cmdline.input"),
                                        {"text": str(step["command"])},
                                        timeout=float(step.get("timeout_sec", 60)))
                    rec["command"] = step["command"]
                    if not cmd_reply.get("ok"):
                        rec["ok"] = False
                        rec["error"] = f"command {step['command']!r} failed: {cmd_reply.get('error')}"
                        return rec
                    time.sleep(max(0, int(step.get("wait_ms", 300))) / 1000.0)
                params: Dict[str, Any] = dict(step.get("params", {}))
                if step.get("out_png") and "path" not in params and step.get("pass_path"):
                    params["path"] = expand(step["out_png"], port)
                reply = ch.call(step.get("method", "ui.screenshot"), params,
                                timeout=float(step.get("timeout_sec", 60)))
                rec["ok"] = bool(reply.get("ok"))
                if rec["ok"]:
                    out = expand(step["out_png"], port) if step.get("out_png") else None
                    rec.update(save_png(reply.get("result") or {}, out))
                else:
                    rec["error"] = reply.get("error")
                a11y_res: Any = None
                if step.get("capture_a11y"):
                    a_reply = ch.call(step.get("a11y_method", "ui.elements"),
                                      step.get("a11y_params", {}),
                                      timeout=float(step.get("timeout_sec", 60)))
                    rec["a11y_ok"] = bool(a_reply.get("ok"))
                    if rec["a11y_ok"]:
                        res = a_reply.get("result")
                        a11y_res = res
                        rec["a11y_elements"] = count_elements(res)
                        if step.get("out_a11y_json"):
                            dst = Path(expand(step["out_a11y_json"], port))
                            dst.parent.mkdir(parents=True, exist_ok=True)
                            dst.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n",
                                           encoding="utf-8")
                            rec["out_a11y_json"] = str(dst)
                    else:
                        rec["a11y_error"] = a_reply.get("error")
                if a11y_res is not None and step.get("name") and state is not None:
                    state.setdefault("a11y_ids", {})[step["name"]] = {
                        element_key(e) for e in element_list(a11y_res) if isinstance(e, dict)}
                if rec.get("ok") and (step.get("crop_rect") or step.get("crop_to_bounds_of")):
                    apply_crop(ch, step, rec, port, a11y_res)
                elif rec.get("ok") and step.get("crop_to_new_elements_from"):
                    apply_new_elements_crop(step, rec, a11y_res, state)
                if rec.get("ok") and rec.get("out_png") and step.get("name") and state is not None:
                    # recorded after cropping so a later diff compares same-sized images
                    state.setdefault("png_paths", {})[step["name"]] = rec["out_png"]
                if step.get("capture_window"):
                    capture_step_window(step, rec, out_dir, proc)
            finally:
                if step.get("close_after") and opened and ch is not None and not rec.get("closed"):
                    try:  # never leave a dialog open to stack under the next step
                        close_dialog(ch, step, rec)
                    except Exception as ce:  # noqa: BLE001
                        rec["close_error"] = f"{type(ce).__name__}: {ce}"
        else:
            rec["ok"] = False
            rec["error"] = f"unknown action: {action!r}"
    except Exception as e:  # noqa: BLE001 - record and continue with the next step
        rec["ok"] = False
        rec["error"] = f"{type(e).__name__}: {e}"
    apply_expected_size(step, rec)
    if "max_size" in step:
        rec["max_size"] = step["max_size"]
    rec["elapsed_sec"] = round(time.time() - t0, 3)
    return rec


def apply_expected_size(step: Dict[str, Any], rec: Dict[str, Any]) -> None:
    """Optional "expected_size": [w, h] -> record expected_size / size_match / size_delta_px."""
    exp = step.get("expected_size")
    if (rec.get("action") not in ("screenshot", "capture_os_window") or not rec.get("ok")
            or not isinstance(exp, (list, tuple)) or len(exp) != 2):
        return
    actual = rec.get("cropped_size") or [rec.get("width"), rec.get("height")]
    try:
        aw, ah = int(actual[0]), int(actual[1])
        ew, eh = int(exp[0]), int(exp[1])
    except (TypeError, ValueError, IndexError):
        return
    rec["expected_size"] = [ew, eh]
    rec["size_match"] = aw == ew and ah == eh
    rec["size_delta_px"] = [aw - ew, ah - eh]


def build_screen_inventory(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Compact per-screen list (successful screenshot / capture_os_window steps) for batch auditors."""
    inventory: List[Dict[str, Any]] = []
    for rec in steps:
        if rec.get("action") not in ("screenshot", "capture_os_window") or not rec.get("ok"):
            continue
        path = rec.get("out_cropped_png") or rec.get("out_png") or rec.get("output")
        name = rec.get("name") or (Path(path).stem if path else None)
        cropped = bool(rec.get("cropped_size"))
        size = rec.get("cropped_size") if cropped else [rec.get("width"), rec.get("height")]
        entry = {
            "name": name,
            "out_png": path,
            "size": size,
            "cropped": cropped,
            "a11y_elements": rec.get("a11y_elements"),
        }
        if "expected_size" in rec:
            for k in ("expected_size", "size_match", "size_delta_px"):
                entry[k] = rec[k]
        max_size = rec.get("max_size")
        if (isinstance(max_size, (list, tuple)) and len(max_size) == 2
                and all(isinstance(v, int) and not isinstance(v, bool) for v in max_size)):
            try:
                mw, mh = max_size
                w, h = int(size[0]), int(size[1])
            except (TypeError, ValueError, IndexError):
                pass
            else:
                if w > mw or h > mh:
                    entry["overflow"] = True
                    entry["max_size"] = [mw, mh]
                    entry["overflow_delta_px"] = [max(0, w - mw), max(0, h - mh)]
        bbox = rec.get("cropped_bbox") or rec.get("bbox")
        if bbox:
            entry["bbox"] = bbox
        inventory.append(entry)
    return inventory


def collect_size_mismatches(inventory: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every screen whose size_match is False: name, actual, expected_size, size_delta_px, bbox."""
    out: List[Dict[str, Any]] = []
    for e in inventory:
        if e.get("size_match") is not False:
            continue
        m = {"name": e.get("name"), "actual": e.get("size"),
             "expected_size": e.get("expected_size"),
             "size_delta_px": e.get("size_delta_px")}
        if e.get("bbox"):
            m["bbox"] = e["bbox"]
        out.append(m)
    return out


def collect_size_overflows(inventory: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every screen that exceeds its optional maximum size constraint."""
    return [{"name": e.get("name"), "actual": e.get("size"),
             "max_size": e.get("max_size"), "overflow_delta_px": e.get("overflow_delta_px"),
             **({"bbox": e["bbox"]} if e.get("bbox") else {})}
            for e in inventory if e.get("overflow") is True]


def render_summary_markdown(summary: Dict[str, Any]) -> str:
    """Render a compact Markdown report from the capture summary."""
    lines = [
        "# Live UI Capture Summary",
        "",
        f"- screenshots: {summary.get('screenshots', 0)}",
        f"- a11y_elements_total: {summary.get('a11y_elements_total', 0)}",
        f"- size_mismatches_count: {len(summary.get('size_mismatches') or [])}",
        f"- size_overflows_count: {len(summary.get('size_overflows') or [])}",
        f"- elapsed_sec: {summary.get('elapsed_sec', 0)}",
        f"- ok: {str(bool(summary.get('ok', False))).lower()}",
        "",
        "| screen | size | expected | delta | a11y elements | status |",
        "| --- | --- | --- | --- | ---: | --- |",
    ]
    for screen in summary.get("screen_inventory", []):
        expected = screen.get("expected_size")
        delta = screen.get("size_delta_px")
        size = screen.get("size")
        lines.append("| {} | {} | {} | {} | {} | {} |".format(
            screen.get("name") or "—",
            "×".join(str(v) for v in size) if isinstance(size, (list, tuple)) else "—",
            "×".join(str(v) for v in expected) if isinstance(expected, (list, tuple)) else "—",
            ", ".join(str(v) for v in delta) if isinstance(delta, (list, tuple)) else "—",
            screen.get("a11y_elements") if screen.get("a11y_elements") is not None else "—",
            ("OVERFLOW" if screen.get("overflow") is True else
             "SIZE_MISMATCH" if screen.get("size_match") is False else "OK"),
        ))
    return "\n".join(lines) + "\n"


def shutdown(ch: Optional[Channel], quit_method: str, proc: Optional[subprocess.Popen],
             errors: List[str]) -> None:
    if ch is not None:
        try:
            ch.call(quit_method, {}, timeout=5)
        except Exception as e:  # noqa: BLE001 - app may close the socket while quitting
            if not isinstance(e, (ConnectionError, OSError)):
                errors.append(f"quit: {type(e).__name__}: {e}")
        ch.close()
    if proc is not None:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            errors.append("child did not exit after quit; terminated")


def execute(plan: Dict[str, Any], out_dir: Optional[Path] = None) -> Dict[str, Any]:
    t_start = time.time()
    host = plan.get("host", "127.0.0.1")
    port = int(plan.get("port", 0))
    if port == 0:
        port = free_port(host)
    timeout = float(plan.get("startup_timeout_sec", 30))
    quit_method = plan.get("quit_method", "app.quit")
    summary: Dict[str, Any] = {"host": host, "port": port, "steps": [], "errors": []}
    errors: List[str] = summary["errors"]
    proc: Optional[subprocess.Popen] = None
    ch: Optional[Channel] = None
    try:
        launch = plan.get("launch_cmd")
        if launch:
            cmd = [expand(str(a), port) for a in launch]
            cwd = expand(plan["cwd"], port) if plan.get("cwd") else None
            proc = subprocess.Popen(cmd, cwd=cwd)
            summary["spawned"] = True
        deadline = t_start + timeout
        token: Optional[str] = plan.get("token")
        if plan.get("token_file"):
            token = wait_token(Path(expand(plan["token_file"], port)), deadline, proc)
        if plan.get("channel", True):  # "channel": false = OS-window-only plan, no control port
            ch = connect(host, port, token, deadline, proc)
        summary["startup_sec"] = round(time.time() - t_start, 3)
        step_state: Dict[str, Any] = {}
        for step in plan.get("steps", []):
            rec = run_step(ch, step, port, out_dir, step_state, proc)
            summary["steps"].append(rec)
            if not rec.get("ok", True) and step.get("optional"):
                rec["skipped_optional"] = True  # optional step failed: not an error
            elif not rec.get("ok", True) and rec.get("error"):
                errors.append(f"step {len(summary['steps'])} ({rec['action']}): {rec['error']}")
    except Exception as e:  # noqa: BLE001
        errors.append(f"{type(e).__name__}: {e}")
    finally:
        shutdown(ch, quit_method, proc, errors)
    shots = [s for s in summary["steps"] if s["action"] == "screenshot"]
    os_shots = [s for s in summary["steps"]
                if s["action"] == "capture_os_window" and s.get("ok")]
    summary["screenshots"] = len(shots) + len(os_shots)
    summary["a11y_elements_total"] = sum(s.get("a11y_elements", 0) for s in shots)
    summary["screen_inventory"] = build_screen_inventory(summary["steps"])
    summary["size_mismatches"] = collect_size_mismatches(summary["screen_inventory"])
    summary["size_overflows"] = collect_size_overflows(summary["screen_inventory"])
    summary["elapsed_sec"] = round(time.time() - t_start, 3)
    summary["ok"] = not errors
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="live-ui-capture",
        description="Drive a desktop app over a JSON-lines TCP control channel and capture "
                    "screenshots and accessibility trees.")
    ap.add_argument("--plan-json", required=True, help="JSON plan file (host, port, launch_cmd, "
                    "cwd, token_file, startup_timeout_sec, quit_method, steps)")
    ap.add_argument("--out-json", required=True, help="summary manifest JSON to write")
    ap.add_argument("--summary-md", default=None,
                    help="optional Markdown summary report to write")
    ap.add_argument("--out-dir", default=None, help="base directory for relative step outputs "
                    "(capture_os_window); default: current directory")
    ap.add_argument("--fail-on-size-mismatch", action="store_true",
                    help="exit 2 (after writing --out-json) when any step has size_match false "
                    "(default: off)")
    ap.add_argument("--fail-on-overflow", action="store_true",
                    help="exit 2 (after writing --out-json) when any captured screen exceeds max_size "
                    "(default: off)")
    args = ap.parse_args(argv)
    try:
        plan = json.loads(Path(args.plan_json).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        print(f"error: cannot read --plan-json: {e}", file=sys.stderr)
        return 2
    if not isinstance(plan, dict):
        print("error: plan must be a JSON object", file=sys.stderr)
        return 2
    summary = execute(plan, Path(args.out_dir) if args.out_dir else None)
    out = Path(args.out_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.summary_md:
        summary_md = Path(args.summary_md)
        summary_md.parent.mkdir(parents=True, exist_ok=True)
        summary_md.write_text(render_summary_markdown(summary), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in
                      ("ok", "port", "screenshots", "a11y_elements_total", "elapsed_sec")},
                     indent=2))
    mismatches = summary.get("size_mismatches") or []
    if args.fail_on_size_mismatch and mismatches:
        print(f"error: {len(mismatches)} size mismatch(es):", file=sys.stderr)
        for m in mismatches:
            line = (f"  {m['name']}: actual={m.get('actual')} expected={m['expected_size']} "
                    f"delta={m['size_delta_px']}")
            if m.get("bbox"):
                line += f" bbox={m['bbox']}"
            print(line, file=sys.stderr)
        return 2
    overflows = summary.get("size_overflows") or []
    if args.fail_on_overflow and overflows:
        print(f"error: {len(overflows)} screen size overflow(s):", file=sys.stderr)
        for item in overflows:
            print(f"  {item['name']}: actual={item.get('actual')} max_size={item['max_size']}",
                  file=sys.stderr)
        return 2
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
