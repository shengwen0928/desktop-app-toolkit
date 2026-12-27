#!/usr/bin/env python3
"""Generic reference-app batch harvester: drive ANY live Windows desktop app through commands.

For every entry of `--commands-json` (`{name, command, wait_ms?, close_keys?}` or a bare string)
the harvester focuses the target app's main window, types the command + Enter with `SendInput`
(KEYEVENTF_UNICODE, so keyboard layout / IME never corrupts ASCII), waits, detects the newly
appeared dialog window, records its exact `[w, h]` into `--reference-sizes-json` (atomic merge)
and saves a PNG into `--out-dir` (plus an optional `--reference-map-json` for
`visual_screenshot_parity_auditor.py --reference-map`).  Each dialog is closed afterwards with
`PostMessage WM_CLOSE` (Escape message fallback).  `--input-mode auto|sendinput|com|wm_char` and
`--com-progid` let it drive apps from a non-foreground console (COM `SendCommand`).
Stdlib + Win32 ctypes only; reuses `os_window_probe`; exits 2 on non-Windows hosts.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import threading
import queue
import time
from typing import Any, Dict, List, Optional

try:
    from rust_generators import os_window_probe as probe
except ImportError:  # executed directly as a script
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import os_window_probe as probe

DIALOG_CLASS = "#32770"
MIN_DIALOG_W, MIN_DIALOG_H = 120, 80
CLOSE_WAIT_S = 0.25
VK_RETURN, VK_ESCAPE = 0x0D, 0x1B
KEYEVENTF_KEYUP, KEYEVENTF_UNICODE = 0x0002, 0x0004
WM_KEYDOWN, WM_KEYUP, WM_CHAR, WM_CLOSE = 0x0100, 0x0101, 0x0102, 0x0010
WM_COMMAND, IDOK, IDCANCEL = 0x0111, 1, 2
CLOSE_MAX_STEPS, CLOSE_STEP_S, CLOSE_CANCEL_WAIT_S = 12, 0.15, 0.08
INPUT_MODES = ("auto", "sendinput", "com", "wm_char")
COM_TIMEOUT_S = 15
COM_STATUS_TIMEOUT_S = 3.0
DEFAULT_POST_CLOSE_MS = 500
# Persistent worker: the ProgID travels via env var; commands arrive one per stdin line and each
# gets one status line (`OK` / `ERR:<msg>`) on stdout once SendCommand has returned.
COM_WORKER_SCRIPT = (
    "$a=[Runtime.InteropServices.Marshal]::GetActiveObject($env:HARVEST_PROGID)\n"
    "while($null -ne ($raw=[Console]::In.ReadLine())){$ok=$false;$msg=''\n"
    "$p=$raw.IndexOf(\"`t\");if($p -ge 0){$seq=$raw.Substring(0,$p);$line=$raw.Substring($p+1)}else{$seq='';$line=$raw}\n"
    "for($i=0;$i-lt 40;$i++){try{$t=$a;if($a.ActiveDocument){$t=$a.ActiveDocument};"
    "$t.SendCommand($line+\"`n\");$ok=$true;break}"
    "catch{$hr=$_.Exception.HResult;if($hr -eq -2147418111 -or $hr -eq -2147417846 -or $_.Exception.Message -match '80010001|8001010A'){Start-Sleep -Milliseconds 250}else{$msg=$_.Exception.Message;break}}}\n"
    "if($ok){[Console]::Out.WriteLine($seq+\"`tOK\")}else{if(-not $msg){$msg='SendCommand rejected after retries'};"
    "[Console]::Out.WriteLine($seq+\"`tERR:\"+($msg -replace '[\\r\\n]+',' '))}\n"
    "[Console]::Out.Flush()}\n"
)


def _safe_name(name: str) -> str:
    return re.sub(r"[^\w.\-]+", "_", name, flags=re.UNICODE).strip("._") or "dialog"


def load_plan(path: str, default_wait: int) -> List[Dict[str, Any]]:
    """Normalise the commands JSON into [{name, command, wait_ms, close_keys, expected_title_regex}]."""
    with open(path, "r", encoding="utf-8-sig") as f:
        raw = json.load(f)
    if not isinstance(raw, list):
        raise ValueError("commands JSON must be a list")
    plan: List[Dict[str, Any]] = []
    for i, item in enumerate(raw):
        if isinstance(item, str):
            item = {"name": item, "command": item}
        if not isinstance(item, dict):
            raise ValueError(f"entry {i}: expected string or object")
        command = item.get("command") or item.get("name")
        if not isinstance(command, str) or not command.strip():
            raise ValueError(f"entry {i}: missing 'command'")
        name = str(item.get("name") or command)
        wait = item.get("wait_ms", default_wait)
        if isinstance(wait, bool) or not isinstance(wait, (int, float)) or wait < 0:
            raise ValueError(f"entry {i}: invalid 'wait_ms'")
        keys = item.get("close_keys", ["escape"])
        if isinstance(keys, str):
            keys = [keys]
        if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
            raise ValueError(f"entry {i}: invalid 'close_keys'")
        rx = item.get("expected_title_regex")
        if rx is not None:
            if not isinstance(rx, str):
                raise ValueError(f"entry {i}: invalid 'expected_title_regex'")
            try:
                re.compile(rx)
            except re.error as e:
                raise ValueError(f"entry {i}: invalid 'expected_title_regex': {e}") from e
        plan.append({"name": name, "command": command, "wait_ms": int(wait),
                     "close_keys": [k.lower() for k in keys], "expected_title_regex": rx})
    return plan


class Keyboard:
    """Minimal SendInput wrapper (Unicode text + virtual keys) and window focus helper."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes
        self.ctypes, self.wintypes = ctypes, wintypes
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        ulong_ptr = ctypes.c_size_t

        class KEYBDINPUT(ctypes.Structure):
            _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                        ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                        ("dwExtraInfo", ulong_ptr)]

        class MOUSEINPUT(ctypes.Structure):  # sizes the union like the native INPUT
            _fields_ = [("dx", ctypes.c_long), ("dy", ctypes.c_long),
                        ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                        ("time", wintypes.DWORD), ("dwExtraInfo", ulong_ptr)]

        class _U(ctypes.Union):
            _fields_ = [("ki", KEYBDINPUT), ("mi", MOUSEINPUT)]

        class INPUT(ctypes.Structure):
            _anonymous_ = ("u",)
            _fields_ = [("type", wintypes.DWORD), ("u", _U)]

        self.INPUT, self.KEYBDINPUT = INPUT, KEYBDINPUT
        self.user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
        self.user32.SendInput.restype = wintypes.UINT
        self.user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        self.user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        self.user32.IsIconic.argtypes = [wintypes.HWND]
        self.user32.BringWindowToTop.argtypes = [wintypes.HWND]
        self.user32.GetForegroundWindow.restype = wintypes.HWND
        self.user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.c_void_p]
        self.user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        self.user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
        self.user32.IsWindowVisible.argtypes = [wintypes.HWND]
        self.user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                             wintypes.LPARAM]
        ctypes.windll.kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    def _send(self, events: List[Any]) -> None:
        arr = (self.INPUT * len(events))(*events)
        sent = self.user32.SendInput(len(events), arr, self.ctypes.sizeof(self.INPUT))
        if sent != len(events):
            raise OSError(f"SendInput delivered {sent}/{len(events)} events")

    def _key(self, vk: int, scan: int, flags: int) -> Any:
        ev = self.INPUT()
        ev.type = 1  # INPUT_KEYBOARD
        ev.ki = self.KEYBDINPUT(vk, scan, flags, 0, 0)
        return ev

    def press_vk(self, vk: int) -> None:
        self._send([self._key(vk, 0, 0), self._key(vk, 0, KEYEVENTF_KEYUP)])

    def type_text(self, text: str) -> None:
        events = []
        for ch in text:
            for unit in _utf16_units(ch):
                events.append(self._key(0, unit, KEYEVENTF_UNICODE))
                events.append(self._key(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
        if events:
            self._send(events)

    def focus(self, hwnd: int) -> bool:
        """Bring `hwnd` to the foreground even from a background console.

        Attaches this thread's input queue to the current foreground window's thread and to the
        target's thread (defeats the Windows foreground lock), then BringWindowToTop +
        SetForegroundWindow; an Alt tap remains the last-resort fallback.
        """
        u = self.user32
        h = self.wintypes.HWND(hwnd)
        if u.IsIconic(h):
            u.ShowWindow(h, 9)  # SW_RESTORE
        cur = self.ctypes.windll.kernel32.GetCurrentThreadId()
        fg = u.GetForegroundWindow()
        fg_tid = u.GetWindowThreadProcessId(fg, None) if fg else 0
        dst_tid = u.GetWindowThreadProcessId(h, None)
        attached = []
        for tid in {fg_tid, dst_tid}:
            if tid and tid != cur and u.AttachThreadInput(cur, tid, True):
                attached.append(tid)
        try:
            u.BringWindowToTop(h)
            ok = bool(u.SetForegroundWindow(h))
        finally:
            for tid in attached:
                u.AttachThreadInput(cur, tid, False)
        if ok or u.GetForegroundWindow() == hwnd:
            return True
        try:
            self.press_vk(0x12)  # Alt tap lifts the foreground lock
        except OSError:
            pass
        u.BringWindowToTop(h)
        return bool(u.SetForegroundWindow(h))

    def is_visible(self, hwnd: int) -> bool:
        return bool(self.user32.IsWindowVisible(self.wintypes.HWND(hwnd)))

    def post_key(self, hwnd: int, vk: int) -> None:
        """PostMessage WM_KEYDOWN/WM_KEYUP straight to `hwnd` (no foreground needed)."""
        h = self.wintypes.HWND(hwnd)
        self.user32.PostMessageW(h, WM_KEYDOWN, vk, 0)
        self.user32.PostMessageW(h, WM_KEYUP, vk, 0xC0000001)

    def post_text(self, hwnd: int, text: str) -> None:
        """Deliver text as WM_CHAR messages posted to `hwnd` (no foreground needed)."""
        h = self.wintypes.HWND(hwnd)
        for ch in text:
            for unit in _utf16_units(ch):
                self.user32.PostMessageW(h, WM_CHAR, unit, 0)

    def close_window(self, hwnd: int) -> bool:
        """WM_CLOSE via PostMessage, wait, fall back to an Escape key message; True when gone."""
        h = self.wintypes.HWND(hwnd)
        self.user32.PostMessageW(h, WM_CLOSE, 0, 0)
        time.sleep(CLOSE_WAIT_S)
        if self.is_visible(hwnd):
            self.post_key(hwnd, VK_ESCAPE)
            time.sleep(CLOSE_WAIT_S)
        return not self.is_visible(hwnd)

    def post_command(self, hwnd: int, command_id: int) -> None:
        """PostMessage WM_COMMAND(wParam=command_id) e.g. IDCANCEL=2 / IDOK=1 to a dialog."""
        self.user32.PostMessageW(self.wintypes.HWND(hwnd), WM_COMMAND, command_id, 0)


def _utf16_units(ch: str) -> List[int]:
    data = ch.encode("utf-16-le")
    return [data[i] | (data[i + 1] << 8) for i in range(0, len(data), 2)]


def _process_windows(process_name: str) -> List[Dict[str, Any]]:
    return probe.filter_windows(probe.enumerate_windows(), process_name, None, None)


def pick_main_window(wins: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Largest titled window of the process = the application main frame."""
    titled = [w for w in wins if w["title"]] or wins
    return max(titled, key=lambda w: w["rect"][2] * w["rect"][3], default=None)


def detect_new_dialog(before: List[Dict[str, Any]], after: List[Dict[str, Any]],
                      main_hwnd: int) -> Optional[Dict[str, Any]]:
    """First window absent from the baseline; prefer dialog class, then any non-trivial window."""
    known = {w["hwnd"] for w in before}
    fresh = [w for w in after if w["hwnd"] not in known and w["hwnd"] != main_hwnd
             and w["rect"][2] >= MIN_DIALOG_W and w["rect"][3] >= MIN_DIALOG_H]
    dialogs = [w for w in fresh if w["class_name"] == DIALOG_CLASS]
    pool = dialogs or fresh
    return pool[0] if pool else None


def write_json_atomic(path: str, data: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=isinstance(data, dict)
                      and "results" not in data)
            f.write("\n")
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def merge_map(path: str, key: str, value: Any) -> None:
    data: Dict[str, Any] = {}
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8-sig") as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise ValueError(f"{path}: expected a JSON object map")
        data = loaded
    data[key] = value
    write_json_atomic(path, data)


def resolve_mode(mode: str, progid: Optional[str]) -> str:
    """`auto` = COM when a ProgID is given, else SendInput."""
    if mode == "auto":
        return "com" if progid else "sendinput"
    return mode


class ComSession:
    """Persistent COM worker: ONE powershell.exe per batch instead of one per command.

    `send` writes `prefix + command` to the worker's stdin without blocking; `read_status`
    collects the one-line `OK`/`ERR:<msg>` reply through a reader thread + queue (bounded wait)."""

    def __init__(self, progid: str, prefix: str = "") -> None:
        self.progid, self.prefix = progid, prefix
        self.proc: Any = None
        self.q: "queue.Queue[Optional[str]]" = queue.Queue()
        self.dirty = False
        self._early: Optional[str] = None
        self._seq = 0

    def start(self) -> None:
        import subprocess
        env = dict(os.environ, HARVEST_PROGID=self.progid)
        try:
            self.proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", COM_WORKER_SCRIPT],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        except OSError as e:
            raise OSError(f"cannot launch powershell for COM: {e}") from e
        self.q, self.dirty, self._early = queue.Queue(), False, None
        threading.Thread(target=self._reader, args=(self.proc, self.q), daemon=True).start()

    @staticmethod
    def _reader(proc: Any, q: Any) -> None:
        try:
            for line in proc.stdout:
                q.put(line.rstrip("\r\n"))
        except (OSError, ValueError):
            pass
        q.put(None)  # EOF sentinel: worker died / closed

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def send(self, command: str) -> None:
        if self.dirty or not self.alive():
            self.close()
            self.start()
        try:  # drop any stale status line left over from a previous step
            while True:
                self.q.get_nowait()
        except queue.Empty:
            pass
        self._early = None
        self._seq += 1
        try:
            self.proc.stdin.write(f"{self._seq}\t{self.prefix}{command}\n")
            self.proc.stdin.flush()
        except (OSError, ValueError) as e:
            self.dirty = True
            raise OSError(f"COM worker write failed: {e}") from e

    def _pull(self, timeout_s: Optional[float]) -> Optional[str]:
        """Status body for the CURRENT seq (`OK`/`ERR:..`), `EOF` if the worker died, None when
        nothing arrived (non-blocking if timeout_s is None). Replies for other seqs are dropped."""
        end = None if timeout_s is None else time.time() + timeout_s
        while True:
            try:
                if end is None:
                    item = self.q.get_nowait()
                else:
                    item = self.q.get(timeout=max(0.0, end - time.time()))
            except queue.Empty:
                return None
            if item is None:
                return "EOF"
            head, sep, body = item.partition("\t")
            if sep and head == str(self._seq):
                return body

    def early_error(self) -> Optional[str]:
        """Error text if the worker already answered ERR (or died); else None."""
        if self._early is None:
            self._early = self._pull(None)
        if self._early == "EOF":
            self.dirty = True
            return "COM worker exited unexpectedly"
        if self._early is not None and self._early.startswith("ERR:"):
            return f"COM SendCommand failed: {self._early[4:].strip()[:300]}"
        return None

    def read_status(self, timeout_s: float = COM_STATUS_TIMEOUT_S) -> Optional[str]:
        """Status for the current seq (`OK`/`ERR:..`), or None on timeout/death (worker recycled)."""
        item = self._early
        self._early = None
        if item is None:
            item = self._pull(timeout_s)
        if item is None or item == "EOF":
            self.dirty = True
            return None
        return item

    def close(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        import subprocess
        try:
            proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            proc.wait(timeout=1.0)
            return
        except subprocess.TimeoutExpired:
            proc.terminate()
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass


def close_new_windows(kb: Keyboard, process_name: str, baseline_hwnds: Any) -> bool:
    """Dismiss every new visible window top-down (a dialog may spawn a child MessageBox).

    Per step, for the topmost window not in `baseline_hwnds`: post WM_COMMAND IDCANCEL, then if
    still open IDOK + WM_CLOSE, then Escape for non-#32770 windows.  True when none remain.
    """
    known = set(baseline_hwnds)
    stuck_hwnd, stuck_count = None, 0
    for _ in range(CLOSE_MAX_STEPS):
        fresh = [w for w in _process_windows(process_name)
                 if w["hwnd"] not in known and kb.is_visible(w["hwnd"])]
        if not fresh:
            return True
        top = fresh[0]  # EnumWindows order = z-order, topmost first
        h = top["hwnd"]
        stuck_count = stuck_count + 1 if h == stuck_hwnd else 1
        stuck_hwnd = h
        if stuck_count > 3:
            break
        kb.post_command(h, IDCANCEL)
        time.sleep(CLOSE_CANCEL_WAIT_S)
        if kb.is_visible(h):
            kb.post_command(h, IDOK)
            kb.user32.PostMessageW(kb.wintypes.HWND(h), WM_CLOSE, 0, 0)
            time.sleep(CLOSE_CANCEL_WAIT_S)
            if kb.is_visible(h):
                kb.post_key(h, VK_ESCAPE)
        time.sleep(CLOSE_STEP_S)
    return not [w for w in _process_windows(process_name)
                if w["hwnd"] not in known and kb.is_visible(w["hwnd"])]


def close_dialog(kb: Keyboard, keys: List[str], hwnd: Optional[int] = None,
                 use_sendinput: bool = True, process_name: Optional[str] = None,
                 baseline_hwnds: Optional[Any] = None) -> None:
    """Close the dialog: iterative top-down IDCANCEL/IDOK/WM_CLOSE over new process windows when
    `process_name`+`baseline_hwnds` are given; else WM_CLOSE (+Escape); SendInput keys last."""
    if process_name is not None and baseline_hwnds is not None:
        if close_new_windows(kb, process_name, baseline_hwnds) or not use_sendinput:
            return
    elif hwnd is not None:
        if kb.close_window(hwnd):
            return
        if not use_sendinput:
            return
    if not use_sendinput:
        time.sleep(CLOSE_WAIT_S)
        return
    for k in keys:
        kb.press_vk(VK_RETURN if k == "enter" else VK_ESCAPE)
        time.sleep(0.05)
    time.sleep(CLOSE_WAIT_S)


def close_stale_dialogs(kb: Keyboard, process_name: str, main_hwnd: int) -> int:
    """WM_CLOSE every pre-existing #32770 dialog of the process (e.g. a stuck Options dialog)."""
    n = 0
    for w in _process_windows(process_name):
        if (w["hwnd"] != main_hwnd and w["class_name"] == DIALOG_CLASS
                and w["rect"][2] >= MIN_DIALOG_W and w["rect"][3] >= MIN_DIALOG_H):
            kb.close_window(w["hwnd"])
            n += 1
    return n


def harvest_one(kb: Keyboard, step: Dict[str, Any], process_name: str, out_dir: str,
                sizes_json: str, map_json: Optional[str], mode: str = "sendinput",
                progid: Optional[str] = None, session: Optional[ComSession] = None,
                post_close_ms: int = DEFAULT_POST_CLOSE_MS) -> Dict[str, Any]:
    res: Dict[str, Any] = {"name": step["name"], "command": step["command"], "ok": False,
                           "input_mode": mode}
    before = _process_windows(process_name)
    main = pick_main_window(before)
    if main is None:
        res["error"] = "no visible window for process"
        return res
    use_si = mode == "sendinput"
    try:
        res["stale_dialogs_closed"] = close_stale_dialogs(kb, process_name, main["hwnd"])
        if use_si:
            kb.focus(main["hwnd"])
            time.sleep(0.15)
            kb.press_vk(VK_ESCAPE)
            kb.press_vk(VK_ESCAPE)
        else:
            kb.post_key(main["hwnd"], VK_ESCAPE)
        time.sleep(0.2)
    except OSError as e:
        res["error"] = str(e)
        return res
    before = _process_windows(process_name)  # baseline after reaching clean idle state
    dialog: Optional[Dict[str, Any]] = None
    com_sent = False
    stuck: List[Dict[str, Any]] = []  # mismatched dialogs that refused to close (not baseline)
    title_rx = step.get("expected_title_regex")
    try:
        if mode == "com":
            if session is None:
                raise ValueError("--input-mode com requires a ComSession (--com-progid)")
            session.send(step["command"])
            com_sent = True
        elif mode == "wm_char":
            kb.post_text(main["hwnd"], step["command"])
            kb.post_key(main["hwnd"], VK_RETURN)
        else:
            kb.type_text(step["command"])
            kb.press_vk(VK_RETURN)
        deadline = time.time() + step["wait_ms"] / 1000.0
        time.sleep(min(step["wait_ms"] / 1000.0, 0.2))
        while True:
            dialog = detect_new_dialog(before + stuck, _process_windows(process_name),
                                       main["hwnd"])
            if dialog is not None and title_rx and not re.search(title_rx, dialog["title"] or "",
                                                                 re.I):
                # a late dialog from another step: close it, never record it under this key
                res.setdefault("ignored_titles", []).append(dialog["title"])
                close_new_windows(kb, process_name, {w["hwnd"] for w in before})
                if kb.is_visible(dialog["hwnd"]):  # still open: skip it in detection only; it
                    stuck = stuck + [dialog]  # stays OUT of `before` so the final close hits it
                dialog = None
            if dialog is not None or time.time() >= deadline:
                break
            com_err = session.early_error() if com_sent and session else None
            if com_err:
                res["error"] = com_err
                return res
            time.sleep(0.1)
        if dialog is None:
            res["error"] = ((session.early_error() if com_sent and session else None)
                            or "no new dialog window detected")
            return res
        w, h = int(dialog["rect"][2]), int(dialog["rect"][3])
        res.update({"title": dialog["title"], "class_name": dialog["class_name"], "size": [w, h]})
        merge_map(sizes_json, step["name"], [w, h])
        png = os.path.abspath(os.path.join(out_dir, _safe_name(step["name"]) + ".png"))
        probe.screenshot_window(dialog["hwnd"], w, h, png)
        res["png"] = png
        if map_json:
            merge_map(map_json, step["name"], png)
        res["ok"] = True
    except (OSError, ValueError) as e:
        res["error"] = str(e)
    finally:
        try:
            close_dialog(kb, step["close_keys"], dialog["hwnd"] if dialog else None, use_si,
                         process_name, {w["hwnd"] for w in before})
            if dialog is not None:
                res["closed"] = not kb.is_visible(dialog["hwnd"])
        except OSError as e:
            res.setdefault("close_error", str(e))
        if post_close_ms > 0:  # settle, then dismiss late child popups before the next step
            time.sleep(post_close_ms / 1000.0)
            try:
                close_new_windows(kb, process_name, {w["hwnd"] for w in before})
            except OSError as e:
                res.setdefault("close_error", str(e))
        if com_sent and session is not None:  # closing the modal unblocks SendCommand
            status = session.read_status()
            if status is None:
                res["com_status"] = "timeout"
            else:
                res["com_status"] = status[:300]
    return res


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Drive a live Windows reference app through commands; harvest every dialog's "
                    "[w, h] and PNG screenshot.")
    ap.add_argument("--process-name", required=True, metavar="NAME",
                    help="Executable of the reference app (e.g. acad.exe).")
    ap.add_argument("--commands-json", required=True, metavar="PATH",
                    help="JSON list of {name, command, wait_ms?, close_keys?} or plain strings.")
    ap.add_argument("--out-dir", required=True, metavar="DIR", help="Directory for <name>.png files.")
    ap.add_argument("--reference-sizes-json", required=True, metavar="PATH",
                    help="Reference-size map {name: [w, h]} to create/merge into.")
    ap.add_argument("--reference-map-json", metavar="PATH", default=None,
                    help="Write {name: abs_png_path} for visual_screenshot_parity_auditor --reference-map.")
    ap.add_argument("--output-json", metavar="PATH", default=None, help="Write the harvest summary.")
    ap.add_argument("--wait-ms", type=int, default=800, help="Default settle wait after a command.")
    ap.add_argument("--input-mode", choices=INPUT_MODES, default="auto",
                    help="Command delivery: auto (com if --com-progid else sendinput), sendinput, "
                         "com (COM SendCommand), wm_char (PostMessage WM_CHAR).")
    ap.add_argument("--com-progid", metavar="PROGID", default=None,
                    help="COM ProgID such as AutoCAD.Application for --input-mode com/auto.")
    ap.add_argument("--com-prefix", metavar="TEXT", default="",
                    help="Prefix prepended to each COM command; backslash escapes are decoded "
                         "(e.g. '\\x03\\x03' cancels any pending command first).")
    ap.add_argument("--post-close-ms", type=int, default=DEFAULT_POST_CLOSE_MS, metavar="MS",
                    help="Settle pause after closing a dialog, then late popups are closed again.")
    ap.add_argument("--dry-run", action="store_true",
                    help="Validate the plan and list process windows; send no input.")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.wait_ms < 0:
        print("error: --wait-ms must be >= 0", file=sys.stderr)
        return 2
    if not probe.IS_WINDOWS:
        print("error: reference-app-batch-harvester requires Windows (Win32 API)", file=sys.stderr)
        return 2
    if args.post_close_ms < 0:
        print("error: --post-close-ms must be >= 0", file=sys.stderr)
        return 2
    try:
        com_prefix = (args.com_prefix.encode("latin-1", "backslashreplace")
                      .decode("unicode_escape") if "\\" in args.com_prefix else args.com_prefix)
    except (UnicodeError, ValueError) as e:
        print(f"error: invalid --com-prefix: {e}", file=sys.stderr)
        return 2
    mode = resolve_mode(args.input_mode, args.com_progid)
    if mode == "com" and not args.com_progid:
        print("error: --input-mode com requires --com-progid", file=sys.stderr)
        return 2
    try:
        plan = load_plan(args.commands_json, args.wait_ms)
    except (OSError, ValueError) as e:
        print(f"error: cannot load --commands-json: {e}", file=sys.stderr)
        return 2

    wins = _process_windows(args.process_name)
    summary: Dict[str, Any] = {"total": len(plan), "harvested": 0, "failed": 0, "results": []}

    if args.dry_run:
        print(f"dry-run: {len(plan)} command(s) planned; {len(wins)} visible window(s) of "
              f"{args.process_name}")
        for w in wins:
            print(json.dumps(w, ensure_ascii=False))
        for s in plan:
            print(f"  plan: {s['name']} <- {s['command']!r} (wait {s['wait_ms']} ms)")
        print(f"input mode: {mode}")
        summary["dry_run"] = True
        summary["windows"] = wins
        summary["plan"] = plan
    else:
        if not wins:
            print(f"error: no visible window found for {args.process_name}", file=sys.stderr)
            return 1
        try:
            os.makedirs(args.out_dir, exist_ok=True)
            kb = Keyboard()
        except OSError as e:
            print(f"error: cannot initialise harvest: {e}", file=sys.stderr)
            return 1
        session = ComSession(args.com_progid, com_prefix) if mode == "com" else None
        try:
            if session is not None:
                session.start()
            for s in plan:
                r = harvest_one(kb, s, args.process_name, args.out_dir, args.reference_sizes_json,
                                args.reference_map_json, mode, args.com_progid, session,
                                args.post_close_ms)
                summary["results"].append(r)
                if r["ok"]:
                    summary["harvested"] += 1
                    print(f"harvested {r['name']} = {r['size']}")
                else:
                    summary["failed"] += 1
                    print(f"failed {r['name']}: {r.get('error', 'unknown')}", file=sys.stderr)
        except OSError as e:
            print(f"error: COM worker: {e}", file=sys.stderr)
            summary["failed"] += 1
        finally:
            if session is not None:
                session.close()

    rc = 0
    if args.output_json:
        try:
            write_json_atomic(args.output_json, summary)
        except OSError as e:
            print(f"error: cannot write --output-json: {e}", file=sys.stderr)
            rc = 1
    if not args.dry_run and summary["failed"]:
        rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
