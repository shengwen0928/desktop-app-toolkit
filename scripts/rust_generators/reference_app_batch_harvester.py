#!/usr/bin/env python3
"""Generic reference-app batch harvester: drive ANY live Windows desktop app through commands.

For every entry of `--commands-json` (`{name, command, wait_ms?, close_keys?}` or a bare string)
the harvester focuses the target app's main window, types the command + Enter with `SendInput`
(KEYEVENTF_UNICODE, so keyboard layout / IME never corrupts ASCII), waits, detects the newly
appeared dialog window, records its exact `[w, h]` into `--reference-sizes-json` (atomic merge)
and saves a PNG into `--out-dir` (plus an optional `--reference-map-json` for
`visual_screenshot_parity_auditor.py --reference-map`).  Escape closes each dialog afterwards.
Stdlib + Win32 ctypes only; reuses `os_window_probe`; exits 2 on non-Windows hosts.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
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


def _safe_name(name: str) -> str:
    return re.sub(r"[^\w.\-]+", "_", name, flags=re.UNICODE).strip("._") or "dialog"


def load_plan(path: str, default_wait: int) -> List[Dict[str, Any]]:
    """Normalise the commands JSON into [{name, command, wait_ms, close_keys}]."""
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
        plan.append({"name": name, "command": command, "wait_ms": int(wait),
                     "close_keys": [k.lower() for k in keys]})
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
        """Bring `hwnd` to the foreground; fall back to an Alt tap if Windows refuses."""
        h = self.wintypes.HWND(hwnd)
        if self.user32.IsIconic(h):
            self.user32.ShowWindow(h, 9)  # SW_RESTORE
        if self.user32.SetForegroundWindow(h):
            return True
        try:
            self.press_vk(0x12)  # Alt tap lifts the foreground lock
        except OSError:
            pass
        self.user32.BringWindowToTop(h)
        return bool(self.user32.SetForegroundWindow(h))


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


def close_dialog(kb: Keyboard, keys: List[str]) -> None:
    for k in keys:
        kb.press_vk(VK_RETURN if k == "enter" else VK_ESCAPE)
        time.sleep(0.05)
    time.sleep(CLOSE_WAIT_S)


def harvest_one(kb: Keyboard, step: Dict[str, Any], process_name: str, out_dir: str,
                sizes_json: str, map_json: Optional[str]) -> Dict[str, Any]:
    res: Dict[str, Any] = {"name": step["name"], "command": step["command"], "ok": False}
    before = _process_windows(process_name)
    main = pick_main_window(before)
    if main is None:
        res["error"] = "no visible window for process"
        return res
    kb.focus(main["hwnd"])
    time.sleep(0.15)
    kb.press_vk(VK_ESCAPE)
    kb.press_vk(VK_ESCAPE)
    time.sleep(0.2)
    before = _process_windows(process_name)  # baseline after reaching clean idle state
    dialog: Optional[Dict[str, Any]] = None
    try:
        kb.type_text(step["command"])
        kb.press_vk(VK_RETURN)
        deadline = time.time() + step["wait_ms"] / 1000.0
        time.sleep(min(step["wait_ms"] / 1000.0, 0.2))
        while True:
            dialog = detect_new_dialog(before, _process_windows(process_name), main["hwnd"])
            if dialog is not None or time.time() >= deadline:
                break
            time.sleep(0.1)
        if dialog is None:
            res["error"] = "no new dialog window detected"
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
            close_dialog(kb, step["close_keys"])
        except OSError as e:
            res.setdefault("close_error", str(e))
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
        for s in plan:
            r = harvest_one(kb, s, args.process_name, args.out_dir, args.reference_sizes_json,
                            args.reference_map_json)
            summary["results"].append(r)
            if r["ok"]:
                summary["harvested"] += 1
                print(f"harvested {r['name']} = {r['size']}")
            else:
                summary["failed"] += 1
                print(f"failed {r['name']}: {r.get('error', 'unknown')}", file=sys.stderr)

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
