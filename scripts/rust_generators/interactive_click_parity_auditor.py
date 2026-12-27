#!/usr/bin/env python3
"""Generic live interactive button-click & dialog-popup parity auditor.

Drives any desktop app that exposes a newline-delimited JSON-RPC control channel over loopback
TCP (request ``{"id", "method", "params"}``, reply ``{"ok", "result" | "error"}``).  For every
case in a spec file it triggers a dialog, waits for it to open, reads the live UI state and
accessibility tree, verifies size / labels / clipping, optionally clicks buttons, closes the
dialog and confirms it closed.  Python stdlib only.

Method names default to the AIWCAD-style protocol (``cmdline.input``, ``ui.inspect``,
``ui.elements``, ``ui.click``, ``ui.key``) and can be remapped with ``--*-method`` flags so
other apps (``command.run``, ``ui.state``, ``ui.a11y`` ...) work unchanged.

``--emit-default-spec-from-dialogs FILE`` scans a Rust dialog dispatcher for every registered
dialog id (string match arms) and writes a ready-to-run spec so no dialog is missed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BUTTON_ROLES = {"button", "pushbutton", "push_button", "toggle_button", "togglebutton"}
DEFAULT_CLOSE = "ui.dialog.close"


# --------------------------------------------------------------------------- client

class Channel:
    """Newline-delimited JSON-RPC client (same wire protocol as live_ui_capture.Channel)."""

    def __init__(self, host: str, port: int, token: Optional[str], timeout: float):
        self.token = token
        self.next_id = 1
        self.default_timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""

    def call(self, method: str, params: Optional[Dict[str, Any]] = None,
             timeout: Optional[float] = None) -> Dict[str, Any]:
        req_id = self.next_id
        req: Dict[str, Any] = {"id": req_id, "method": method, "params": params or {}}
        if self.token:
            req["token"] = self.token
        self.next_id += 1
        budget = self.default_timeout if timeout is None else timeout
        deadline = time.monotonic() + budget
        self.sock.sendall(json.dumps(req).encode("utf-8") + b"\n")
        while True:
            # Read until a full line is buffered, honouring the overall deadline.
            while b"\n" not in self.buf:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout(f"no reply to {method!r} (id {req_id}) within {budget:.2f}s")
                self.sock.settimeout(remaining)
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise ConnectionError("control channel closed")
                self.buf += chunk
            line, self.buf = self.buf.split(b"\n", 1)
            if not line.strip():
                continue
            reply = json.loads(line.decode("utf-8"))
            if not isinstance(reply, dict):
                raise ValueError(f"non-object JSON-RPC reply to id {req_id}: {reply!r}")
            # A reply without an id (some servers omit it) is accepted; a different id is a stale
            # reply from an earlier timed-out call, so discard it and keep reading.
            if reply.get("id") in (None, req_id):
                return reply

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- a11y helpers

def element_list(result: Any, _depth: int = 0) -> List[Dict[str, Any]]:
    """Element list from a bare list, {"elements": [...]} or a {"result": ...} wrapper."""
    if isinstance(result, list):
        return [e for e in result if isinstance(e, dict)]
    if isinstance(result, dict) and _depth < 4:
        for key in ("elements", "items", "nodes"):
            if isinstance(result.get(key), list):
                return [e for e in result[key] if isinstance(e, dict)]
        if "result" in result:
            return element_list(result["result"], _depth + 1)
    return []


def element_rect(el: Dict[str, Any]) -> Optional[Tuple[float, float, float, float]]:
    """(x, y, w, h) from a [x, y, w, h] list or {x, y, w, h} dict, else None."""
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


def element_key(el: Dict[str, Any]) -> Any:
    for k in ("id", "element_id", "node_id", "automation_id"):
        if el.get(k) not in (None, ""):
            return str(el[k])
    return (str(el.get("role", "")), str(el.get("label", el.get("name", ""))), element_rect(el))


def is_visible(el: Dict[str, Any]) -> bool:
    v = el.get("visible", True)
    if isinstance(v, str):
        return v.strip().casefold() not in ("false", "0", "no", "hidden")
    return v is True or (v is not False and v != 0)


def label_of(el: Dict[str, Any]) -> str:
    return str(el.get("label", el.get("name", "")) or "").strip()


def is_button(el: Dict[str, Any]) -> bool:
    return str(el.get("role", "")).casefold().replace(" ", "_") in BUTTON_ROLES


def union_box(els: List[Dict[str, Any]]) -> Optional[List[float]]:
    box: Optional[List[float]] = None
    for el in els:
        r = element_rect(el)
        if r is None:
            continue
        x, y, w, h = r
        box = ([x, y, x + w, y + h] if box is None else
               [min(box[0], x), min(box[1], y), max(box[2], x + w), max(box[3], y + h)])
    return box


FRAME_ROLES = {"dialog", "window", "pane"}
CLOSE_LABELS = ("close", "cancel", "ok", "關閉", "取消", "確定", "×", "✕")


def raw_rect(el: Dict[str, Any]) -> Optional[Tuple[float, float, float, float]]:
    """Like element_rect but keeps zero/negative sizes so degenerate rects can be reported."""
    for key in ("rect", "bounds", "bbox"):
        r = el.get(key)
        try:
            if isinstance(r, (list, tuple)) and len(r) >= 4:
                return tuple(float(v) for v in r[:4])  # type: ignore[return-value]
            if isinstance(r, dict):
                return tuple(float(r[k]) for k in ("x", "y", "w", "h"))  # type: ignore[return-value]
        except (KeyError, TypeError, ValueError):
            continue
    return None


def pick_frame(visible: List[Dict[str, Any]], box: Optional[List[float]]) -> Tuple[Optional[Tuple[float, float, float, float]], str]:
    """Explicit dialog/window/pane container covering >= 80% of the union, else the union box."""
    if not box:
        return None, "none"
    union_area = max(1e-9, (box[2] - box[0]) * (box[3] - box[1]))
    best, best_area = None, 0.0
    for e in visible:
        if str(e.get("role", "")).casefold() not in FRAME_ROLES:
            continue
        r = element_rect(e)
        if r and r[2] * r[3] >= 0.8 * union_area and r[2] * r[3] > best_area:
            best, best_area = r, r[2] * r[3]
    if best:
        return best, "container"
    return (box[0], box[1], box[2] - box[0], box[3] - box[1]), "union"


def analyse_popup(new_els: List[Dict[str, Any]],
                  viewport: Optional[Tuple[float, float]] = None) -> Dict[str, Any]:
    """Size, button count, unlabeled buttons and clipped widgets of the newly appeared elements.

    Clipping never compares against the largest child: it is checked against the viewport edges,
    degenerate (zero-size) rects and, only for an explicit container, that container's bounds."""
    visible = [e for e in new_els if is_visible(e)]
    box = union_box(visible)
    buttons = [e for e in visible if is_button(e)]
    unlabeled = [element_key(e) for e in buttons if not label_of(e)]
    unlabeled = [k if isinstance(k, str) else list(k) for k in unlabeled]
    frame, frame_kind = pick_frame(visible, box)
    if frame_kind == "container" and frame and frame[0] == 0 and frame[1] == 0:
        # A frame anchored at the origin is a separate OS viewport (its own coordinate space): the
        # main window's size, which earlier chrome cases may have shrunk, is not its bound; the
        # container check below still catches anything outside the dialog's own frame.
        viewport = None
    clipped: List[Dict[str, Any]] = []
    for e in visible:
        r = raw_rect(e)
        if r is None:
            continue
        x, y, w, h = r
        why = None
        if w <= 0 or h <= 0:
            why = "degenerate"
        elif x < -2 or y < -2:
            why = "outside-viewport"
        elif viewport and (x + w > viewport[0] + 2 or y + h > viewport[1] + 2):
            why = "outside-viewport"
        elif frame_kind == "container" and frame and (
                x < frame[0] - 1 or y < frame[1] - 1
                or x + w > frame[0] + frame[2] + 1 or y + h > frame[1] + frame[3] + 1):
            why = "outside-frame"
        if why:
            clipped.append({"label": label_of(e), "role": e.get("role"), "rect": [x, y, w, h], "why": why})
    return {
        "element_count": len(visible),
        "button_count": len(buttons),
        "buttons": [label_of(e) for e in buttons],
        "unlabeled_buttons": unlabeled,
        "clipped_widgets": clipped,
        "bounds": box,
        "size": [round(box[2] - box[0]), round(box[3] - box[1])] if box else None,
        "frame_size": [round(frame[2]), round(frame[3])] if frame else None,
        "frame_kind": frame_kind,
    }


def state_dialog(reply: Dict[str, Any]) -> str:
    """Open dialog id reported by ui.inspect (`result.ui.dialog` or `result.dialog`), else ''."""
    res = reply.get("result") if isinstance(reply, dict) else None
    if not isinstance(res, dict):
        return ""
    ui = res.get("ui")
    v = ui.get("dialog") if isinstance(ui, dict) and "dialog" in ui else res.get("dialog")
    return str(v) if v not in (None, "", False) else ""


def state_viewport(reply: Dict[str, Any]) -> Optional[Tuple[float, float]]:
    res = reply.get("result") if isinstance(reply, dict) else None
    w = res.get("window") if isinstance(res, dict) else None
    try:
        if isinstance(w, (list, tuple)) and len(w) >= 2 and float(w[0]) > 0 and float(w[1]) > 0:
            return float(w[0]), float(w[1])
    except (TypeError, ValueError):
        pass
    return None


# --------------------------------------------------------------------------- audit

class Auditor:
    def __init__(self, ch: Channel, args: argparse.Namespace):
        self.ch = ch
        self.args = args
        self.timeout = max(0.05, args.timeout_ms / 1000.0)
        self._used_shot_stems: set = set()

    def rpc(self, method: str, params: Optional[Dict[str, Any]] = None,
            timeout: Optional[float] = None) -> Dict[str, Any]:
        try:
            return self.ch.call(method, params or {}, timeout=self.timeout if timeout is None else timeout)
        except (OSError, ValueError) as e:
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    def elements(self) -> Optional[List[Dict[str, Any]]]:
        reply = self.rpc(self.args.a11y_method)
        if not reply.get("ok"):
            return None
        return element_list(reply.get("result"))

    # ---- Wave 280: per-dialog screenshot capture
    def shot_path(self, name: Any) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(name)) or "dialog"
        stem, n = safe, 2
        while stem.lower() in self._used_shot_stems:
            stem = f"{safe}_{n}"
            n += 1
        self._used_shot_stems.add(stem.lower())
        return Path(self.args.screenshot_out_dir) / f"{stem}.png"

    def capture_main(self, out_png: Path) -> bool:
        """Capture the main viewport through the screenshot RPC (file write or base64 payload)."""
        reply = self.rpc(self.args.screenshot_method, {"path": str(out_png)}, timeout=max(self.timeout, 5.0))
        if not reply.get("ok"):
            return False
        if out_png.is_file() and out_png.stat().st_size > 0:
            return True
        res = reply.get("result")
        if isinstance(res, dict):
            for key in ("image_base64", "png_base64", "data"):
                b64 = res.get(key)
                if isinstance(b64, str) and b64:
                    try:
                        raw = base64.b64decode(b64.split(",", 1)[-1])
                    except (ValueError, TypeError):
                        continue
                    if raw:
                        out_png.write_bytes(raw)
                        return True
        return False

    def capture_native(self, out_png: Path, title: Optional[str], poll: float = 0.5) -> bool:
        """Capture a Win32 window of the target process via the sibling os_window_probe module."""
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            try:
                from os_window_probe import capture_window_png  # type: ignore
            finally:
                sys.path.pop(0)
        except Exception:  # noqa: BLE001 - optional, non-Windows or module missing
            return False
        pid = getattr(self, "pid", None)
        rx = re.escape(title) if title and pid is None else None
        if pid is None and rx is None:
            return False
        base = getattr(self, "base_hwnds", None) or set()
        # Wave 286: poll briefly (<= 0.5s) while the OS child window is still spawning.
        deadline = time.time() + (poll if pid is not None else 0.0)
        while True:
            if capture_window_png(str(out_png), pid=pid, title_regex=rx,
                                  exclude_hwnds=base, prefer_smallest=True) is not None:
                return True
            if time.time() >= deadline:
                return False
            time.sleep(0.1)

    def snapshot_hwnds(self) -> set:
        """Wave 286: visible HWNDs of the target PID right now (empty if unavailable)."""
        pid = getattr(self, "pid", None)
        if pid is None:
            return set()
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            try:
                from os_window_probe import enumerate_windows  # type: ignore
            finally:
                sys.path.pop(0)
            return {w["hwnd"] for w in enumerate_windows() if w["pid"] == pid}
        except Exception:  # noqa: BLE001
            return set()

    def capture(self, rec: Dict[str, Any], case: Dict[str, Any], native: bool) -> None:
        """Capture a screenshot of the open dialog and record it on `rec` (never raises)."""
        if not self.args.screenshot_out_dir:
            return
        try:
            out = self.shot_path(case.get("name"))
            out.parent.mkdir(parents=True, exist_ok=True)
            ok = False
            # Wave 289: a NEW visible child Win32 window of the launched PID wins over the main viewport.
            if (not native and self.args.screenshot_native_win32 and getattr(self, "pid", None) is not None
                    and getattr(self, "base_hwnds", None)):
                ok = self.capture_native(out, rec.get("dialog"), poll=0.0)
            if not ok and not native:
                ok = self.capture_main(out)
            if not ok and (native or self.args.screenshot_native_win32):
                ok = self.capture_native(out, rec.get("dialog"))
            if ok and out.is_file():
                rec["screenshot_path"] = str(out)
                bounds = rec.get("bounds")
                rec["_dialog_rect"] = ([round(bounds[0]), round(bounds[1]),
                                        round(bounds[2] - bounds[0]), round(bounds[3] - bounds[1])]
                                       if isinstance(bounds, (list, tuple)) and len(bounds) == 4 else None)
        except Exception as e:  # noqa: BLE001
            rec["screenshot_error"] = f"{type(e).__name__}: {e}"

    def dismiss_startup(self, label: str) -> bool:
        """Click the first visible button containing `label`, then let the UI repaint."""
        fails: List[str] = []
        els = self.elements() or []
        hit = [e for e in els if is_visible(e) and is_button(e)]
        res = self.click(label, hit, fails)
        time.sleep(0.5)
        return bool(res.get("ok"))

    def trigger(self, case: Dict[str, Any]) -> Dict[str, Any]:
        cmd = str(case["trigger_command"])
        method = case.get("trigger_method") or self.args.trigger_method
        if cmd.startswith("ui.") and not case.get("trigger_method"):
            # ui.* ids are UI-only commands (UI_COMMANDS); only ui.menu.invoke dispatches them.
            return self.rpc(self.args.ui_command_method, {"command": cmd})
        if method == "cmdline.input":
            params: Dict[str, Any] = {"text": self.args.trigger_prefix + cmd}
        else:
            params = {"command": cmd, "params": case.get("trigger_params", {})}
        return self.rpc(method, params)

    def close(self, case: Dict[str, Any], baseline: Optional[set] = None) -> Tuple[bool, str]:
        """Close via close command, Escape, then a visible Close/Cancel/OK button; verify each step."""
        close_cmd = case.get("close_command", DEFAULT_CLOSE)
        errors: List[str] = []
        short = min(self.timeout, 1.0)
        for method, params in ((close_cmd, {}),
                               (self.args.key_method, {"key": "escape"}),
                               ("cmdline.key", {"key": "escape"})):
            reply = self.rpc(method, params)
            ok = bool(reply.get("ok"))
            if not ok:
                errors.append(f"{method}: {reply.get('error')}")
            if baseline is None:
                if ok:
                    return True, method
            elif self.wait_for(baseline, False, short if ok else 0.15)[1]:
                return True, method
            elif ok:
                errors.append(f"{method}: dialog still open")
        if baseline is not None:
            new, _ = self.wait_for(baseline, False, 0.1)
            cands = [e for e in new if is_button(e) and element_rect(e)]
            for needle in CLOSE_LABELS:
                for e in cands:
                    if needle in label_of(e).casefold():
                        x, y, w, h = element_rect(e)  # type: ignore[misc]
                        self.rpc(self.args.click_method, {"x": x + w / 2, "y": y + h / 2, "button": "left"})
                        if self.wait_for(baseline, False, short)[1]:
                            return True, f"click:{label_of(e)}"
                        errors.append(f"click:{label_of(e)}: dialog still open")
        return False, "; ".join(errors)

    def wait_for(self, baseline: set, want_open: bool,
                 timeout: Optional[float] = None) -> Tuple[List[Dict[str, Any]], bool]:
        """Poll until new elements appear (want_open) or vanish (not want_open)."""
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        new: List[Dict[str, Any]] = []
        while True:
            els = self.elements()
            if els is not None:
                new = [e for e in els if element_key(e) not in baseline and is_visible(e)]
                if bool(new) == want_open:
                    return new, True
            if time.time() >= deadline:
                return new, False
            time.sleep(0.1)

    def run_case(self, case: Dict[str, Any]) -> Dict[str, Any]:
        rec: Dict[str, Any] = {"name": case.get("name"), "trigger_command": case.get("trigger_command"),
                               "ok": False, "failures": []}
        fails: List[str] = rec["failures"]
        t0 = time.time()
        if case.get("skip_reason"):
            rec.update({"skipped": True, "ok": True, "skip_reason": case["skip_reason"]})
            return rec
        try:
            # Wave 284: clean-slate reset so a leftover dialog/command prompt from the
            # previous case cannot poison this one. Errors are ignored (method may be absent).
            for method, params in ((case.get("close_command", DEFAULT_CLOSE), {}),
                                   ("cmdline.key", {"key": "escape"})):
                try:
                    self.rpc(method, params)
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(0.1)
            base_els = self.elements()
            if base_els is None:
                fails.append("a11y query failed before trigger")
                return rec
            if not case.get("trigger_command"):
                # Wave 287: standalone multi-step workflow (no dialog trigger).
                self.base_hwnds = self.snapshot_hwnds()
                self.run_steps(case, rec, fails)
                return rec
            baseline = {element_key(e) for e in base_els}
            base_state = self.rpc(self.args.state_method)
            base_dialog = state_dialog(base_state)
            self.base_hwnds = self.snapshot_hwnds()
            reply = self.trigger(case)
            if not reply.get("ok"):
                fails.append(f"trigger failed: {reply.get('error')}")
                return rec
            res = reply.get("result")
            if isinstance(res, dict) and res.get("error"):
                fails.append(f"trigger returned error: {res['error']}")
                return rec
            new, opened = self.wait_for(baseline, True)
            rec["opened"] = opened
            state = self.rpc(self.args.state_method)
            rec["state_ok"] = bool(state.get("ok"))
            if not opened:
                dlg = state_dialog(state)
                if dlg and dlg != base_dialog:
                    # Separate native OS viewport: invisible to the main viewport's ui.elements.
                    rec["opened"] = True
                    rec["opened_as_native_viewport"] = True
                    rec["dialog"] = dlg
                    self.capture(rec, case, native=True)
                    closed_ok, how = self.close(case)
                    rec["close_via"] = how
                    deadline = time.time() + self.timeout
                    while state_dialog(self.rpc(self.args.state_method)) and time.time() < deadline:
                        time.sleep(0.1)
                    rec["closed"] = not state_dialog(self.rpc(self.args.state_method))
                    if not rec["closed"]:
                        fails.append("native-viewport dialog did not close")
                    return rec
                fails.append("dialog did not open within timeout")
                return rec
            info = analyse_popup(new, state_viewport(state))
            rec.update(info)
            self.capture(rec, case, native=False)
            exp = case.get("expected_size")
            if isinstance(exp, (list, tuple)) and len(exp) == 2:
                actual = info.get("frame_size") or info.get("size")
                rec["expected_size"] = [int(exp[0]), int(exp[1])]
                if actual is None:
                    fails.append("no bounds to compare with expected_size")
                else:
                    delta = [actual[0] - int(exp[0]), actual[1] - int(exp[1])]
                    rec["size_delta_px"] = delta
                    if max(abs(delta[0]), abs(delta[1])) > self.args.size_tol_px:
                        fails.append(f"size mismatch: actual={actual} expected={list(exp)}")
            if info["clipped_widgets"]:
                fails.append(f"{len(info['clipped_widgets'])} overflow/clipped widget(s)")
            if info["unlabeled_buttons"]:
                fails.append(f"{len(info['unlabeled_buttons'])} unlabeled button(s)")
            rec["clicks"] = []
            for wanted in case.get("click_buttons") or []:
                rec["clicks"].append(self.click(str(wanted), new, fails))
            if getattr(self.args, "auto_probe_tabs", False):
                self.probe_tabs(new, case, rec, fails, baseline)
            if case.get("steps"):
                self.run_steps(case, rec, fails)
            closed_ok, how = self.close(case, baseline)
            rec["close_via"] = how
            if not closed_ok:
                fails.append(f"close failed: {how}")
            _, still_open = self.wait_for(baseline, False)
            rec["closed"] = still_open
            if not still_open:
                fails.append("dialog did not close cleanly")
        except Exception as e:  # noqa: BLE001 - record and continue with the next case
            fails.append(f"{type(e).__name__}: {e}")
        finally:
            rec["elapsed_sec"] = round(time.time() - t0, 3)
            rec["ok"] = not fails
        return rec

    # ---- Wave 287: multi-step workflows, tab probing, window chrome
    def extra_shot(self, rec: Dict[str, Any], name: str, rect: Optional[List[int]] = None) -> None:
        """Capture a named extra screenshot and queue it for the capture manifest."""
        if not self.args.screenshot_out_dir:
            return
        sub: Dict[str, Any] = {}
        self.capture(sub, {"name": name}, native=False)
        if sub.get("screenshot_path"):
            rec.setdefault("extra_shots", []).append(
                {"name": name, "path": sub["screenshot_path"], "dialog_rect": rect})
        elif sub.get("screenshot_error"):
            rec.setdefault("screenshot_errors", []).append(sub["screenshot_error"])

    def check_popup(self, new: List[Dict[str, Any]], tag: str, fails: List[str]) -> Dict[str, Any]:
        info = analyse_popup(new, state_viewport(self.rpc(self.args.state_method)))
        if info["clipped_widgets"]:
            fails.append(f"{tag}: {len(info['clipped_widgets'])} overflow/clipped widget(s)")
        if info["unlabeled_buttons"]:
            fails.append(f"{tag}: {len(info['unlabeled_buttons'])} unlabeled button(s)")
        return info

    def probe_tabs(self, new: List[Dict[str, Any]], case: Dict[str, Any],
                   rec: Dict[str, Any], fails: List[str],
                   baseline: Optional[set] = None) -> None:
        """Click every visible role=="tab" element in turn and check each tab's content."""
        tabs = [(label_of(e), element_rect(e)) for e in new
                if str(e.get("role", "")).casefold() == "tab" and is_visible(e) and element_rect(e)]
        rec["tabs"] = []
        for label, r in tabs:
            x, y, w, h = r  # type: ignore[misc]
            reply = self.rpc(self.args.click_method, {"x": x + w / 2, "y": y + h / 2, "button": "left"})
            entry: Dict[str, Any] = {"tab": label, "ok": bool(reply.get("ok"))}
            rec["tabs"].append(entry)
            if not entry["ok"]:
                fails.append(f"tab {label!r} click failed: {reply.get('error')}")
                continue
            time.sleep(0.2)
            els = self.elements() or []
            cur = [e for e in els if is_visible(e)]
            dlg = rec.get("_dialog_rect")
            bnd = rec.get("bounds")
            native_dlg = bool(case.get("native_dialog") or rec.get("opened_as_native_viewport")
                              or (rec.get("frame_kind") == "container" and isinstance(bnd, (list, tuple))
                                  and len(bnd) == 4 and bnd[0] <= 1 and bnd[1] <= 1))
            if native_dlg and isinstance(dlg, (list, tuple)) and len(dlg) == 4:
                # Native dialog: its content lives in its own OS window, so bound it by the dialog's
                # own outer rect, never by the main viewport.
                viewport = (float(dlg[2]), float(dlg[3]))
                # Wave 294: the main window's own elements (present before the dialog opened) are in
                # a different coordinate space and must not be judged against the dialog's rect.
                if baseline:
                    cur = [e for e in cur if element_key(e) not in baseline]
                # ...and a late main-window toast/notification (origin wholly outside the dialog's own
                # rect) is not dialog content either.
                cur = [e for e in cur if not (element_rect(e) and
                                              (element_rect(e)[0] >= viewport[0] or element_rect(e)[1] >= viewport[1]))]
            else:
                viewport = state_viewport(self.rpc(self.args.state_method))
            info = analyse_popup(cur, viewport)
            entry["clipped_widgets"] = len(info["clipped_widgets"])
            if info["clipped_widgets"]:
                entry["clipped_detail"] = [str(c)[:160] for c in info["clipped_widgets"][:5]]
            entry["unlabeled_buttons"] = len(info["unlabeled_buttons"])
            if info["clipped_widgets"]:
                fails.append(f"tab {label!r}: {len(info['clipped_widgets'])} overflow/clipped widget(s)")
            if info["unlabeled_buttons"]:
                fails.append(f"tab {label!r}: {len(info['unlabeled_buttons'])} unlabeled button(s)")
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", label) or "tab"
            self.extra_shot(rec, f"{case.get('name')}__tab_{safe}", rec.get("_dialog_rect"))

    def probe_all_tabs(self, st: Dict[str, Any], entry: Dict[str, Any], rec: Dict[str, Any],
                       fails: List[str], tag: str) -> None:
        """Wave 290: discover visible role=="tab" controls on the current window, click each in turn,
        check every tab for unlabeled buttons / viewport-clipped widgets and capture
        <prefix>_<safe_tab>.png (queued for the capture manifest)."""
        prefix = str(st.get("screenshot_prefix") or f"{rec.get('name') or 'tabs'}__tab")
        max_tabs = max(1, int(st.get("max_tabs", 20)))
        els = [e for e in (self.elements() or []) if is_visible(e)]
        tabs = [(label_of(e), element_rect(e)) for e in els
                if str(e.get("role", "")).casefold() == "tab" and element_rect(e)][:max_tabs]
        tab_log: List[Dict[str, Any]] = []
        entry["tabs"] = tab_log
        if not tabs:
            entry["ok"] = False
            fails.append(f"{tag}: no visible role=tab controls found")
            return
        seen: set = set()
        for label, r in tabs:
            x, y, w, h = r  # type: ignore[misc]
            item: Dict[str, Any] = {"tab": label, "ok": True}
            tab_log.append(item)
            reply = self.rpc(self.args.click_method, {"x": x + w / 2, "y": y + h / 2, "button": "left"})
            if not reply.get("ok"):
                item["ok"] = False
                fails.append(f"{tag}: tab {label!r} click failed: {reply.get('error')}")
                continue
            time.sleep(st.get("wait_ms", 250) / 1000.0)
            cur = [e for e in (self.elements() or []) if is_visible(e)]
            # A dialog frame anchored at the origin is a separate OS viewport: audit only the
            # elements inside it (main-window elements share its coordinate space in the tree).
            origin_frames = [element_rect(e) for e in cur
                             if str(e.get("role", "")).casefold() in FRAME_ROLES
                             and element_rect(e) and element_rect(e)[:2] == (0.0, 0.0)]
            if origin_frames:
                fw, fh = max(origin_frames, key=lambda f: f[2] * f[3])[2:]
                cur = [e for e in cur if (element_rect(e) is not None
                                          and element_rect(e)[0] + element_rect(e)[2] <= fw + 1
                                          and element_rect(e)[1] + element_rect(e)[3] <= fh + 1)]
            info = analyse_popup(cur, state_viewport(self.rpc(self.args.state_method)))
            item["clipped_widgets"] = len(info["clipped_widgets"])
            item["unlabeled_buttons"] = len(info["unlabeled_buttons"])
            if info["clipped_widgets"]:
                fails.append(f"{tag}: tab {label!r}: {len(info['clipped_widgets'])} overflow/clipped widget(s)")
            if info["unlabeled_buttons"]:
                fails.append(f"{tag}: tab {label!r}: {len(info['unlabeled_buttons'])} unlabeled button(s)")
            safe = re.sub(r"[^A-Za-z0-9_.-]", "_", label) or "tab"
            base, n = f"{prefix}_{safe}", 2
            while base in seen:
                base, n = f"{prefix}_{safe}_{n}", n + 1
            seen.add(base)
            self.extra_shot(rec, base)
        entry["ok"] = all(t["ok"] for t in tab_log) and not any(
            t.get("clipped_widgets") or t.get("unlabeled_buttons") for t in tab_log)

    def dismiss_popup(self, before: set) -> None:
        self.rpc(self.args.key_method, {"key": "escape"})
        self.wait_for(before, False, 0.5)

    def run_steps(self, case: Dict[str, Any], rec: Dict[str, Any], fails: List[str]) -> None:
        steps = case.get("steps") or []
        log: List[Dict[str, Any]] = rec.setdefault("steps", [])
        for i, st in enumerate(steps):
            action = str(st.get("action", "")).casefold()
            entry: Dict[str, Any] = {"index": i, "action": action, "ok": True}
            log.append(entry)
            tag = f"step {i} ({action})"
            name = str(st.get("screenshot_name") or f"{case.get('name')}__step{i}")
            try:
                if action == "rpc":
                    reply = self.rpc(str(st.get("method", "")), st.get("params") or {})
                    entry["ok"] = bool(reply.get("ok"))
                    if not entry["ok"]:
                        fails.append(f"{tag} {st.get('method')} failed: {reply.get('error')}")
                elif action == "key":
                    key = str(st.get("key", ""))
                    reply = self.rpc(self.args.key_method, {"key": key})
                    if not reply.get("ok"):
                        reply = self.rpc("cmdline.key", {"key": key})
                    entry["ok"] = bool(reply.get("ok"))
                    if not entry["ok"]:
                        fails.append(f"{tag} {key!r} failed: {reply.get('error')}")
                    time.sleep(st.get("wait_ms", 150) / 1000.0)
                elif action == "click":
                    els = self.elements() or []
                    before = {element_key(e) for e in els}
                    sub: List[str] = []
                    res = self.click(str(st.get("label", "")), [e for e in els if is_visible(e)], sub)
                    fails.extend(f"{tag}: {m}" for m in sub)
                    entry["ok"] = bool(res.get("ok"))
                    time.sleep(st.get("wait_ms", 200) / 1000.0)
                    self.after_action(st, before, entry, rec, fails, tag, name)
                elif action == "probe_all_tabs":
                    self.probe_all_tabs(st, entry, rec, fails, tag)
                elif action == "win32_chrome":
                    self.chrome_step(st, entry, rec, fails, tag, name)
                elif action == "crash_relaunch":
                    self.crash_relaunch_step(st, entry, rec, fails, tag, name)
                else:
                    entry["ok"] = False
                    fails.append(f"{tag}: unknown action {st.get('action')!r}")
            except Exception as e:  # noqa: BLE001
                entry["ok"] = False
                fails.append(f"{tag}: {type(e).__name__}: {e}")

    def after_action(self, st: Dict[str, Any], before: set, entry: Dict[str, Any],
                     rec: Dict[str, Any], fails: List[str], tag: str, name: str) -> None:
        expect = st.get("expect_popup")
        new, opened = self.wait_for(before, True, self.timeout if expect else 0.3)
        entry["popup"] = opened
        if expect is True and not opened:
            fails.append(f"{tag}: expected popup did not appear")
        elif expect is False and opened:
            fails.append(f"{tag}: unexpected popup appeared")
        if opened:
            info = self.check_popup(new, tag, fails)
            entry["buttons"] = info["buttons"]
            self.extra_shot(rec, name, [round(info["bounds"][0]), round(info["bounds"][1]),
                                        round(info["bounds"][2] - info["bounds"][0]),
                                        round(info["bounds"][3] - info["bounds"][1])]
                            if info.get("bounds") else None)
            if st.get("dismiss", True):
                self.dismiss_popup(before)

    def crash_relaunch_step(self, st: Dict[str, Any], entry: Dict[str, Any], rec: Dict[str, Any],
                            fails: List[str], tag: str, name: str) -> None:
        """Wave 291: simulate an unexpected shutdown (hard kill, no graceful quit), relaunch the app
        with the same --launch-cmd on a fresh port and audit/capture the crash-recovery popup."""
        proc = getattr(self, "proc", None)
        if proc is None or not getattr(self.args, "launch_cmd", None):
            entry["ok"] = False
            fails.append(f"{tag}: needs --launch-cmd (cannot crash/relaunch an external app)")
            return
        try:
            self.ch.close()
        except Exception:  # noqa: BLE001
            pass
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10.0)
        entry["killed_pid"] = proc.pid
        time.sleep(0.5)
        port = free_loopback_port()
        try:
            new_proc = launch_app(self.args, port)
        except (OSError, ValueError) as e:
            entry["ok"] = False
            fails.append(f"{tag}: relaunch failed: {e}")
            self.proc = None
            return
        self.proc = new_proc
        self.pid = new_proc.pid
        new_ch = None
        try:
            new_ch = wait_for_channel(self.args, port, new_proc)
            self.ch = new_ch
            if self.args.wait_ready_min_elements > 0:
                wait_ready(self, self.args.wait_ready_min_elements, self.args.startup_timeout_sec, new_proc)
        except RuntimeError as e:
            # Relaunch failed: never leave a live orphan or a stale closed channel paired with it.
            try:
                shutdown_launched(new_proc, new_ch, self.args.quit_method)
            except Exception:  # noqa: BLE001
                pass
            if new_ch is not None:
                try:
                    new_ch.close()
                except Exception:  # noqa: BLE001
                    pass
            self.proc = None
            self.pid = None
            entry["ok"] = False
            fails.append(f"{tag}: relaunched app not ready: {e}")
            return
        entry["relaunch_pid"] = new_proc.pid
        entry["relaunch_port"] = port
        # Baseline of Win32 windows is empty-of-popups only by exclusion of the main frame, so take
        # it from the current set minus nothing: the recovery popup is judged by a11y + child HWNDs.
        time.sleep(max(0, int(st.get("wait_ms", 2500))) / 1000.0)
        # The main window (largest visible window of the relaunched PID) is never a recovery popup.
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            try:
                from os_window_probe import enumerate_windows  # type: ignore
            finally:
                sys.path.pop(0)
            mine = [w for w in enumerate_windows() if w["pid"] == new_proc.pid]
            main_w = max(mine, key=lambda w: w["rect"][2] * w["rect"][3], default=None)
            self.base_hwnds = {main_w["hwnd"]} if main_w else set()
        except Exception:  # noqa: BLE001
            self.base_hwnds = set()
        els = [e for e in (self.elements() or []) if is_visible(e)]
        buttons = [e for e in els if is_button(e)]
        expect = st.get("expect_popup")
        native_hwnds = self.snapshot_hwnds() - self.base_hwnds
        needles = [str(n).casefold() for n in (st.get("popup_labels") or
                                               ["recover", "discard", "later", "recovery"])]
        # Exclude the top titlebar band (y < 36): main window chrome (Maximize/Restore) is not a modal.
        body_buttons = [b for b in buttons
                        if (element_rect(b) is None or element_rect(b)[1] >= 36)]
        popup = any(n in label_of(b).casefold() for b in body_buttons for n in needles)
        entry["popup"] = popup
        entry["native_windows"] = len(native_hwnds)
        if popup:
            info = self.check_popup(els, tag, fails)
            entry["buttons"] = info["buttons"]
            rect = ([round(info["bounds"][0]), round(info["bounds"][1]),
                     round(info["bounds"][2] - info["bounds"][0]),
                     round(info["bounds"][3] - info["bounds"][1])] if info.get("bounds") else None)
            self.extra_shot(rec, name, rect)
        else:
            # Native Win32 child window case: capture whichever extra window the app opened.
            sub: Dict[str, Any] = {}
            self.capture(sub, {"name": name}, native=True)
            if sub.get("screenshot_path"):
                popup = True
                entry["popup"] = True
                entry["native_popup"] = True
                rec.setdefault("extra_shots", []).append(
                    {"name": name, "path": sub["screenshot_path"], "dialog_rect": None})
        if expect is True and not popup:
            fails.append(f"{tag}: expected recovery popup did not appear after relaunch")
        elif expect is False and popup:
            fails.append(f"{tag}: unexpected recovery popup appeared after relaunch")

    def chrome_step(self, st: Dict[str, Any], entry: Dict[str, Any], rec: Dict[str, Any],
                    fails: List[str], tag: str, name: str) -> None:
        pid = getattr(self, "pid", None)
        op = str(st.get("op", "")).casefold()
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            try:
                from os_window_probe import window_chrome_action  # type: ignore
            finally:
                sys.path.pop(0)
        except Exception as e:  # noqa: BLE001
            entry["ok"] = False
            fails.append(f"{tag}: os_window_probe unavailable: {e}")
            return
        if pid is None:
            entry["ok"] = False
            fails.append(f"{tag}: needs --launch-cmd (target pid unknown)")
            return
        els = self.elements() or []
        before = {element_key(e) for e in els}
        res = window_chrome_action(pid, op, st.get("hwnd"))
        entry["chrome"] = res
        # Wave 289: `close` may legitimately leave the window alive (unsaved-changes popup), so only a
        # real error fails here; non-close ops are verified through `effective` below.
        if res.get("error"):
            entry["ok"] = False
            fails.append(f"{tag}: {res.get('error')}")
            return
        if op != "close":
            if not res.get("effective"):
                entry["ok"] = False
                fails.append(f"{tag}: window did not reach state for {op!r}: {res.get('after')}")
            return
        time.sleep(st.get("wait_ms", 300) / 1000.0)
        expect = st.get("expect_popup")
        new, opened = self.wait_for(before, True, self.timeout if expect else 0.3)
        entry["popup"] = opened
        if expect is True and not opened:
            fails.append(f"{tag}: expected close-confirmation popup did not appear")
        elif expect is False and not opened and not (res.get("after") or {}).get("exists") is False:
            fails.append(f"{tag}: close neither exited nor opened a popup")
        if opened:
            info = self.check_popup(new, tag, fails)
            entry["buttons"] = info["buttons"]
            self.extra_shot(rec, name)
            if st.get("dismiss", True):
                self.dismiss_popup(before)

    def click(self, wanted: str, new: List[Dict[str, Any]], fails: List[str]) -> Dict[str, Any]:
        needle = wanted.casefold()
        for e in new:
            r = element_rect(e)
            if r and is_visible(e) and needle in label_of(e).casefold():
                x, y, w, h = r
                reply = self.rpc(self.args.click_method, {"x": x + w / 2, "y": y + h / 2,
                                                          "button": "left"})
                ok = bool(reply.get("ok"))
                if not ok:
                    fails.append(f"click {wanted!r} failed: {reply.get('error')}")
                return {"button": wanted, "ok": ok}
        fails.append(f"button {wanted!r} not found")
        return {"button": wanted, "ok": False}


# --------------------------------------------------------------------------- spec generation

_STR = r'"(?:[^"\\\n]|\\.)*"'
_CONST = r'(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Z][A-Z0-9_]*'
_ALT = rf'(?:{_STR}|{_CONST})'
# One match arm head: optional leading `|`, one or more string/const alternatives joined by `|`,
# optional `if` guard, then `=>`.  Not anchored to line start, so inline arms are found too.
ARM_RE = re.compile(
    rf'(?<![\w"\\:])(?:\|\s*)?({_ALT}(?:\s*\|\s*{_ALT})*)\s*(?:\bif\b[^=;{{}}]*?)?=>')
ALT_RE = re.compile(rf'({_STR})|({_CONST})')
ID_RE = re.compile(r'^[A-Za-z0-9_:\-\.]+$')
PREFIX_RE = re.compile(r'starts_with\("([A-Za-z0-9_:\-\.]+)"\)')
CONST_DEF_RE = (r"\b(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+{name}\s*:\s*&(?:'static\s+)?str"
                r'\s*=\s*"((?:[^"\\]|\\.)*)"')


def _find_const(text: str, name: str) -> Optional[str]:
    m = re.search(CONST_DEF_RE.format(name=re.escape(name)), text)
    return m.group(1) if m else None


def resolve_const(path: Path, qualified: str, own_text: str = "") -> Optional[str]:
    """Resolve `NAME` (same file) or `module::NAME` (inline `mod`, sibling `<module>.rs`,
    `<module>/mod.rs`, or `<this-file-stem>/<module>.rs`)."""
    parts = qualified.split("::")
    name = parts[-1]
    if len(parts) == 1:
        return _find_const(own_text, name)
    mod = parts[-2]
    stem_dir = path.parent / path.stem
    for cand in (path.parent / f"{mod}.rs", path.parent / mod / "mod.rs",
                 stem_dir / f"{mod}.rs", stem_dir / mod / "mod.rs"):
        if cand.is_file():
            val = _find_const(cand.read_text(encoding="utf-8-sig", errors="replace"), name)
            if val is not None:
                return val
    # Inline `mod module { const NAME ... }` in the same file.
    m = re.search(rf'\bmod\s+{re.escape(mod)}\s*\{{', own_text)
    if m:
        return _find_const(own_text[m.end():], name)
    return None


def extract_dialogs(path: Path) -> Dict[str, Any]:
    """Collect dialog ids from match arms.

    * string arms, including multi-arm (`"a" | "b" =>`), leading `|`, guards and inline arms;
    * const arms (`NAME =>`, `module::NAME =>`) resolved in this file and sibling modules;
    * ``prefix_families``: `starts_with("x.")` dispatch prefixes (open-ended families that cannot
      be enumerated statically); ``prefix_members`` lists the literal ids found under each prefix.
    """
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    ids: List[str] = []
    unresolved: List[str] = []
    for m in ARM_RE.finditer(text):
        for sm in ALT_RE.finditer(m.group(1)):
            if sm.group(1) is not None:
                val: Optional[str] = sm.group(1)[1:-1]
                if not val or not ID_RE.match(val):
                    continue
            else:
                val = resolve_const(path, sm.group(2), text)
                if val is None:
                    if sm.group(2) not in unresolved:
                        unresolved.append(sm.group(2))
                    continue
            if val not in ids:
                ids.append(val)
    prefixes = sorted(set(PREFIX_RE.findall(text)))
    members = {p: [i for i in ids if i.startswith(p)] for p in prefixes}
    return {"ids": ids, "prefix_families": prefixes, "prefix_members": members,
            "unresolved_constants": unresolved}


def _load_json_map(path: str, what: str) -> Dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError(f"{what} must be a JSON object")
    return data


CMD_ID_RE = re.compile(r'(?:\bid\s*:\s*|\(\s*)"([a-z][a-z0-9_]*(?:[.\-][a-z0-9_]+)*)"')


def scan_command_ids(menus_rs: Optional[str], engine_cmd_dir: Optional[str]) -> List[str]:
    """Collect command ids: `UI_COMMANDS` tuple heads and `CommandSpec` `id: "..."` fields."""
    files: List[Path] = []
    if menus_rs:
        files.append(Path(menus_rs))
    if engine_cmd_dir:
        files.extend(sorted(Path(engine_cmd_dir).rglob("*.rs")))
    ids: List[str] = []
    for f in files:
        if not f.is_file():
            continue
        text = f.read_text(encoding="utf-8-sig", errors="replace")
        for m in CMD_ID_RE.finditer(text):
            if m.group(1) not in ids:
                ids.append(m.group(1))
    return ids


def infer_command(dialog_id: str, known: List[str]) -> str:
    """Pick the real command that opens `dialog_id`; exact match, then `ui.<id>`, then a unique
    command whose last dotted segment equals the dialog id.  Falls back to `dialog_id`."""
    if dialog_id in known:
        return dialog_id
    if f"ui.{dialog_id}" in known:
        return f"ui.{dialog_id}"
    tail = [c for c in known if c.rsplit(".", 1)[-1] == dialog_id]
    return tail[0] if len(tail) == 1 else dialog_id


def emit_spec(dialogs_path: Path, command_map: Optional[Dict[str, Any]] = None,
              known_commands: Optional[List[str]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    found = extract_dialogs(dialogs_path)
    command_map = command_map or {}
    known = known_commands or []
    spec = []
    mapped = 0
    for d in found["ids"]:
        cmd = str(command_map[d]) if command_map.get(d) else infer_command(d, known)
        mapped += cmd != d
        spec.append({"name": d, "trigger_command": cmd, "close_command": DEFAULT_CLOSE})
    found["commands_mapped"] = mapped
    return spec, found


def apply_reference_sizes(cases: List[Dict[str, Any]], sizes: Dict[str, Any]) -> int:
    """Fill `expected_size` from measured reference sizes (matched by name, then trigger_command)
    for cases that do not hardcode one.  Returns the number of cases populated."""
    n = 0
    for c in cases:
        if c.get("expected_size"):
            continue
        for key in (c.get("name"), c.get("trigger_command")):
            v = sizes.get(key) if key is not None else None
            if isinstance(v, (list, tuple)) and len(v) == 2 and all(isinstance(x, (int, float)) for x in v):
                c["expected_size"] = [int(round(v[0])), int(round(v[1]))]
                n += 1
                break
    return n


FIX_CATEGORIES = ("failed_to_open", "size_mismatch", "unlabeled_buttons", "clipped_widgets",
                  "failed_to_close")


def classify_failures(rec: Dict[str, Any], tol: int) -> List[str]:
    cats: List[str] = []
    fails = rec.get("failures") or []
    if rec.get("opened") is False or any(f.startswith(("trigger failed", "a11y query failed")) for f in fails):
        cats.append("failed_to_open")
    delta = rec.get("size_delta_px")
    if delta and max(abs(delta[0]), abs(delta[1])) > tol:
        cats.append("size_mismatch")
    if rec.get("unlabeled_buttons"):
        cats.append("unlabeled_buttons")
    if rec.get("clipped_widgets"):
        cats.append("clipped_widgets")
    if rec.get("opened") and (rec.get("closed") is False or any(f.startswith("close failed") for f in fails)):
        cats.append("failed_to_close")
    return cats


def render_fix_workorders(report: Dict[str, Any], tol: int) -> str:
    groups: Dict[str, List[Dict[str, Any]]] = {c: [] for c in FIX_CATEGORIES}
    for r in report["results"]:
        for c in classify_failures(r, tol):
            groups[c].append(r)
    lines = ["# Dialog Fix Workorders", "",
             f"- failed_dialogs: {report['failed_cases']} / {report['total_cases']}", ""]
    for c in FIX_CATEGORIES:
        rows = groups[c]
        lines += [f"## {c} ({len(rows)})", ""]
        if not rows:
            lines += ["_none_", ""]
            continue
        if c == "size_mismatch":
            lines += ["| dialog | command | measured [w, h] | expected [w, h] | delta [dw, dh] |",
                      "| --- | --- | --- | --- | --- |"]
            for r in rows:
                meas = r.get("frame_size") or r.get("size")
                lines.append("| {} | {} | {} | {} | {} |".format(
                    r.get("name"), r.get("trigger_command"), meas, r.get("expected_size"),
                    r.get("size_delta_px")))
        else:
            lines += ["| dialog | command | detail |", "| --- | --- | --- |"]
            for r in rows:
                if c == "unlabeled_buttons":
                    detail = f"{len(r['unlabeled_buttons'])} unlabeled button(s)"
                elif c == "clipped_widgets":
                    detail = f"{len(r['clipped_widgets'])} clipped widget(s)"
                else:
                    detail = "; ".join(r.get("failures") or []).replace("|", "/")
                lines.append(f"| {r.get('name')} | {r.get('trigger_command')} | {detail} |")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- reporting

def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# Interactive Click & Dialog Parity",
        "",
        f"- total_cases: {report['total_cases']}",
        f"- passed_cases: {report['passed_cases']}",
        f"- skipped_cases: {report.get('skipped_cases', 0)}",
        f"- failed_cases: {report['failed_cases']}",
        f"- pass_rate_pct: {report['pass_rate_pct']}",
        "",
        "| case | opened | size | buttons | unlabeled | clipped | closed | status |",
        "| --- | --- | --- | --- | ---: | ---: | --- | --- |",
    ]
    for r in report["results"]:
        size = r.get("size")
        lines.append("| {} | {} | {} | {} | {} | {} | {} | {} |".format(
            r.get("name") or "-",
            r.get("opened", "-"),
            "x".join(str(v) for v in size) if size else "-",
            r.get("button_count", "-"),
            len(r.get("unlabeled_buttons") or []),
            len(r.get("clipped_widgets") or []),
            r.get("closed", "-"),
            "SKIP: " + str(r.get("skip_reason") or "").replace("|", "/") if r.get("skipped")
            else ("PASS" if r.get("ok") else "FAIL: " + "; ".join(r.get("failures", [])).replace("|", "/")),
        ))
    return "\n".join(lines) + "\n"


def write_json(path: str, data: Any) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="interactive-click-parity-auditor",
        description="Audit live dialog popups and button clicks over a JSON-RPC control channel.")
    ap.add_argument("--port", type=int, help="live app control channel port (127.0.0.1)")
    ap.add_argument("--host", default="127.0.0.1", help="control channel host (default 127.0.0.1)")
    ap.add_argument("--token", default=None, help="optional control channel auth token")
    ap.add_argument("--token-file", metavar="TEMPLATE", default=None,
                    help="path template of the per-port auth token file the app writes at startup, "
                         "e.g. '{localappdata}\\aiwcad-control-{port}.token' (placeholders {port}, "
                         "{localappdata}, {temp}). Waited for up to --startup-timeout-sec, read as "
                         "UTF-8 and stripped; overrides --token")
    ap.add_argument("--wait-ready-min-elements", type=int, default=0, metavar="INT",
                    help="before the first case, poll the a11y RPC until at least INT visible "
                         "elements exist (default 0 = skip); bounded by --startup-timeout-sec")
    ap.add_argument("--dismiss-startup-label", action="append", metavar="TEXT", default=None,
                    help="before the first case, click the visible button whose label contains TEXT "
                         "(repeatable); closes modal startup dialogs, e.g. an autosave-recovery "
                         "prompt, that otherwise hide every dialog the cases open")
    ap.add_argument("--spec-json", help="JSON list of interactive test cases")
    ap.add_argument("--output-json", required=True, help="report JSON (or generated spec) to write")
    ap.add_argument("--output-md", default=None, help="optional Markdown report to write")
    ap.add_argument("--fail-on-mismatch", action="store_true",
                    help="exit 1 on open/close failure, size mismatch, clipping or unlabeled buttons")
    ap.add_argument("--size-tol-px", type=int, default=2, help="size tolerance in px (default 2)")
    ap.add_argument("--timeout-ms", type=int, default=3000, help="open/close wait (default 3000)")
    ap.add_argument("--emit-default-spec-from-dialogs", metavar="PATH", default=None,
                    help="scan a Rust dialogs.rs and write a spec covering every registered dialog")
    ap.add_argument("--trigger-method", default="cmdline.input",
                    help="RPC method that opens a dialog (default cmdline.input)")
    ap.add_argument("--trigger-prefix", default="",
                    help="text prepended to trigger_command for cmdline.input (e.g. a command verb)")
    ap.add_argument("--ui-command-method", default="ui.menu.invoke",
                    help="RPC that runs a ui.* trigger_command such as ui.dialog.units "
                         "(default ui.menu.invoke, which dispatches UI-only commands)")
    ap.add_argument("--state-method", default="ui.inspect", help="UI state RPC (default ui.inspect)")
    ap.add_argument("--a11y-method", default="ui.elements",
                    help="accessibility tree RPC (default ui.elements)")
    ap.add_argument("--click-method", default="ui.click", help="click RPC (default ui.click)")
    ap.add_argument("--key-method", default="ui.key", help="key RPC used as close fallback")
    ap.add_argument("--reference-sizes-json", metavar="PATH", default=None,
                    help="JSON {dialog_name_or_id: [w, h]} measured from the reference app; fills "
                         "expected_size for --spec-json cases that do not hardcode one")
    ap.add_argument("--command-map-json", metavar="PATH", default=None,
                    help="JSON {dialog_id: trigger_command} used by --emit-default-spec-from-dialogs")
    ap.add_argument("--menus-rs", metavar="PATH", default=None,
                    help="menus.rs scanned to infer the command that opens each dialog")
    ap.add_argument("--engine-cmd-dir", metavar="DIR", default=None,
                    help="engine cmd directory scanned to infer the command that opens each dialog")
    ap.add_argument("--emit-fix-workorders-md", metavar="PATH", default=None,
                    help="write failed dialogs grouped by failure category with measured/expected/delta")
    ap.add_argument("--launch-cmd", metavar="CMD", default=None,
                    help="launch a fresh app instance for the audit; CMD is a command line (or JSON "
                         "list) with a {port} placeholder, e.g. 'target\\release\\aiwcad.exe --sample "
                         "--control {port}'. With --port 0/omitted a free loopback port is chosen. "
                         "Only the spawned process is ever shut down")
    ap.add_argument("--cwd", metavar="DIR", default=None,
                    help="working directory for --launch-cmd (default: current directory)")
    ap.add_argument("--startup-timeout-sec", type=float, default=20.0,
                    help="seconds to wait for the launched app's control channel (default 20.0)")
    ap.add_argument("--quit-method", default="app.quit",
                    help="RPC called to gracefully quit the launched app (default app.quit)")
    ap.add_argument("--screenshot-out-dir", metavar="DIR", default=None,
                    help="capture a PNG of every dialog that opens to DIR/<safe_name>.png "
                         "(name sanitized to [A-Za-z0-9_.-]); adds screenshot_path to each record")
    ap.add_argument("--screenshot-method", default="ui.screenshot",
                    help="RPC capturing the main viewport (tries {\"path\": PNG}, else decodes "
                         "image_base64/png_base64/data; default ui.screenshot)")
    ap.add_argument("--screenshot-native-win32", dest="screenshot_native_win32",
                    action="store_true", default=None,
                    help="fall back to a Win32 window capture (os_window_probe) for native dialog "
                         "viewports or when the RPC fails; default on for Windows with --screenshot-out-dir")
    ap.add_argument("--no-screenshot-native-win32", dest="screenshot_native_win32",
                    action="store_false", help="disable the Win32 window-capture fallback")
    ap.add_argument("--auto-probe-tabs", action="store_true",
                    help="when a dialog opens, click every visible role=tab element, check each tab for "
                         "clipping/unlabeled buttons and save <dialog>__tab_<tab>.png (Wave 287)")
    ap.add_argument("--audit-main-tabs", action="store_true",
                    help="prepend a main_window_tabs case that runs probe_all_tabs on the main window "
                         "(e.g. every Ribbon tab), saving main_window_tabs_<tab>.png (Wave 290)")
    ap.add_argument("--emit-capture-manifest", metavar="PATH", default=None,
                    help="write a capture manifest for visual_screenshot_parity_auditor "
                         "--capture-manifest: {shots:[{name,path,trigger_command,dialog_rect}], "
                         "screen_inventory:[{name,out_png}]}; requires --screenshot-out-dir")
    ap.add_argument("--dry-run-plan", action="store_true",
                    help="load and validate --spec-json without connecting; no --port needed")
    return ap


def load_spec(path: str) -> List[Dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        data = data.get("cases") or data.get("spec") or []
    if not isinstance(data, list):
        raise ValueError("spec must be a JSON list of cases")
    cases = []
    for i, c in enumerate(data):
        if not isinstance(c, dict) or not (c.get("trigger_command") or c.get("steps")):
            raise ValueError(f"case #{i} needs an object with trigger_command or steps")
        c.setdefault("name", str(c.get("trigger_command") or f"steps_{i}"))
        cases.append(c)
    return cases


def free_loopback_port() -> int:
    """Ask the OS for an unused loopback TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def port_is_listening(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=0.3).close()
        return True
    except OSError:
        return False


def build_launch_argv(cmd: str, port: int) -> Any:
    """Expand {port}; a JSON list becomes an argv list, otherwise a command string
    (Windows) or a shlex-split argv (POSIX)."""
    text = cmd.strip()
    if text.startswith("["):
        parsed = json.loads(text)
        if not isinstance(parsed, list) or not all(isinstance(p, str) for p in parsed):
            raise ValueError("--launch-cmd JSON must be a list of strings")
        return [p.replace("{port}", str(port)) for p in parsed]
    text = text.replace("{port}", str(port))
    return text if os.name == "nt" else shlex.split(text)


def launch_app(args: argparse.Namespace, port: int) -> "subprocess.Popen[bytes]":
    argv = build_launch_argv(args.launch_cmd, port)
    return subprocess.Popen(argv, cwd=args.cwd or None, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def expand_token_path(template: str, port: int) -> Path:
    """Substitute {port}, {localappdata} and {temp} placeholders in a token-file template."""
    values = {
        "port": str(port),
        "localappdata": os.environ.get("LOCALAPPDATA", ""),
        "temp": os.environ.get("TEMP") or os.environ.get("TMPDIR") or "/tmp",
    }
    for key, val in values.items():
        template = template.replace("{" + key + "}", val)
    return Path(template)


def wait_token_file(path: Path, deadline: float,
                    proc: "Optional[subprocess.Popen[bytes]]") -> str:
    """Poll until the token file exists and is non-empty; return its stripped UTF-8 content.
    `deadline` is a time.monotonic() value."""
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                tok = path.read_text(encoding="utf-8-sig").strip()
            except OSError:
                tok = ""
            if tok:
                return tok
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"launched app exited (code {proc.returncode}) before token "
                               f"file appeared: {path}")
        time.sleep(0.1)
    raise RuntimeError(f"token file did not appear (or stayed empty) before the "
                       f"startup timeout: {path}")


def resolve_token(args: argparse.Namespace, port: int, deadline: float,
                  proc: "Optional[subprocess.Popen[bytes]]") -> Optional[str]:
    """--token-file wins over --token when given."""
    if args.token_file:
        return wait_token_file(expand_token_path(args.token_file, port), deadline, proc)
    return args.token


def wait_ready(auditor: "Auditor", min_elements: int, budget_sec: float,
               proc: "Optional[subprocess.Popen[bytes]]" = None) -> int:
    """Poll the a11y RPC until at least `min_elements` visible elements exist.
    Returns the last visible count; raises RuntimeError on timeout or if the launched app exits.
    A freshly started app may answer ui.elements slowly, so each poll gets a longer per-call
    timeout than --timeout-ms, and the last RPC error is reported instead of a bare count."""
    deadline = time.monotonic() + max(0.1, budget_sec)
    count = 0
    last_err: Any = None
    while True:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"wait-ready aborted: launched app exited with code {proc.returncode}")
        remaining = max(0.05, deadline - time.monotonic())
        reply = auditor.rpc(auditor.args.a11y_method, None,
                            timeout=min(max(auditor.timeout, 10.0), remaining + 1.0))
        if reply.get("ok"):
            count = sum(1 for e in element_list(reply.get("result")) if is_visible(e))
            last_err = None
            if count >= min_elements:
                return count
        else:
            last_err = reply.get("error")
        if time.monotonic() >= deadline:
            raise RuntimeError(f"wait-ready timeout after {budget_sec:.1f}s: "
                               f"{count} < {min_elements} visible elements"
                               + (f" (last error: {last_err})" if last_err else ""))
        time.sleep(0.4)


def wait_for_channel(args: argparse.Namespace, port: int,
                     proc: "subprocess.Popen[bytes]") -> Channel:
    """Connect once the spawned app accepts connections; fail fast if it exits early."""
    deadline = time.monotonic() + max(0.1, args.startup_timeout_sec)
    token = resolve_token(args, port, deadline, proc)
    last: Optional[Exception] = None
    while time.monotonic() < deadline:
        code = proc.poll()
        if code is not None:
            raise RuntimeError(f"launched app exited early with code {code}")
        try:
            return Channel(args.host, port, token, timeout=max(0.05, args.timeout_ms / 1000.0))
        except OSError as e:
            last = e
            time.sleep(0.25)
    raise RuntimeError(f"control channel on {args.host}:{port} not ready within "
                       f"{args.startup_timeout_sec:.1f}s ({last})")


def shutdown_launched(proc: "subprocess.Popen[bytes]", ch: Optional[Channel],
                      quit_method: str) -> str:
    """Gracefully quit, then terminate/kill ONLY the process we spawned."""
    how = "already-exited"
    if proc.poll() is None and ch is not None and quit_method:
        try:
            ch.call(quit_method, {}, timeout=2.0)
        except (OSError, ValueError):
            pass
        how = quit_method
    if proc.poll() is None:
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            how = "terminate"
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                how = "kill"
                proc.wait(timeout=5.0)
    return how


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.emit_capture_manifest and not args.screenshot_out_dir:
        ap.error("--emit-capture-manifest requires --screenshot-out-dir")
    if args.screenshot_native_win32 is None:
        args.screenshot_native_win32 = bool(args.screenshot_out_dir) and os.name == "nt"

    if not args.emit_default_spec_from_dialogs and (
            args.command_map_json or args.menus_rs or args.engine_cmd_dir):
        ap.error("--command-map-json/--menus-rs/--engine-cmd-dir require --emit-default-spec-from-dialogs")

    if args.emit_default_spec_from_dialogs:
        src = Path(args.emit_default_spec_from_dialogs)
        if not src.is_file():
            print(f"error: dialogs file not found: {src}", file=sys.stderr)
            return 2
        try:
            cmap = _load_json_map(args.command_map_json, "--command-map-json") if args.command_map_json else {}
        except (OSError, ValueError) as e:
            print(f"error: cannot read --command-map-json: {e}", file=sys.stderr)
            return 2
        known = scan_command_ids(args.menus_rs, args.engine_cmd_dir)
        spec, found = emit_spec(src, cmap, known)
        if not spec:
            print("error: no registered dialogs found", file=sys.stderr)
            return 2
        emit_ref_filled = 0
        if args.reference_sizes_json:
            try:
                emit_ref_filled = apply_reference_sizes(
                    spec, _load_json_map(args.reference_sizes_json, "--reference-sizes-json"))
            except (OSError, ValueError) as e:
                print(f"error: cannot read --reference-sizes-json: {e}", file=sys.stderr)
                return 2
        write_json(args.output_json, spec)
        print(json.dumps({"ok": True, "dialogs": len(spec),
                          "reference_sizes_applied": emit_ref_filled,
                          "prefix_families": found["prefix_families"],
                          "prefix_members": {k: len(v) for k, v in found["prefix_members"].items()},
                          "unresolved_constants": found["unresolved_constants"],
                          "commands_mapped": found["commands_mapped"],
                          "known_commands_scanned": len(known),
                          "output_json": args.output_json}, indent=2))
        return 0

    if not args.spec_json:
        print("error: --spec-json is required", file=sys.stderr)
        return 2
    try:
        cases = load_spec(args.spec_json)
    except (OSError, ValueError) as e:
        print(f"error: cannot read --spec-json: {e}", file=sys.stderr)
        return 2
    if args.audit_main_tabs:
        cases.insert(0, {"name": "main_window_tabs", "steps": [
            {"action": "probe_all_tabs", "screenshot_prefix": "main_window_tabs", "max_tabs": 20}]})
    ref_filled = 0
    if args.reference_sizes_json:
        try:
            ref_filled = apply_reference_sizes(
                cases, _load_json_map(args.reference_sizes_json, "--reference-sizes-json"))
        except (OSError, ValueError) as e:
            print(f"error: cannot read --reference-sizes-json: {e}", file=sys.stderr)
            return 2
    if args.dry_run_plan:
        write_json(args.output_json, {"dry_run": True, "total_cases": len(cases),
                                      "reference_sizes_applied": ref_filled,
                                      "cases": [c["name"] for c in cases]})
        print(json.dumps({"ok": True, "dry_run": True, "total_cases": len(cases),
                          "reference_sizes_applied": ref_filled}))
        return 0
    proc: Optional["subprocess.Popen[bytes]"] = None
    ch: Optional[Channel] = None
    if args.launch_cmd:
        port = args.port or free_loopback_port()
        if port_is_listening(args.host, port):
            print(f"error: port {port} is already in use; refusing to launch next to (or "
                  f"connect to) an existing app", file=sys.stderr)
            return 2
        try:
            proc = launch_app(args, port)
        except (OSError, ValueError) as e:
            print(f"error: cannot launch --launch-cmd: {e}", file=sys.stderr)
            return 2
        try:
            ch = wait_for_channel(args, port, proc)
        except RuntimeError as e:
            shutdown_launched(proc, None, args.quit_method)
            print(f"error: {e}", file=sys.stderr)
            return 2
    else:
        if args.port is None:
            print("error: --port is required unless --dry-run-plan or --launch-cmd is given",
                  file=sys.stderr)
            return 2
        try:
            token = resolve_token(args, args.port,
                                  time.monotonic() + max(0.1, args.startup_timeout_sec), None)
            ch = Channel(args.host, args.port, token, timeout=max(0.05, args.timeout_ms / 1000.0))
        except (OSError, RuntimeError) as e:
            print(f"error: cannot connect to {args.host}:{args.port}: {e}", file=sys.stderr)
            return 2
    try:
        auditor = Auditor(ch, args)
        auditor.pid = proc.pid if proc is not None else None
        auditor.proc = proc
        if args.wait_ready_min_elements > 0:
            try:
                wait_ready(auditor, args.wait_ready_min_elements, args.startup_timeout_sec, proc)
            except RuntimeError as e:
                if proc is not None:
                    shutdown_launched(proc, ch, args.quit_method)
                    proc = None
                ch.close()
                print(f"error: {e}", file=sys.stderr)
                return 2
        for label in args.dismiss_startup_label or []:
            auditor.dismiss_startup(label)
        results = [auditor.run_case(c) for c in cases]
    finally:
        try:
            # Wave 291: crash_relaunch swaps the live process/channel on the auditor.
            live = locals().get("auditor")
            if live is not None and proc is not None:
                proc, ch = getattr(live, "proc", None), live.ch
                if proc is None:
                    ch = None  # relaunch failed: the old channel is stale, never pair it
            if proc is not None:
                shutdown_launched(proc, ch, args.quit_method)
        finally:
            if ch is not None:
                ch.close()

    shots = []
    for r in results:
        rect = r.pop("_dialog_rect", None)
        if r.get("screenshot_path"):
            shots.append({"name": r.get("name"), "path": r["screenshot_path"],
                          "trigger_command": r.get("trigger_command"), "dialog_rect": rect})
        for x in r.get("extra_shots") or []:
            shots.append({"name": x["name"], "path": x["path"],
                          "trigger_command": r.get("trigger_command"), "dialog_rect": x.get("dialog_rect")})
    if args.emit_capture_manifest:
        write_json(args.emit_capture_manifest, {
            "shots": shots,
            "screen_inventory": [{"name": s["name"], "out_png": s["path"]} for s in shots]})

    skipped = sum(1 for r in results if r.get("skipped"))
    passed = sum(1 for r in results if r["ok"] and not r.get("skipped"))
    total = len(results)
    report = {
        "total_cases": total,
        "passed_cases": passed,
        "skipped_cases": skipped,
        "failed_cases": total - passed - skipped,
        "pass_rate_pct": round(100.0 * passed / (total - skipped), 2) if total - skipped else 0.0,
        "results": results,
    }
    write_json(args.output_json, report)
    if args.output_md:
        md = Path(args.output_md)
        md.parent.mkdir(parents=True, exist_ok=True)
        md.write_text(render_markdown(report), encoding="utf-8")
    if args.emit_fix_workorders_md:
        wo = Path(args.emit_fix_workorders_md)
        wo.parent.mkdir(parents=True, exist_ok=True)
        wo.write_text(render_fix_workorders(report, args.size_tol_px), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("total_cases", "passed_cases", "skipped_cases",
                                             "failed_cases", "pass_rate_pct")}, indent=2))
    if args.fail_on_mismatch and report["failed_cases"]:
        for r in results:
            if not r["ok"]:
                print(f"  FAIL {r['name']}: {'; '.join(r['failures'])}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
