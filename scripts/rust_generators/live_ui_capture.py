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


def run_step(ch: Channel, step: Dict[str, Any], port: int) -> Dict[str, Any]:
    action = step.get("action")
    rec: Dict[str, Any] = {"action": action}
    t0 = time.time()
    try:
        if action == "sleep":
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
            if rec.get("ok") and (step.get("crop_rect") or step.get("crop_to_bounds_of")):
                apply_crop(ch, step, rec, port, a11y_res)
        else:
            rec["ok"] = False
            rec["error"] = f"unknown action: {action!r}"
    except Exception as e:  # noqa: BLE001 - record and continue with the next step
        rec["ok"] = False
        rec["error"] = f"{type(e).__name__}: {e}"
    rec["elapsed_sec"] = round(time.time() - t0, 3)
    return rec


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


def execute(plan: Dict[str, Any]) -> Dict[str, Any]:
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
        ch = connect(host, port, token, deadline, proc)
        summary["startup_sec"] = round(time.time() - t_start, 3)
        for step in plan.get("steps", []):
            rec = run_step(ch, step, port)
            summary["steps"].append(rec)
            if not rec.get("ok", True) and rec.get("error"):
                errors.append(f"step {len(summary['steps'])} ({rec['action']}): {rec['error']}")
    except Exception as e:  # noqa: BLE001
        errors.append(f"{type(e).__name__}: {e}")
    finally:
        shutdown(ch, quit_method, proc, errors)
    shots = [s for s in summary["steps"] if s["action"] == "screenshot"]
    summary["screenshots"] = len(shots)
    summary["a11y_elements_total"] = sum(s.get("a11y_elements", 0) for s in shots)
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
    args = ap.parse_args(argv)
    try:
        plan = json.loads(Path(args.plan_json).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        print(f"error: cannot read --plan-json: {e}", file=sys.stderr)
        return 2
    if not isinstance(plan, dict):
        print("error: plan must be a JSON object", file=sys.stderr)
        return 2
    summary = execute(plan)
    out = Path(args.out_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in
                      ("ok", "port", "screenshots", "a11y_elements_total", "elapsed_sec")},
                     indent=2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
