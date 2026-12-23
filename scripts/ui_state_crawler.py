"""Deep Win32 UI & WM_COMMAND State Crawler (`ui_state_crawler.py`).
Enumerates top-level windows, full nested HMENU trees, and child controls
for a target PID via pure Win32 ctypes, optionally triggers menu/button
WM_COMMAND items to discover and PrintWindow-capture secondary popups, and
writes a structured crawl & coverage report.
"""
from __future__ import annotations

import argparse
import ctypes as c
import json
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes as w
from pathlib import Path

from capture_win import print_window_capture
from runtime_asset_harvester import FRIDA_AGENT_JS, emit_rust_assets
from vision_diff import cmd_compare

WM_COMMAND = 0x0111
WM_CLOSE = 0x0010
WM_CHAR = 0x0102
BM_CLICK = 0x00F5


def _u32():
    u = c.WinDLL("user32", use_last_error=True)
    u.GetWindowThreadProcessId.argtypes = [w.HWND, c.POINTER(w.DWORD)]
    u.GetWindowThreadProcessId.restype = w.DWORD
    u.IsWindowVisible.argtypes = [w.HWND]
    u.IsWindowVisible.restype = w.BOOL
    u.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, c.c_int]
    u.GetClassNameW.argtypes = [w.HWND, w.LPWSTR, c.c_int]
    u.GetMenu.argtypes = [w.HWND]
    u.GetMenu.restype = w.HMENU
    u.GetMenuItemCount.argtypes = [w.HMENU]
    u.GetSubMenu.argtypes = [w.HMENU, c.c_int]
    u.GetSubMenu.restype = w.HMENU
    u.GetMenuItemID.argtypes = [w.HMENU, c.c_int]
    u.GetMenuItemID.restype = w.UINT
    u.GetMenuStringW.argtypes = [w.HMENU, w.UINT, w.LPWSTR, c.c_int, w.UINT]
    u.GetDlgCtrlID.argtypes = [w.HWND]
    u.GetWindowRect.argtypes = [w.HWND, c.POINTER(w.RECT)]
    u.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
    u.PostMessageW.restype = w.BOOL
    return u


def list_pid_windows(u, pid: int, visible_only: bool = True) -> list[int]:
    hwnds: list[int] = []
    WNDENUMPROC = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)

    @WNDENUMPROC
    def cb(hwnd, _lp):
        wpid = w.DWORD(0)
        u.GetWindowThreadProcessId(hwnd, c.byref(wpid))
        if wpid.value == pid:
            if not visible_only or u.IsWindowVisible(hwnd):
                hwnds.append(int(hwnd))
        return True

    u.EnumWindows(cb, 0)
    return hwnds


def walk_menu(u, hmenu) -> list[dict]:
    if not hmenu:
        return []
    cnt = u.GetMenuItemCount(hmenu)
    items = []
    for i in range(max(0, cnt)):
        buf = c.create_unicode_buffer(256)
        u.GetMenuStringW(hmenu, i, buf, 256, 0x0400)  # MF_BYPOSITION
        sub = u.GetSubMenu(hmenu, i)
        mid = u.GetMenuItemID(hmenu, i)
        entry = {"pos": i, "text": buf.value, "id": int(mid) if mid != 0xFFFFFFFF else None}
        if sub:
            entry["submenu"] = walk_menu(u, sub)
        items.append(entry)
    return items


def list_child_controls(u, parent_hwnd: int) -> list[dict]:
    ctrls: list[dict] = []
    WNDENUMPROC = c.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)

    @WNDENUMPROC
    def cb(hwnd, _lp):
        cls_b = c.create_unicode_buffer(128)
        txt_b = c.create_unicode_buffer(256)
        u.GetClassNameW(hwnd, cls_b, 128)
        u.GetWindowTextW(hwnd, txt_b, 256)
        rc = w.RECT()
        u.GetWindowRect(hwnd, c.byref(rc))
        ctrls.append({
            "hwnd": int(hwnd),
            "class": cls_b.value,
            "text": txt_b.value,
            "ctrl_id": int(u.GetDlgCtrlID(hwnd)),
            "rect_ltrb": [rc.left, rc.top, rc.right, rc.bottom],
        })
        return True

    u.EnumChildWindows(parent_hwnd, cb, 0)
    return ctrls


def _flatten_menu_ids(items: list[dict]) -> list[tuple[int, str]]:
    out = []
    for it in items:
        if it.get("id") and it["id"] > 0 and it.get("text"):
            out.append((it["id"], it["text"]))
        if "submenu" in it:
            out.extend(_flatten_menu_ids(it["submenu"]))
    return out


def crawl_pid(
    pid: int,
    out_dir: Path,
    trigger_menus: bool = False,
    trigger_buttons: bool = False,
    max_triggers: int = 10,
    baseline_dir: Path | None = None,
    frida_harvest: bool = False,
    macro_steps: list[dict] | None = None,
    close_popups: bool = False,
    allow_modal: bool = False,
    trigger_delay_ms: int = 350,
) -> dict:
    u = _u32()
    out_dir.mkdir(parents=True, exist_ok=True)
    frida_colors: list[dict] = []
    frida_seen_hex: set[str] = set()
    frida_menus: list[dict] = []
    frida_session = None
    frida_script = None
    if frida_harvest:
        import frida
        frida_session = frida.get_local_device().attach(pid)
        frida_script = frida_session.create_script(FRIDA_AGENT_JS)

        def _on_msg(msg, _data):
            if msg.get("type") == "send":
                p = msg.get("payload", {})
                if p.get("kind") == "color" and p["hex"] not in frida_seen_hex:
                    frida_seen_hex.add(p["hex"])
                    frida_colors.append(p)
                elif p.get("kind") == "menu":
                    frida_menus.append({"id": p["id"], "text": p["text"]})

        frida_script.on("message", _on_msg)
        frida_script.load()
    main_hwnds = list_pid_windows(u, pid, visible_only=True)
    windows_info = []
    menu_ids: list[tuple[int, int, str]] = []
    btn_targets: list[tuple[int, int, str]] = []
    seen_menu: set[tuple[int, int, str]] = set()
    seen_btn: set[tuple[int, int, str]] = set()
    dup_menu = dup_btn = 0
    modal_initial = []

    def _class_name(hwnd: int) -> str:
        cb = c.create_unicode_buffer(256)
        u.GetClassNameW(hwnd, cb, 256)
        return cb.value

    for hwnd in main_hwnds:
        tb = c.create_unicode_buffer(256)
        u.GetWindowTextW(hwnd, tb, 256)
        wcls = _class_name(hwnd)
        mtree = walk_menu(u, u.GetMenu(hwnd))
        ctrls = list_child_controls(u, hwnd)
        windows_info.append({
            "hwnd": hwnd,
            "title": tb.value,
            "class": wcls,
            "menu_items": mtree,
            "controls_count": len(ctrls),
            "controls": ctrls,
        })
        if wcls == "#32770" or (tb.value and wcls == "#32770"):
            modal_initial.append({"hwnd": hwnd, "title": tb.value})
        for mid, mtxt in _flatten_menu_ids(mtree):
            item = (hwnd, mid, mtxt)
            if item in seen_menu:
                dup_menu += 1
                continue
            seen_menu.add(item)
            menu_ids.append(item)
        for ch in ctrls:
            if ch["class"].upper() == "BUTTON" and ch["text"]:
                item = (ch["hwnd"], ch["ctrl_id"], ch["text"])
                if item in seen_btn:
                    dup_btn += 1
                    continue
                seen_btn.add(item)
                btn_targets.append(item)

    triggered_popups = []
    baseline = set(list_pid_windows(u, pid, visible_only=True))
    modal_opened = False
    skipped_reasons: list[str] = []
    if modal_initial and (trigger_menus or trigger_buttons or macro_steps) and not allow_modal:
        skipped_reasons.append(f"modal_present_at_start:{modal_initial}")

    def _capture_new_popups(tag: str, cmd_id: int, label: str) -> bool:
        """Capture newly appeared windows; close only if explicitly requested."""
        nonlocal modal_opened
        now = set(list_pid_windows(u, pid, visible_only=True))
        new_modal = False
        for ph in sorted(now - baseline):
            ptb = c.create_unicode_buffer(256)
            u.GetWindowTextW(ph, ptb, 256)
            pcls = _class_name(ph)
            shot = out_dir / f"popup_{tag}_{cmd_id}_hwnd_{ph}.png"
            try:
                im = print_window_capture(u, ph)
                im.save(shot)
                shot_str = str(shot)
            except Exception as exc:
                shot_str = f"capture_error:{exc}"
            entry = {
                "trigger": tag,
                "cmd_id": cmd_id,
                "label": label,
                "popup_hwnd": ph,
                "popup_title": ptb.value,
                "popup_class": pcls,
                "is_modal_dialog": pcls == "#32770",
                "closed": False,
                "left_open": False,
                "screenshot": shot_str,
            }
            if pcls == "#32770":
                new_modal = True
                modal_opened = True
            if baseline_dir and shot.exists():
                ref_cand = baseline_dir / f"{tag}_{cmd_id}.png"
                if not ref_cand.exists() and ptb.value:
                    ref_cand = baseline_dir / f"{ptb.value}.png"
                if ref_cand.exists():
                    diff_out = out_dir / f"diff_{tag}_{cmd_id}"
                    cmd_compare(ref_cand, shot, diff_out)
                    m = json.loads((diff_out / "metrics.json").read_text(encoding="utf-8"))
                    entry["diff_status"] = m["status"]
                    entry["changed_pixels"] = m["changed"]
                    entry["diff_percent"] = m["percent"]
            if close_popups:
                u.PostMessageW(ph, WM_CLOSE, 0, 0)
                time.sleep(0.15)
                entry["closed"] = True
            else:
                entry["left_open"] = True
            triggered_popups.append(entry)
        return new_modal

    if macro_steps and main_hwnds:
        target_hwnd = main_hwnds[0]
        for step in macro_steps:
            act = step.get("action")
            if act == "wm_command":
                u.PostMessageW(target_hwnd, WM_COMMAND, int(step["id"]), 0)
                time.sleep(0.3)
                _capture_new_popups("macro_cmd", int(step["id"]), step.get("label", "macro"))
            elif act == "click_button":
                lbl = step.get("text", "")
                for b_hwnd, cid, btxt in btn_targets:
                    if lbl.lower() in btxt.lower():
                        u.PostMessageW(b_hwnd, BM_CLICK, 0, 0)
                        time.sleep(0.3)
                        _capture_new_popups("macro_btn", cid, btxt)
                        break
            elif act == "send_chars":
                for ch in step.get("text", ""):
                    u.PostMessageW(target_hwnd, WM_CHAR, ord(ch), 0)
                time.sleep(0.2)
            elif act == "wait_ms":
                time.sleep(max(0.05, int(step.get("ms", 200)) / 1000.0))

    delay_s = max(0.05, int(trigger_delay_ms) / 1000.0)
    menu_triggered: list[tuple[int, int, str]] = []
    buttons_triggered: list[tuple[int, int, str]] = []
    blocked_by_modal = bool(modal_initial) and not allow_modal

    if trigger_menus and menu_ids and not blocked_by_modal:
        for hwnd, mid, mtxt in menu_ids[:max_triggers]:
            u.PostMessageW(hwnd, WM_COMMAND, mid, 0)
            time.sleep(delay_s)
            opened_modal = _capture_new_popups("cmd", mid, mtxt)
            menu_triggered.append((hwnd, mid, mtxt))
            if opened_modal and not allow_modal and not close_popups:
                skipped_reasons.append(f"modal_opened_after_menu:{mid}; stopped remaining triggers")
                break
    elif trigger_menus and blocked_by_modal:
        skipped_reasons.append("menu_triggers_skipped_modal_open")

    if trigger_buttons and btn_targets and not blocked_by_modal:
        if not (modal_opened and not allow_modal and not close_popups):
            for b_hwnd, cid, btxt in btn_targets[:max_triggers]:
                u.PostMessageW(b_hwnd, BM_CLICK, 0, 0)
                time.sleep(delay_s)
                opened_modal = _capture_new_popups("btn", cid, btxt)
                buttons_triggered.append((b_hwnd, cid, btxt))
                if opened_modal and not allow_modal and not close_popups:
                    skipped_reasons.append(f"modal_opened_after_button:{cid}; stopped remaining triggers")
                    break
        else:
            skipped_reasons.append("button_triggers_skipped_modal_open")
    elif trigger_buttons and blocked_by_modal:
        skipped_reasons.append("button_triggers_skipped_modal_open")

    if frida_script is not None and frida_session is not None:
        time.sleep(0.2)
        try:
            for c_mem in frida_script.exports_sync.scan_memory_colors():
                if c_mem["hex"] not in frida_seen_hex:
                    frida_seen_hex.add(c_mem["hex"])
                    frida_colors.append(c_mem)
        except Exception:
            pass
        try:
            frida_script.unload()
            frida_session.detach()
        except Exception:
            pass
        (out_dir / "harvested_assets.json").write_text(
            json.dumps({"colors": frida_colors, "menus": frida_menus}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        (out_dir / "harvested_assets.rs").write_text(emit_rust_assets(frida_colors, frida_menus), encoding="utf-8")

    menu_triggered_keys = set(menu_triggered)
    button_triggered_keys = set(buttons_triggered)
    untriggered_menus = [{"cmd_id": mid, "label": mtxt} for h, mid, mtxt in menu_ids if (h, mid, mtxt) not in menu_triggered_keys]
    untriggered_buttons = [{"ctrl_id": cid, "label": btxt} for h, cid, btxt in btn_targets if (h, cid, btxt) not in button_triggered_keys]
    report = {
        "pid": pid,
        "top_windows_count": len(windows_info),
        "discovered_menu_commands": len(menu_ids),
        "menu_commands_triggered": len(menu_triggered),
        "menu_commands_untriggered": len(untriggered_menus),
        "buttons_discovered": len(btn_targets),
        "buttons_triggered": len(buttons_triggered),
        "buttons_untriggered": len(untriggered_buttons),
        "duplicate_menu_entries_skipped": dup_menu,
        "duplicate_button_entries_skipped": dup_btn,
        "trigger_coverage": {
            "menus_pct": round(100.0 * len(menu_triggered) / max(1, len(menu_ids)), 2),
            "buttons_pct": round(100.0 * len(buttons_triggered) / max(1, len(btn_targets)), 2),
            "is_full_coverage": len(untriggered_menus) == 0 and len(untriggered_buttons) == 0,
            "untriggered_menus_sample": untriggered_menus[:200],
            "untriggered_buttons_sample": untriggered_buttons[:200],
        },
        "close_popups_requested": bool(close_popups),
        "allow_modal": bool(allow_modal),
        "modal_initial": modal_initial,
        "modal_opened_during_crawl": bool(modal_opened),
        "skipped_reasons": skipped_reasons,
        "triggered_popups_count": len(triggered_popups),
        "triggered_popups": triggered_popups,
        "frida_colors_harvested": len(frida_colors),
        "frida_menus_harvested": len(frida_menus),
        "windows": windows_info,
    }
    (out_dir / "ui_crawl_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def run_self_test() -> dict:
    """Spawn a real Win32 GUI process with a menu & secondary popup, crawl it,
    trigger WM_COMMAND(4001), capture the popup via PrintWindow, and verify."""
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
hinst = k.GetModuleHandleW(None)
popups = []
@WNDPROC
def wndproc(hwnd, msg, wp, lp):
    if msg == 0x0111 and (wp & 0xFFFF) == 4001:
        b = g.CreateSolidBrush(0x0055AA33)
        g.DeleteObject(b)
        ph = u.CreateWindowExW(0, 'STATIC', 'CrawlerTargetPopup', 0x10CF0000, 120, 120, 260, 140, hwnd, None, hinst, None)
        popups.append(ph)
        return 0
    if msg == 0x0002:
        u.PostQuitMessage(0)
        return 0
    return u.DefWindowProcW(hwnd, msg, wp, lp)
wc = WNDCLASSEXW()
wc.cbSize = c.sizeof(WNDCLASSEXW); wc.lpfnWndProc = wndproc; wc.hInstance = hinst; wc.lpszClassName = 'CrawlTestCls'
u.RegisterClassExW(c.byref(wc))
hm = u.CreateMenu(); hsub = u.CreatePopupMenu()
u.AppendMenuW(hsub, 0, 4001, 'OpenPopup')
u.AppendMenuW(hm, 0x0010, hsub, 'Actions')
hwnd = u.CreateWindowExW(0, 'CrawlTestCls', 'CrawlHostWin', 0x10CF0000, 80, 80, 360, 220, None, hm, hinst, None)
u.CreateWindowExW(0, 'BUTTON', 'OkBtn', 0x50000000, 20, 20, 90, 28, hwnd, 101, hinst, None)
msg = w.MSG()
while u.GetMessageW(c.byref(msg), None, 0, 0) > 0:
    u.TranslateMessage(c.byref(msg)); u.DispatchMessageW(c.byref(msg))
"""
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        child_py = td_p / "crawl_host.py"
        child_py.write_text(child_code.strip() + "\n", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(child_py)])
        try:
            time.sleep(0.8)
            rep = crawl_pid(proc.pid, td_p / "crawl_out", trigger_menus=True, max_triggers=5, frida_harvest=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

        if rep["discovered_menu_commands"] < 1:
            raise AssertionError(f"Expected discovered menu command, got {rep}")
        if rep["menu_commands_triggered"] < 1:
            raise AssertionError(f"Expected menu_commands_triggered >= 1, got {rep.get('menu_commands_triggered')}")
        if rep["triggered_popups_count"] < 1:
            raise AssertionError(f"Expected triggered popup window, got {rep}")
        if rep["triggered_popups"][0].get("left_open") is not True:
            raise AssertionError("Default crawl must not close popups without --close-popups")
        if rep["trigger_coverage"]["menus_pct"] <= 0:
            raise AssertionError(f"Expected menu trigger coverage > 0, got {rep['trigger_coverage']}")
        shot_p = Path(rep["triggered_popups"][0]["screenshot"])
        if not shot_p.exists():
            raise AssertionError(f"Popup screenshot missing: {shot_p}")
        if rep["frida_colors_harvested"] < 1:
            raise AssertionError(f"Expected Frida color harvested during popup trigger, got {rep}")
        return {
            "self_test": "PASSED",
            "top_windows_count": rep["top_windows_count"],
            "discovered_menu_commands": rep["discovered_menu_commands"],
            "triggered_popups_count": rep["triggered_popups_count"],
            "frida_colors_harvested": rep["frida_colors_harvested"],
            "popup_title": rep["triggered_popups"][0]["popup_title"],
        }


def main():
    p = argparse.ArgumentParser(description="Deep Win32 UI & WM_COMMAND State Crawler")
    p.add_argument("--pid", type=int, help="Target process PID")
    p.add_argument("--out", default="./ui_crawl_out", help="Output directory")
    p.add_argument("--trigger-menus", action="store_true", help="Post WM_COMMAND to discovered menu IDs and capture popups")
    p.add_argument("--trigger-buttons", action="store_true", help="Send BM_CLICK to discovered BUTTON controls and capture popups")
    p.add_argument("--baseline-dir", help="Optional reference PNG directory for per-popup vision_diff")
    p.add_argument("--frida-harvest", action="store_true", help="Attach Frida GDI/Menu hooks while crawling popups")
    p.add_argument("--macro", help="Optional JSON file of multi-step precondition actions")
    p.add_argument("--max-triggers", type=int, default=10)
    p.add_argument("--close-popups", action="store_true", help="Send WM_CLOSE to newly opened popups (off by default: non-destructive)")
    p.add_argument("--allow-modal", action="store_true", help="Continue triggering even when a modal dialog is present/opened")
    p.add_argument("--trigger-delay-ms", type=int, default=350, help="Wait after each trigger before capturing popups")
    p.add_argument("--self-test", action="store_true", help="Spawn Win32 host -> crawl HMENU -> trigger popup -> capture")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return

    if not args.pid:
        p.error("--pid is required unless --self-test is passed")
    macro_data = json.loads(Path(args.macro).read_text(encoding="utf-8-sig")) if args.macro else None
    rep = crawl_pid(
        args.pid,
        Path(args.out),
        trigger_menus=args.trigger_menus,
        trigger_buttons=args.trigger_buttons,
        max_triggers=args.max_triggers,
        baseline_dir=Path(args.baseline_dir) if args.baseline_dir else None,
        frida_harvest=args.frida_harvest,
        macro_steps=macro_data,
        close_popups=args.close_popups,
        allow_modal=args.allow_modal,
        trigger_delay_ms=args.trigger_delay_ms,
    )
    print(json.dumps({k: v for k, v in rep.items() if k != "windows"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
