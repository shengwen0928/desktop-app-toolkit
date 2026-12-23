"""Autonomous Visual Align Loop (`auto_visual_align_loop.py`).
Eliminates manual screenshot comparison by:
  1. Instantiating the original PE DLL's raw `RT_DIALOG` binary template directly in a hidden/background
     Win32 window via `CreateDialogIndirectParamW` (no host app launch needed!) and capturing its exact
     rendered pixels (`ref.png`) via `PrintWindow`
  2. Launching the Rust-rebuilt `.exe`, capturing its live window (`dut.png`) via `PrintWindow`
  3. Running zero-tolerance RGBA `vision_diff` + `smart_fix_advisor` shift/color reversal
  4. Reporting exact pixel difference percentage & actionable alignment delta.
"""
import argparse
import ctypes as c
import json
import struct
import subprocess
import time
from ctypes import wintypes as w
from pathlib import Path

from capture_win import capture, print_window_capture
from smart_fix_advisor import analyze_region
from vision_diff import cmd_compare, load_png


def extract_raw_dialog_blob(pe_path: Path, dialog_id: int | str) -> bytes:
    """Extract raw RT_DIALOG (#5) binary bytes directly from PE .rsrc section."""
    data = pe_path.read_bytes()
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz
    sections = []
    rsrc_raw = None
    for i in range(num_sec):
        s = sec_off + i * 40
        name = data[s:s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", data, s + 8)
        sections.append((va, vs, rp, rs))
        if name == ".rsrc":
            rsrc_raw = rp
    if rsrc_raw is None:
        raise ValueError("No .rsrc section")

    def rva_to_raw(rva: int) -> int:
        for va, vs, rp, rs in sections:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return 0

    found = []

    def _entry_name(nid: int) -> str:
        if nid & 0x80000000:
            noff = rsrc_raw + (nid & 0x7FFFFFFF)
            if noff + 2 <= len(data):
                nlen = struct.unpack_from("<H", data, noff)[0]
                return data[noff + 2:noff + 2 + nlen * 2].decode("utf-16-le", errors="ignore")
        return ""

    target_is_str = isinstance(dialog_id, str) and not str(dialog_id).isdigit()
    target_int = None if target_is_str else int(dialog_id)
    target_str = str(dialog_id) if target_is_str else ""

    def walk(dir_off: int, level: int, ids: list[int]):
        n_named, n_id = struct.unpack_from("<HH", data, rsrc_raw + dir_off + 12)
        for i in range(n_named + n_id):
            nid, otd = struct.unpack_from("<II", data, rsrc_raw + dir_off + 16 + i * 8)
            if level == 0 and nid != 5:  # RT_DIALOG
                continue
            if level == 1:
                if target_is_str:
                    if not (nid & 0x80000000) or _entry_name(nid).upper() != target_str.upper():
                        continue
                elif nid != target_int:
                    continue
            if otd & 0x80000000:
                walk(otd & 0x7FFFFFFF, level + 1, ids + [nid])
            else:
                rva, sz = struct.unpack_from("<II", data, rsrc_raw + otd)
                raw = rva_to_raw(rva)
                found.append(data[raw:raw + sz])

    walk(0, 0, [])
    if not found:
        raise ValueError(f"Dialog #{dialog_id} not found in {pe_path}")
    return found[0]


def instantiate_and_capture_dll_dialog(pe_path: Path, dialog_id: int | str, out_dir: Path) -> Path:
    """Instantiates original binary RT_DIALOG via CreateDialogIndirectParamW and captures via PrintWindow."""
    blob = extract_raw_dialog_blob(pe_path, dialog_id)
    u = c.WinDLL("user32", use_last_error=True)
    k = c.WinDLL("kernel32", use_last_error=True)
    try:
        cc = c.WinDLL("comctl32", use_last_error=True)
        class _INITCC(c.Structure):
            _fields_ = [("dwSize", w.DWORD), ("dwICC", w.DWORD)]
        ic = _INITCC(c.sizeof(_INITCC), 0xFFFF)
        cc.InitCommonControlsEx(c.byref(ic))
    except Exception:
        pass
    for _rlib in ("riched20.dll", "msftedit.dll", "riched32.dll"):
        try:
            k.LoadLibraryW(_rlib)
        except Exception:
            pass

    prev_dpi = u.SetThreadDpiAwarenessContext(c.c_void_p(-4))
    WNDPROC = c.WINFUNCTYPE(c.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

    @WNDPROC
    def dlg_proc(hwnd, msg, wp, lp):
        return 0

    try:
        hinst = k.GetModuleHandleW(None)
        class _WNDCLASSEXW(c.Structure):
            _fields_ = [
                ("cbSize", w.UINT), ("style", w.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", c.c_int), ("cbWndExtra", c.c_int), ("hInstance", w.HINSTANCE),
                ("hIcon", w.HICON), ("hCursor", w.HANDLE), ("hbrBackground", w.HBRUSH),
                ("lpszMenuName", w.LPCWSTR), ("lpszClassName", w.LPCWSTR), ("hIconSm", w.HICON),
            ]
        _def_wp = WNDPROC(lambda h, m, wp, lp: u.DefWindowProcW(h, m, wp, lp))
        for _cust_cls in ("GXWND", "{8856F961-340A-11D0-A96B-00C04FD705A2}", "RichEdit20W", "RichEdit20A"):
            _wc = _WNDCLASSEXW(c.sizeof(_WNDCLASSEXW), 0, _def_wp, 0, 0, hinst, None, None, None, None, _cust_cls, None)
            try:
                u.RegisterClassExW(c.byref(_wc))
            except Exception:
                pass
        ba = bytearray(blob)
        if len(ba) >= 16:
            st_off = 12 if struct.unpack_from("<I", ba, 0)[0] == 0xFFFF0001 else 0
            st_val = struct.unpack_from("<I", ba, st_off)[0]
            if st_val & 0x40000000:
                st_val = (st_val & ~0x40800000) | 0x80000000
                struct.pack_into("<I", ba, st_off, st_val)
        buf = (c.c_ubyte * len(ba)).from_buffer_copy(ba)
        u.CreateDialogIndirectParamW.argtypes = [w.HINSTANCE, c.c_void_p, w.HWND, WNDPROC, w.LPARAM]
        u.CreateDialogIndirectParamW.restype = w.HWND
        hwnd = u.CreateDialogIndirectParamW(hinst, buf, None, dlg_proc, 0)
        if not hwnd:
            raise RuntimeError(f"CreateDialogIndirectParamW failed (err={c.get_last_error()})")
        try:
            u.SetWindowPos(hwnd, 0, -32000, -32000, 0, 0, 0x0015)
            u.ShowWindow(hwnd, 4)  # SW_SHOWNOACTIVATE (never steals user focus!)
            u.UpdateWindow(hwnd)
            # Pump pending paint messages briefly
            msg = w.MSG()
            for _ in range(10):
                if u.PeekMessageW(c.byref(msg), hwnd, 0, 0, 1):
                    u.TranslateMessage(c.byref(msg))
                    u.DispatchMessageW(c.byref(msg))
            im = print_window_capture(u, hwnd)
            win_rc, cl_rc, pt = w.RECT(), w.RECT(), w.POINT()
            u.GetWindowRect(hwnd, c.byref(win_rc))
            u.GetClientRect(hwnd, c.byref(cl_rc))
            u.ClientToScreen(hwnd, c.byref(pt))
            dx, dy = pt.x - win_rc.left, pt.y - win_rc.top
            im = im.crop((dx, dy, dx + cl_rc.right, dy + cl_rc.bottom))
            out_dir.mkdir(parents=True, exist_ok=True)
            ref_png = out_dir / "ref.png"
            im.save(ref_png)
            return ref_png
        finally:
            u.DestroyWindow(hwnd)
    finally:
        u.SetThreadDpiAwarenessContext(prev_dpi)


def run_visual_align(pe_path: Path, dialog_id: int, dut_exe: Path, out_dir: Path, auto_converge: bool = False):
    ref_dir = out_dir / "ref_oracle"
    dut_dir = out_dir / "dut_live"
    diff_dir = out_dir / "pixel_diff"

    ref_png = instantiate_and_capture_dll_dialog(pe_path, dialog_id, ref_dir)

    proc = subprocess.Popen([str(dut_exe)])
    try:
        time.sleep(1.2)
        capture(dut_dir, exe_name=dut_exe.name, pid=proc.pid, area="client", method="printwindow")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

    dut_png = dut_dir / "capture.png"
    cmd_compare(ref_png, dut_png, diff_dir)
    metrics = json.loads((diff_dir / "metrics.json").read_text(encoding="utf-8"))
    report = {
        "status": metrics["status"],
        "converged": metrics.get("changed", 0) == 0,
        "ref_oracle_png": str(ref_png),
        "dut_live_png": str(dut_png),
        "diff_html": str((diff_dir / "index.html").resolve()),
        "metrics": metrics,
    }
    if auto_converge:
        if metrics.get("changed", 0) > 0 and metrics.get("bounds_xywh"):
            diag = analyze_region(load_png(ref_png), load_png(dut_png), metrics["bounds_xywh"])
            report["smart_fix_diagnostics"] = diag
            report["dlu_to_px_hint"] = "Win32 MapDialogRect 96 DPI half-up: (dlu * 3 + 1) // 2; ComCtl32 v6 + SS_RIGHT + WS_VISIBLE"
        else:
            report["smart_fix_diagnostics"] = None
        (out_dir / "converge_report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    print(json.dumps(report, indent=2, ensure_ascii=False))


def list_dialog_ids(pe_path: Path) -> list[int]:
    """Enumerate all numeric RT_DIALOG (#5) resource IDs in a PE .rsrc section."""
    import pefile
    pe = pefile.PE(str(pe_path), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    ids: list[int] = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for rtype in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if rtype.id == 5 and hasattr(rtype, "directory"):
                for entry in rtype.directory.entries:
                    if entry.id is not None:
                        ids.append(int(entry.id))
    pe.close()
    return sorted(set(ids))


def batch_oracle_dump(pe_path: Path, out_dir: Path, max_dialogs: int = 30) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    dids = list_dialog_ids(pe_path)[:max_dialogs]
    dumped = []
    failed = []
    for did in dids:
        try:
            p = instantiate_and_capture_dll_dialog(pe_path, did, out_dir / f"dlg_{did}")
            dst = out_dir / f"dialog_{did}.png"
            dst.write_bytes(p.read_bytes())
            dumped.append({"dialog_id": did, "png": str(dst)})
        except Exception as exc:
            failed.append({"dialog_id": did, "error": str(exc)})
    rep = {"pe": str(pe_path), "total_found": len(dids), "dumped_count": len(dumped), "failed_count": len(failed), "dumped": dumped, "failed": failed}
    (out_dir / "oracle_manifest.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    return rep


def batch_verify_dialogs(dialogs_manifest_path: Path, dut_exe: Path, out_dir: Path, max_dialogs: int = 200) -> dict:
    """Batch-compare extracted Win32 RT_DIALOGs against reconstructed egui_wgpu_shell via single-process batch IPC."""
    import os
    dialogs = json.loads(dialogs_manifest_path.read_text(encoding="utf-8"))[:max_dialogs]
    out_dir.mkdir(parents=True, exist_ok=True)
    ctrl_p = out_dir / "_batch_ctrl.txt"
    ack_p = out_dir / "_batch_ctrl.txt.ack"
    ctrl_p.write_text("", encoding="utf-8")
    ack_p.write_text("", encoding="utf-8")
    env = dict(os.environ)
    env["RECON_BATCH_CTRL"] = str(ctrl_p)
    proc = subprocess.Popen([str(dut_exe)], env=env)
    results: list[dict] = []
    converged_cnt = 0
    failed_cnt = 0
    pct_sum = 0.0
    tested_cnt = 0
    try:
        t_boot = time.time() + 4.0
        while time.time() < t_boot:
            try:
                capture(out_dir / "_boot_probe", exe_name=dut_exe.name, pid=proc.pid, area="client", method="printwindow")
                break
            except SystemExit:
                time.sleep(0.15)
        for idx, dlg in enumerate(dialogs):
            if proc.poll() is not None:
                proc = subprocess.Popen([str(dut_exe)], env=env)
                t_rb = time.time() + 4.0
                while time.time() < t_rb:
                    try:
                        capture(out_dir / "_boot_probe", exe_name=dut_exe.name, pid=proc.pid, area="client", method="printwindow")
                        break
                    except SystemExit:
                        time.sleep(0.15)
            pe_p = Path(dlg.get("pe_path", ""))
            did = dlg.get("id")
            if did is None:
                did = dlg.get("resource_name")
            if not pe_p.is_file() or did is None or str(did).strip() == "":
                failed_cnt += 1
                results.append({"idx": idx, "id": did, "error": "missing pe_path or id"})
                continue
            safe_did = str(did).replace("/", "_").replace("\\", "_")
            d_out = out_dir / f"dlg_{idx}_{safe_did}"
            try:
                ref_png = instantiate_and_capture_dll_dialog(pe_p, did, d_out / "ref")
                ctrl_p.write_text(f"REQ:{idx}", encoding="utf-8")
                t_ack = time.time() + 2.0
                while time.time() < t_ack:
                    if ack_p.is_file() and ack_p.read_text(encoding="utf-8", errors="ignore").strip() == f"ACK:{idx}":
                        break
                    time.sleep(0.02)
                time.sleep(0.04)
                capture(d_out / "dut", exe_name=dut_exe.name, pid=proc.pid, area="client", method="printwindow")
                dut_png = d_out / "dut" / "capture.png"
                try:
                    cmd_compare(ref_png, dut_png, d_out / "diff")
                    metrics = json.loads((d_out / "diff" / "metrics.json").read_text(encoding="utf-8"))
                    ch_pct = float(metrics.get("percent", 100.0))
                    is_conv = int(metrics.get("changed", 1)) == 0
                    size_mm = False
                except SystemExit:
                    ch_pct = 100.0
                    is_conv = False
                    size_mm = True
                if is_conv:
                    converged_cnt += 1
                tested_cnt += 1
                pct_sum += ch_pct
                results.append({"idx": idx, "pe": pe_p.name, "id": did, "title": dlg.get("title", ""), "changed_pct": round(ch_pct, 2), "converged": is_conv, "size_mismatch": size_mm})
            except (Exception, SystemExit) as exc:
                failed_cnt += 1
                results.append({"idx": idx, "pe": pe_p.name, "id": did, "error": str(exc)})
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    avg_ch = round(pct_sum / max(1, tested_cnt), 2) if tested_cnt > 0 else 100.0
    rep = {
        "total_dialogs": len(dialogs),
        "tested_count": tested_cnt,
        "converged_count": converged_cnt,
        "failed_capture_count": failed_cnt,
        "avg_changed_pct": avg_ch,
        "results": results,
    }
    (out_dir / "batch_dialog_diff_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    return rep


def main():
    p = argparse.ArgumentParser(description="Headless Background Reference DLL Dialog vs Rust EXE Pixel Parity")
    p.add_argument("--pe", required=True, help="Original PE DLL with RT_DIALOG")
    p.add_argument("--dialog-id", type=int, help="Numeric dialog resource ID (e.g. 133)")
    p.add_argument("--dut-exe", help="Compiled Rust .exe to compare against")
    p.add_argument("--out", required=True, help="Output directory")
    p.add_argument("--auto-converge", action="store_true", help="Run smart_fix_advisor + DLU hints when diff > 0")
    p.add_argument("--batch-oracle-dump", action="store_true", help="Instantiate & capture all RT_DIALOGs in PE DLL")
    args = p.parse_args()
    if args.batch_oracle_dump:
        print(json.dumps(batch_oracle_dump(Path(args.pe), Path(args.out)), indent=2, ensure_ascii=False))
        return
    if args.dialog_id is None or not args.dut_exe:
        p.error("--dialog-id and --dut-exe are required unless --batch-oracle-dump is passed")
    run_visual_align(Path(args.pe), args.dialog_id, Path(args.dut_exe), Path(args.out), auto_converge=args.auto_converge)


if __name__ == "__main__":
    main()
