"""Live Duel: Autonomous Dual-Window Capture + UIA + Shift/Color Advisor + Source Locator.
Runs against two live Windows applications (e.g., ref.exe vs dut.exe),
captures via PrintWindow or the real foreground screen, extracts top differing regions, runs sub-pixel
shift & color delta reversal, matches UIA controls, locates candidate Rust/source files,
and outputs an actionable Battle Report.
"""
import argparse
import ctypes
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path
from PIL import Image, ImageChops

from capture_win import capture
from parity_doctor import find_source_hits, rects_overlap
from smart_fix_advisor import analyze_region
from vision_diff import cmd_compare, load_png


def find_grid_hotspots(ref_im: Image.Image, act_im: Image.Image, tile_h: int = 120, tile_w: int = 240) -> list[dict]:
    d = ImageChops.difference(ref_im, act_im)
    rs, gs, bs, alpha = d.split()
    mask = ImageChops.lighter(ImageChops.lighter(rs, gs), ImageChops.lighter(bs, alpha))
    hotspots = []
    for y in range(0, ref_im.height, tile_h):
        for x in range(0, ref_im.width, tile_w):
            w = min(tile_w, ref_im.width - x)
            h = min(tile_h, ref_im.height - y)
            sub = mask.crop((x, y, x + w, y + h))
            changed = w * h - sub.histogram()[0]
            if changed > 0:
                bd = sub.getbbox()
                roi = [x + bd[0], y + bd[1], bd[2] - bd[0], bd[3] - bd[1]]
                hotspots.append({"changed": changed, "roi": roi})
    hotspots.sort(reverse=True, key=lambda item: item["changed"])
    return hotspots[:5]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _images_equal(left: Image.Image, right: Image.Image) -> bool:
    if left.size != right.size:
        return False
    delta = ImageChops.difference(left.convert("RGB"), right.convert("RGB"))
    return delta.getbbox() is None


def _crop_roi(image: Image.Image, roi: tuple[int, int, int, int]) -> Image.Image:
    x, y, width, height = roi
    if x < 0 or y < 0 or width <= 0 or height <= 0 or x + width > image.width or y + height > image.height:
        raise ValueError(f"ROI {roi} 超出擷取影像範圍 {image.size}")
    return image.crop((x, y, x + width, y + height))


def _parse_roi(value: str) -> tuple[int, int, int, int]:
    try:
        values = tuple(int(part.strip()) for part in value.split(","))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("ROI 格式須為 x,y,width,height 的整數") from exc
    if len(values) != 4 or values[2] <= 0 or values[3] <= 0:
        raise argparse.ArgumentTypeError("ROI 格式須為 x,y,width,height，且寬高大於 0")
    return values


def _activate_window(pid: int, hwnd: int, label: str) -> dict:
    """Activate one explicitly selected live window before taking its active-state capture."""
    if sys.platform != "win32":
        raise RuntimeError("--activate-windows 只適用 Windows")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.IsWindow.argtypes = [ctypes.c_void_p]
    user32.IsWindow.restype = ctypes.c_bool
    user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
    user32.IsWindowVisible.restype = ctypes.c_bool
    user32.IsIconic.argtypes = [ctypes.c_void_p]
    user32.IsIconic.restype = ctypes.c_bool
    user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
    user32.ShowWindow.restype = ctypes.c_bool
    user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
    user32.SetForegroundWindow.restype = ctypes.c_bool
    user32.BringWindowToTop.argtypes = [ctypes.c_void_p]
    user32.BringWindowToTop.restype = ctypes.c_bool
    user32.GetForegroundWindow.restype = ctypes.c_void_p
    user32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    user32.GetWindowThreadProcessId.restype = ctypes.c_ulong
    user32.AttachThreadInput.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_bool]
    user32.AttachThreadInput.restype = ctypes.c_bool
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentThreadId.restype = ctypes.c_ulong

    handle = ctypes.c_void_p(hwnd)
    if not user32.IsWindow(handle) or not user32.IsWindowVisible(handle):
        raise RuntimeError(f"{label} HWND {hwnd} 不是有效可見視窗")
    owner = ctypes.c_ulong()
    user32.GetWindowThreadProcessId(handle, ctypes.byref(owner))
    if owner.value != pid:
        raise RuntimeError(f"{label} HWND {hwnd} 屬於 PID {owner.value}，指定 PID 為 {pid}")
    if user32.IsIconic(handle):
        user32.ShowWindow(handle, 9)  # SW_RESTORE
    current_thread = kernel32.GetCurrentThreadId()
    foreground_handle = ctypes.c_void_p(user32.GetForegroundWindow())
    foreground_owner = ctypes.c_ulong()
    foreground_thread = user32.GetWindowThreadProcessId(foreground_handle, ctypes.byref(foreground_owner)) if foreground_handle.value else 0
    target_thread = user32.GetWindowThreadProcessId(handle, ctypes.byref(owner))
    attached_threads = []
    for thread_id in dict.fromkeys((foreground_thread, target_thread)):
        if thread_id and thread_id != current_thread and user32.AttachThreadInput(current_thread, thread_id, True):
            attached_threads.append(thread_id)
    user32.BringWindowToTop(handle)
    user32.SetForegroundWindow(handle)
    deadline = time.monotonic() + 5.0
    try:
        while time.monotonic() < deadline:
            foreground = int(user32.GetForegroundWindow() or 0)
            if foreground == hwnd:
                return {"requested_pid": pid, "requested_hwnd": hwnd, "foreground_hwnd": foreground,
                        "activated": True, "captured_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            time.sleep(0.05)
        foreground = int(user32.GetForegroundWindow() or 0)
        raise RuntimeError(f"{label} 無法取得前景焦點：要求 HWND {hwnd}，實際前景 HWND {foreground}")
    finally:
        for thread_id in reversed(attached_threads):
            user32.AttachThreadInput(current_thread, thread_id, False)


def _capture_uia(script: Path, out_path: Path, process_name: str | None,
                 process_id: int | None, hwnd: int | None) -> dict:
    cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Out", str(out_path)]
    if process_name:
        cmd.extend(["-ProcessName", process_name])
    if process_id is not None:
        cmd.extend(["-ProcessId", str(process_id)])
    if hwnd is not None:
        cmd.extend(["-Hwnd", str(hwnd)])
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    if result.returncode != 0 or not out_path.exists():
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"UIA 擷取失敗 ({out_path.parent.name}): {detail or f'exit {result.returncode}'}")
    snapshot = json.loads(out_path.read_text(encoding="utf-8-sig"))
    if process_id is not None and int(snapshot.get("pid", -1)) != process_id:
        raise RuntimeError(f"UIA PID 不符: 要求 {process_id}，實際 {snapshot.get('pid')}")
    if hwnd is not None and int(snapshot.get("hwnd", -1)) != hwnd:
        raise RuntimeError(f"UIA HWND 不符: 要求 {hwnd}，實際 {snapshot.get('hwnd')}")
    snapshot["evidence_path"] = str(out_path.resolve())
    snapshot["evidence_sha256"] = _sha256(out_path)
    return snapshot


def _overlapping_controls(nodes: list[dict], meta: dict, roi: list[int]) -> list[dict]:
    ox, oy = meta["bounds_ltrb"][0], meta["bounds_ltrb"][1]
    screen_roi = [roi[0] + ox, roi[1] + oy, roi[2], roi[3]]
    found = []
    for node in nodes:
        rect = node.get("rect")
        if rect and len(rect) == 4 and rect[2] > 0 and rect[3] > 0 and rects_overlap(screen_roi, rect):
            found.append({"area": rect[2] * rect[3], "node": node})
    found.sort(key=lambda item: item["area"])
    return [item["node"] for item in found[:3]]


def run_duel(ref_exe: str | None, dut_exe: str | None, out_dir: Path,
             src_root: Path | None = None, capture_uia: bool = False,
             ref_pid: int | None = None, dut_pid: int | None = None,
             ref_hwnd: int | None = None, dut_hwnd: int | None = None,
             stable_check: int = 2, area: str = "frame", allow_unstable: bool = False,
             activate_windows: bool = False, capture_method: str = "printwindow",
             roi: tuple[int, int, int, int] | None = None,
             ref_roi: tuple[int, int, int, int] | None = None,
             dut_roi: tuple[int, int, int, int] | None = None):
    if not (ref_exe or ref_pid or ref_hwnd) or not (dut_exe or dut_pid or dut_hwnd):
        raise ValueError("原版與候選版各自至少要指定 --*-exe、--*-pid 或 --*-hwnd")
    ref_dir = out_dir / "ref"
    dut_dir = out_dir / "dut"
    diff_dir = out_dir / "diff"

    if activate_windows and not all((ref_pid, dut_pid, ref_hwnd, dut_hwnd)):
        raise ValueError("--activate-windows 必須同時指定 --ref-pid、--ref-hwnd、--dut-pid、--dut-hwnd")
    if roi is not None and (ref_roi is not None or dut_roi is not None):
        raise ValueError("--roi 不可與 --ref-roi 或 --dut-roi 同時使用")
    if (ref_roi is None) != (dut_roi is None):
        raise ValueError("--ref-roi 與 --dut-roi 必須成對指定")
    side_rois = {"ref": ref_roi or roi, "dut": dut_roi or roi}
    if side_rois["ref"] is not None and side_rois["ref"][2:] != side_rois["dut"][2:]:
        raise ValueError("參考端與候選端 ROI 的寬高必須相同")
    if capture_method == "screen" and not activate_windows:
        raise ValueError("--capture-method screen 必須搭配 --activate-windows 與精確 PID/HWND，確保擷取的是指定前景視窗")
    uia_script = Path(__file__).resolve().parent / "uia_snapshot.ps1"

    def capture_side(label: str, folder: Path, exe: str | None, pid: int | None,
                     hwnd: int | None) -> tuple[dict, dict | None, dict | None]:
        activation = _activate_window(pid, hwnd, label) if activate_windows else None
        side_roi = side_rois[label]
        sample_paths = []
        sample_metas = []
        sample_count = stable_check if side_roi is not None else 1
        for index in range(sample_count):
            sample_folder = folder if index == 0 else folder / "samples" / f"{index + 1:02d}"
            sample_meta = capture(
                sample_folder, exe_name=exe, pid=pid, hwnd=hwnd, area=area, method=capture_method,
                stable_check=1 if side_roi is not None else stable_check,
                allow_unstable=allow_unstable, quiet=index > 0,
            )
            sample_metas.append(sample_meta)
            sample_paths.append(sample_folder / "capture.png")
        meta = json.loads((folder / "capture.json").read_text(encoding="utf-8"))
        if side_roi is None:
            meta["roi_stable"] = bool(stable_check >= 2 and meta.get("stable"))
            meta["roi_stability_captures"] = int(meta.get("stable_check_captures", 1))
            meta["comparison_stability_sufficient"] = stable_check >= 2
            meta["comparison_roi_xywh"] = None
        else:
            samples = [load_png(path) for path in sample_paths]
            cropped_samples = [_crop_roi(sample, side_roi) for sample in samples]
            same_target = all(
                item.get("pid") == sample_metas[0].get("pid")
                and item.get("hwnd") == sample_metas[0].get("hwnd")
                and item.get("foreground")
                for item in sample_metas
            )
            enough_samples = len(samples) >= 2
            roi_stable = enough_samples and same_target and all(_images_equal(cropped_samples[0], item) for item in cropped_samples[1:])
            frame_stable = enough_samples and same_target and all(_images_equal(samples[0], item) for item in samples[1:])
            meta.update({
                "stable": frame_stable,
                "stable_check_captures": len(samples),
                "roi_stable": roi_stable,
                "roi_stability_captures": len(cropped_samples),
                "comparison_stability_sufficient": enough_samples,
                "comparison_roi_xywh": list(side_roi),
                "sample_sha256": [item.get("sha256") for item in sample_metas],
            })
            (folder / "capture.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        if activation is not None:
            meta["activation"] = activation
            (folder / "capture.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        snapshot = _capture_uia(uia_script, folder / "uia.json", meta["exe"], int(meta["pid"]), int(meta["hwnd"])) if capture_uia else None
        return meta, snapshot, activation

    ref_meta, ref_uia, ref_activation = capture_side("ref", ref_dir, ref_exe, ref_pid, ref_hwnd)
    dut_meta, dut_uia, dut_activation = capture_side("dut", dut_dir, dut_exe, dut_pid, dut_hwnd)

    ref_png = ref_dir / "capture.png"
    dut_png = dut_dir / "capture.png"
    ref_compare_png = ref_png
    dut_compare_png = dut_png

    selection_errors = []
    for label, meta, pid, hwnd in (("ref", ref_meta, ref_pid, ref_hwnd), ("dut", dut_meta, dut_pid, dut_hwnd)):
        if pid is not None and int(meta.get("pid", -1)) != pid:
            selection_errors.append(f"{label} PID 要求 {pid}，實際 {meta.get('pid')}")
        if hwnd is not None and int(meta.get("hwnd", -1)) != hwnd:
            selection_errors.append(f"{label} HWND 要求 {hwnd}，實際 {meta.get('hwnd')}")
        if pid is None and hwnd is None and int(meta.get("candidate_windows", 0)) > 1:
            selection_errors.append(f"{label} selector 命中 {meta['candidate_windows']} 個視窗；請指定 PID 或 HWND")

    uia_summary = None
    if capture_uia:
        uia_summary = {
            "ref": {"path": ref_uia["evidence_path"], "sha256": ref_uia["evidence_sha256"],
                    "pid": ref_uia["pid"], "hwnd": ref_uia["hwnd"], "node_count": ref_uia["nodeCount"]},
            "dut": {"path": dut_uia["evidence_path"], "sha256": dut_uia["evidence_sha256"],
                    "pid": dut_uia["pid"], "hwnd": dut_uia["hwnd"], "node_count": dut_uia["nodeCount"]},
        }

    if selection_errors:
        report = {
            "status": "TARGET_SELECTION_INVALID",
            "selection_errors": selection_errors,
            "ref_capture": ref_meta,
            "dut_capture": dut_meta,
            "uia": uia_summary,
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "duel_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    ref_im = load_png(ref_png)
    dut_im = load_png(dut_png)
    comparison_roi = None
    if side_rois["ref"] is not None:
        ref_im = _crop_roi(ref_im, side_rois["ref"])
        dut_im = _crop_roi(dut_im, side_rois["dut"])
        ref_compare_png = ref_dir / "comparison.png"
        dut_compare_png = dut_dir / "comparison.png"
        ref_im.save(ref_compare_png)
        dut_im.save(dut_compare_png)
        comparison_roi = list(roi) if roi is not None else None

    if ref_im.size != dut_im.size:
        report = {
            "status": "SIZE_MISMATCH",
            "ref_size": list(ref_im.size),
            "dut_size": list(dut_im.size),
            "ref_capture": ref_meta,
            "dut_capture": dut_meta,
            "uia": uia_summary,
            "message": f"擷取區域尺寸不同 ({ref_im.size} vs {dut_im.size})，請先對齊視窗大小或選擇相同的 area。",
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "duel_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    cmd_compare(ref_compare_png, dut_compare_png, diff_dir)
    metrics = json.loads((diff_dir / "metrics.json").read_text(encoding="utf-8"))

    hotspots = find_grid_hotspots(ref_im, dut_im)
    enriched = []
    for hs in hotspots:
        adv = analyze_region(ref_im, dut_im, hs["roi"])
        ref_control_roi = hs["roi"]
        dut_control_roi = hs["roi"]
        if side_rois["ref"] is not None:
            ref_control_roi = [hs["roi"][0] + side_rois["ref"][0], hs["roi"][1] + side_rois["ref"][1], hs["roi"][2], hs["roi"][3]]
            dut_control_roi = [hs["roi"][0] + side_rois["dut"][0], hs["roi"][1] + side_rois["dut"][1], hs["roi"][2], hs["roi"][3]]
        ref_controls = _overlapping_controls(ref_uia.get("nodes", []), ref_meta, ref_control_roi) if ref_uia else []
        dut_controls = _overlapping_controls(dut_uia.get("nodes", []), dut_meta, dut_control_roi) if dut_uia else []

        def describe(nodes: list[dict], locate_source: bool = False) -> list[dict]:
            rows = []
            for node in nodes:
                hits = find_source_hits(src_root, [node.get("automationId", ""), node.get("name", "")], limit=2) if locate_source and src_root else []
                rows.append({"name": node.get("name"), "control": node.get("control"),
                             "automation_id": node.get("automationId"), "rect": node.get("rect"),
                             "source_hits": hits})
            return rows

        enriched.append({
            "changed_pixels": hs["changed"],
            "comparison_roi_xywh": hs["roi"],
            "capture_roi_xywh": {"ref": ref_control_roi, "dut": dut_control_roi},
            "shift_and_color": adv,
            "uia_controls": {"ref": describe(ref_controls), "dut": describe(dut_controls, locate_source=True)},
        })

    focus_matched = bool(ref_meta.get("foreground")) == bool(dut_meta.get("foreground"))
    captures_stable = bool(ref_meta.get("stable")) and bool(dut_meta.get("stable"))
    comparison_stable = bool(ref_meta.get("roi_stable")) and bool(dut_meta.get("roi_stable"))
    status = metrics["status"]
    if not focus_matched:
        status = "FOCUS_STATE_MISMATCH"
    elif not comparison_stable:
        status = "UNSTABLE_CAPTURE"
    warnings = []
    if not focus_matched:
        warnings.append("雙端擷取時前景焦點狀態不同；像素差異不得解讀為同狀態視覺差異。")
    if not comparison_stable:
        warnings.append("比較範圍至少一側連續擷取不穩；像素差異僅是單次樣本，不能作為視覺等價結論。")
    warnings.append("工具未核實兩端的文件、選取物件、面板與應用設定是否相同；應用狀態可比性仍未確認。")
    report = {
        "status": status,
        "pixel_status": metrics["status"],
        "focus_matched": focus_matched,
        "captures_stable": captures_stable,
        "comparison_stable": comparison_stable,
        "capture_comparable": focus_matched and comparison_stable,
        "comparison_roi_xywh": comparison_roi,
        "comparison_rois_xywh": {label: list(value) for label, value in side_rois.items()} if side_rois["ref"] is not None else None,
        "comparison_size": list(ref_im.size),
        "comparison_scope_note": "穩定與差異只涵蓋指定畫素範圍；不能據此推論整個應用或功能等價。",
        "state_comparable": False,
        "state_warning": "；".join(warnings),
        "activation": {"ref": ref_activation, "dut": dut_activation} if activate_windows else None,
        "capture_method": capture_method,
        "ref_exe": ref_meta["exe"],
        "dut_exe": dut_meta["exe"],
        "pixels_total": metrics["pixels"],
        "pixels_changed": metrics["changed"],
        "diff_percent": round(metrics["percent"], 4),
        "html_viewer": str((diff_dir / "index.html").resolve()),
        "ref_capture": ref_meta,
        "dut_capture": dut_meta,
        "uia": uia_summary,
        "top_hotspots": enriched,
    }
    (out_dir / "duel_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description="Live Duel: Dual-Window Autonomous Parity Battle Engine")
    p.add_argument("--ref-exe", default=None, help="Reference executable name (e.g. ref.exe)")
    p.add_argument("--dut-exe", default=None, help="Candidate executable name (e.g. dut.exe)")
    p.add_argument("--ref-pid", type=int, default=None, help="Exact reference process ID")
    p.add_argument("--dut-pid", type=int, default=None, help="Exact candidate process ID")
    p.add_argument("--ref-hwnd", type=int, default=None, help="Exact reference top-level window handle")
    p.add_argument("--dut-hwnd", type=int, default=None, help="Exact candidate top-level window handle")
    p.add_argument("--stable-check", type=int, default=2, choices=range(1, 11), metavar="N",
                   help="Capture each live window N times and require stable pixels (default: 2)")
    p.add_argument("--area", choices=("frame", "client"), default="frame",
                   help="Compare complete window frames (default) or client areas only")
    p.add_argument("--roi", type=_parse_roi, default=None, metavar="X,Y,W,H",
                   help="Additionally compare this pixel rectangle relative to each captured frame; full captures remain preserved")
    p.add_argument("--ref-roi", type=_parse_roi, default=None, metavar="X,Y,W,H",
                   help="Reference-side pixel rectangle; must be paired with --dut-roi and have matching dimensions")
    p.add_argument("--dut-roi", type=_parse_roi, default=None, metavar="X,Y,W,H",
                   help="Candidate-side pixel rectangle; must be paired with --ref-roi and have matching dimensions")
    p.add_argument("--capture-method", choices=("printwindow", "screen"), default="printwindow",
                   help="Capture using PrintWindow (background; may omit child/layered surfaces) or actual screen pixels (requires --activate-windows)")
    p.add_argument("--allow-unstable", action="store_true",
                   help="Continue with real captures if pixels change between captures; stable=false remains in evidence")
    p.add_argument("--activate-windows", action="store_true",
                   help="Activate each explicitly PID/HWND-selected window before its real capture, so focus-dependent UI matches")
    p.add_argument("--out", required=True, help="Output directory for duel artifacts & duel_report.json")
    p.add_argument("--src", default=None, help="Optional candidate source code root for auto-location")
    p.add_argument("--with-uia", action="store_true", help="Capture both UIA trees and map candidate controls to source")
    args = p.parse_args()
    if not (args.ref_exe or args.ref_pid or args.ref_hwnd):
        p.error("Specify at least one of --ref-exe, --ref-pid, or --ref-hwnd")
    if not (args.dut_exe or args.dut_pid or args.dut_hwnd):
        p.error("Specify at least one of --dut-exe, --dut-pid, or --dut-hwnd")
    run_duel(args.ref_exe, args.dut_exe, Path(args.out), Path(args.src) if args.src else None,
             capture_uia=args.with_uia, ref_pid=args.ref_pid, dut_pid=args.dut_pid,
             ref_hwnd=args.ref_hwnd, dut_hwnd=args.dut_hwnd, stable_check=args.stable_check,
             area=args.area, allow_unstable=args.allow_unstable, activate_windows=args.activate_windows,
             capture_method=args.capture_method, roi=args.roi,
             ref_roi=args.ref_roi, dut_roi=args.dut_roi)


if __name__ == "__main__":
    main()
