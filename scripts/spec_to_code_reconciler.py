"""Spec-to-Code Reconciler (Deep Binary .rsrc x Source Code Cross-Boundary Verifier).
Directly extracts ground-truth DLU/96-DPI pixel dimensions and fonts from a shipped
Windows PE (.dll/.exe), scans the target Rust/egui source file for hardcoded numeric
dimensions, and reconciles discrepancies automatically — feeding newly discovered
deltas into `brain.jsonl`.
"""
import argparse
import json
import re
from pathlib import Path

from deep_pe_rsrc_extractor import extract_pe_resources
from evolve_brain import DEFAULT_BRAIN
from evolution_loop import append_brain_lesson, load_brain_signatures

FLOAT_LIT_RE = re.compile(r"\b(\d{2,4}\.\d+)\b")


def extract_code_numbers(src_file: Path) -> list[dict]:
    hits = []
    for lineno, line in enumerate(src_file.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        for m in FLOAT_LIT_RE.finditer(line):
            hits.append({"line": lineno, "value": float(m.group(1)), "snippet": line.strip()[:80]})
    return hits


def reconcile(pe_path: Path, src_file: Path, dialog_id_filter: str | None = None, brain_path: Path = DEFAULT_BRAIN) -> dict:
    pe_data = extract_pe_resources(pe_path)
    code_nums = extract_code_numbers(src_file)
    code_val_set = {round(x["value"], 1) for x in code_nums}

    existing_sigs = load_brain_signatures(brain_path)
    reconciled_dialogs = []
    distilled = 0

    for dlg in pe_data["dialogs"]:
        if dialog_id_filter and dialog_id_filter not in dlg["resource_id"]:
            continue
        dlg_w, dlg_h = dlg["px96_xywh"][2], dlg["px96_xywh"][3]
        ctrl_checks = []
        matched_count = 0
        missing_dims = []

        for c in dlg["controls"]:
            cw, ch = c["px96_xywh"][2], c["px96_xywh"][3]
            w_found = round(cw, 1) in code_val_set
            h_found = round(ch, 1) in code_val_set
            if w_found or h_found:
                matched_count += 1
            elif cw >= 20.0:
                missing_dims.append({"control_id": c["id"], "text": c["text"], "expected_px96_wh": [cw, ch]})
            ctrl_checks.append({
                "id": c["id"],
                "text": c["text"],
                "expected_px96_xywh": c["px96_xywh"],
                "w_in_code": w_found,
                "h_in_code": h_found,
            })

        if missing_dims:
            sym = f"DLU spec mismatch in {pe_path.name} {dlg['resource_id']} vs {src_file.name}"
            if append_brain_lesson(
                brain_path, existing_sigs,
                ["dlu", "pe-reconcile", src_file.name],
                sym,
                f"原版資源 {dlg['resource_id']} 預期尺寸 {missing_dims[0]['expected_px96_wh']} 未出現在 {src_file.name}",
                f"依 deep_pe_rsrc_extractor 輸出將 {src_file.name} 控制項對齊至 {missing_dims[0]['expected_px96_wh']}",
            ):
                distilled += 1

        reconciled_dialogs.append({
            "resource_id": dlg["resource_id"],
            "dialog_px96_wh": [dlg_w, dlg_h],
            "font": dlg["font"],
            "controls_total": dlg["control_count"],
            "controls_matched_in_code": matched_count,
            "missing_control_dims": missing_dims[:8],
        })

    return {
        "pe_file": str(pe_path),
        "source_file": str(src_file),
        "dialogs_checked": len(reconciled_dialogs),
        "new_lessons_distilled": distilled,
        "dialogs": reconciled_dialogs,
    }


def main():
    p = argparse.ArgumentParser(description="Spec-to-Code Reconciler: Binary PE DLU vs Source Code")
    p.add_argument("--pe", required=True, help="Reference PE (.dll/.exe)")
    p.add_argument("--src", required=True, help="Target Rust/UI source file")
    p.add_argument("--dialog", default=None, help="Optional resource_id filter (e.g. #133)")
    args = p.parse_args()
    res = reconcile(Path(args.pe), Path(args.src), dialog_id_filter=args.dialog)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
