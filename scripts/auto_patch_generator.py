"""Auto Patch Generator: Synthesizes concrete code-fix plans from Cross-Boundary Diagnostics.
Combines:
  - Binary PE DLU specs (spec_to_code_reconciler)
  - Visual Shift & Color deltas (smart_fix_advisor)
  - Evolve Brain historical solutions (evolve_brain)
Outputs an actionable Markdown & JSON patch plan pointing to exact files, lines, and target constants.
"""
import argparse
import json
from pathlib import Path

from evolve_brain import DEFAULT_BRAIN, seed_if_empty
from spec_to_code_reconciler import reconcile


def recall_hints(brain_path: Path, keywords: list[str]) -> list[dict]:
    seed_if_empty(brain_path)
    hits = []
    for line in brain_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        blob = " ".join(item.get("tags", []) + [item.get("symptom", "")]).lower()
        if any(k.lower() in blob for k in keywords):
            hits.append(item)
    return hits[:5]


def generate_patch_plan(pe_path: Path, src_file: Path, dialog_id: str | None, out_md: Path, brain_path: Path = DEFAULT_BRAIN) -> dict:
    rec = reconcile(pe_path, src_file, dialog_id_filter=dialog_id, brain_path=brain_path)
    hints = recall_hints(brain_path, ["dlu", src_file.name, "win32"])

    lines = [
        f"# 自動修復對標計畫：`{src_file.name}` vs `{pe_path.name}`",
        "",
        f"- **來源二進位檔**：`{pe_path}`",
        f"- **目標原始碼**：`{src_file}`",
        f"- **新蒸餾記憶條目**：`{rec['new_lessons_distilled']}`",
        "",
    ]

    for dlg in rec["dialogs"]:
        lines.append(f"## 對話框 `{dlg['resource_id']}` (預期 {dlg['dialog_px96_wh'][0]}×{dlg['dialog_px96_wh'][1]} px)")
        if dlg["font"]:
            lines.append(f"- **字型規格**：`{dlg['font']['face']}` `{dlg['font']['size_pt']}pt`")
        lines.append(f"- **控制項對齊進度**：`{dlg['controls_matched_in_code']} / {dlg['controls_total']}`")
        if dlg["missing_control_dims"]:
            lines.append("")
            lines.append("### 建議對齊之 Rust/egui 目標尺寸（DLU × 1.5）")
            lines.append("| 控制項 ID | 文字標籤 | 目標寬度 (px) | 目標高度 (px) |")
            lines.append("|---|---|---:|---:|")
            for m in dlg["missing_control_dims"]:
                lines.append(f"| `{m['control_id']}` | {m['text'] or '(清單/容器)'} | `{m['expected_px96_wh'][0]}` | `{m['expected_px96_wh'][1]}` |")
        lines.append("")

    if hints:
        lines.append("## 歷史進化記憶召回（Evolve Brain）")
        for h in hints:
            lines.append(f"- **{h['symptom']}** -> {h['fix']}")

    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(lines), encoding="utf-8")
    return {"status": "GENERATED", "out_md": str(out_md), "dialogs_checked": rec["dialogs_checked"], "new_lessons": rec["new_lessons_distilled"]}


def main():
    p = argparse.ArgumentParser(description="Auto Patch Generator from Binary DLU & Brain")
    p.add_argument("--pe", required=True)
    p.add_argument("--src", required=True)
    p.add_argument("--dialog", default=None)
    p.add_argument("--out", required=True, help="Output patch_plan.md path")
    args = p.parse_args()
    res = generate_patch_plan(Path(args.pe), Path(args.src), args.dialog, Path(args.out))
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
