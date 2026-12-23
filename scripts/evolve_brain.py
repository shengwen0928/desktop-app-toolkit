"""Evolve Brain: Self-Evolving Engineering Memory & Lesson Recall (JSONL Knowledge Store).
Automatically records proven root-cause fixes (from reverse engineering, parity, WiX, security)
and retrieves matching solutions by keyword/error signature before debugging from scratch.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_BRAIN = Path(__file__).resolve().parent.parent / "brain.jsonl"


def seed_if_empty(brain_path: Path):
    if brain_path.exists() and brain_path.stat().st_size > 0:
        return
    seeds = [
        {
            "tags": ["wix", "zh-TW", "installer", "msi"],
            "symptom": "WiX v5 WXL 語系檔編譯報錯或無法選擇安裝路徑",
            "root_cause": "WXL 命名空間誤用舊版，或 UI 未綁定 WIXUI_INSTALLDIR + InstallDirDlg",
            "fix": "使用 xmlns='http://wixtoolset.org/schemas/v4/wxl' + Language='1028' Codepage='65001' + Property WIXUI_INSTALLDIR='INSTALLFOLDER'",
        },
        {
            "tags": ["capture", "printwindow", "maximized", "8px", "border"],
            "symptom": "Windows 最大化視窗截圖出現雙邊輪廓或 (-8, -8) 座標偏移",
            "root_cause": "GetWindowRect 在最大化時包含系統隱形 8px 調整邊框",
            "fix": "使用 capture_win.py --method printwindow --area client 自動鎖定 DPI (-4) 並裁切純客戶區",
        },
        {
            "tags": ["win32", "dlu", "dialog", "quick.rs"],
            "symptom": "復刻 Win32 對話框寬度或按鈕間距與原版對不上",
            "root_cause": "直接使用猜測像素值而非 DLL RT_DIALOG 資源 DLU 換算",
            "fix": "提取 .rsrc DIALOGEX 原始 DLU 座標，依 96 DPI 標準換算 DLU * 1.5 (如 211 DLU -> 316.5px)",
        },
        {
            "tags": ["auto-update", "msi", "silent", "splash"],
            "symptom": "自動更新跳出外部安裝視窗或導向瀏覽器下載",
            "root_cause": "msiexec 使用 /passive 且未在啟動畫面匯流進度條",
            "fix": "傳遞 quiet_msi=true (/qn)，透過 Arc<Mutex<Option<JobPhase>>> 在啟動單一進度條顯示進度",
        },
        {
            "tags": ["rea", "node", "version"],
            "symptom": "rea-agents 7.1.0 執行時報錯 Node.js 版本不足",
            "root_cause": "rea-agents 7.1.0 要求 Node ^22.23.4 || ^24.22.1 || >=26.12.1",
            "fix": "執行 winget upgrade OpenJS.NodeJS.LTS (v26.15.0) 後重跑 rea setup --yes --all-detected --skill",
        },
    ]
    brain_path.parent.mkdir(parents=True, exist_ok=True)
    with brain_path.open("w", encoding="utf-8") as f:
        for s in seeds:
            s["timestamp"] = datetime.now(timezone.utc).isoformat()
            f.write(json.dumps(s, ensure_ascii=False) + "\n")


def cmd_record(brain_path: Path, tags: list[str], symptom: str, root_cause: str, fix: str):
    seed_if_empty(brain_path)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tags": [t.strip().lower() for t in tags if t.strip()],
        "symptom": symptom,
        "root_cause": root_cause,
        "fix": fix,
    }
    with brain_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print(json.dumps({"status": "RECORDED", "entry": entry}, ensure_ascii=False))


def cmd_recall(brain_path: Path, query: str, top_k: int = 5):
    seed_if_empty(brain_path)
    terms = [t.lower() for t in query.split() if t.strip()]
    scored = []
    for line in brain_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        blob = " ".join(item.get("tags", []) + [item.get("symptom", ""), item.get("root_cause", ""), item.get("fix", "")]).lower()
        score = sum(2 if t in item.get("tags", []) else 1 for t in terms if t in blob)
        if score > 0:
            scored.append((score, item))
    scored.sort(reverse=True, key=lambda x: x[0])
    print(json.dumps({"query": query, "hits": [x[1] for x in scored[:top_k]]}, indent=2, ensure_ascii=False))


def main():
    p = argparse.ArgumentParser(description="Evolve Brain: Self-Evolving Engineering Memory")
    p.add_argument("--brain", default=str(DEFAULT_BRAIN))
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("record", help="Record a new root-cause fix into memory")
    pr.add_argument("--tags", required=True, help="Comma-separated tags")
    pr.add_argument("--symptom", required=True)
    pr.add_argument("--root-cause", required=True)
    pr.add_argument("--fix", required=True)

    pq = sub.add_parser("recall", help="Recall past solutions matching symptom/tags")
    pq.add_argument("--query", required=True)
    pq.add_argument("--top", type=int, default=5)

    args = p.parse_args()
    bp = Path(args.brain)
    if args.cmd == "record":
        cmd_record(bp, args.tags.split(","), args.symptom, args.root_cause, args.fix)
    elif args.cmd == "recall":
        cmd_recall(bp, args.query, args.top)


if __name__ == "__main__":
    main()
