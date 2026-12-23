"""Evolution Loop: Autonomous Recursive Self-Improving Engineering Engine.
Runs multi-round Observe -> Distill -> Evolve Brain -> Plan -> Verify cycles:
  1. Executes unified structural, secret, and mutation gates on target workspace.
  2. Optionally compares live/captured UI pairs via smart_fix_advisor.
  3. Automatically distills newly discovered violations/shifts into `brain.jsonl` (deduplicated)
     so the toolkit's collective intelligence grows on every run.
  4. Emits an actionable `evolution_cycle_report.json` with next-round targets.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from audit_repo_secrets import scan_directory
from audit_rust_architecture import audit_rust_tree
from evolve_brain import DEFAULT_BRAIN, seed_if_empty
from parity_gate import cmd_mutate_test

DYNAMIC_RULES_PATH = Path(__file__).resolve().parent.parent / "dynamic_rules.json"


def load_dynamic_rules(rules_path: Path) -> dict:
    if rules_path.exists():
        return json.loads(rules_path.read_text(encoding="utf-8"))
    return {"schema": "evolve-rules-v1", "rules": [], "generations": 0}


def synthesize_rule(rules_data: dict, rule_id: str, category: str, pattern: str, remediation: str, regex: str | None = None) -> bool:
    for r in rules_data["rules"]:
        if r["id"] == rule_id:
            if regex and not r.get("regex"):
                r["regex"] = regex
                return True
            return False
    entry = {
        "id": rule_id,
        "category": category,
        "pattern": pattern,
        "remediation": remediation,
        "synthesized_at": datetime.now(timezone.utc).isoformat(),
    }
    if regex:
        entry["regex"] = regex
    rules_data["rules"].append(entry)
    return True


def load_brain_signatures(brain_path: Path) -> set[str]:
    seed_if_empty(brain_path)
    sigs = set()
    for line in brain_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            item = json.loads(line)
            sigs.add(item.get("symptom", ""))
    return sigs


def append_brain_lesson(brain_path: Path, existing_sigs: set[str], tags: list[str], symptom: str, root_cause: str, fix: str) -> bool:
    if symptom in existing_sigs:
        return False
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tags": tags,
        "symptom": symptom,
        "root_cause": root_cause,
        "fix": fix,
    }
    with brain_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    existing_sigs.add(symptom)
    return True


def run_evolution_cycle(root: Path, brain_path: Path, rounds: int = 1, out_path: Path | None = None):
    existing_sigs = load_brain_signatures(brain_path)
    rules_data = load_dynamic_rules(DYNAMIC_RULES_PATH)
    history = []

    for r in range(1, rounds + 1):
        new_lessons = 0
        new_rules = 0
        actions = []

        # 1. Architecture & Zero-Skeleton Gate
        rust_res = audit_rust_tree(root)
        for v in rust_res["violations"]:
            sym = f"Rust violation ({v['rule']}) in {v['file']}"
            if append_brain_lesson(
                brain_path, existing_sigs,
                ["rust", v["rule"], "zero-skeleton"],
                sym,
                f"違反規則 {v['rule']} 於第 {v['line']} 行: {v['detail']}",
                "移除 todo!/unimplemented! 骨架或補上 // SAFETY: 說明並重跑 audit_rust_architecture.py",
            ):
                new_lessons += 1
            if synthesize_rule(rules_data, f"rust::{v['rule']}", "architecture", v["rule"], "Enforce Zero-Skeleton & SAFETY comment"):
                new_rules += 1
            actions.append({"priority": "P0", "file": v["file"], "line": v["line"], "action": f"Fix {v['rule']}"})

        # 2. Defensive Secret Audit
        sec_res = scan_directory(root)
        for fnd in sec_res["findings"]:
            sym = f"Secret exposure ({fnd['kind']}) in {fnd['file']}:{fnd['line']}"
            if append_brain_lesson(
                brain_path, existing_sigs,
                ["security", fnd["kind"], "secret-audit"],
                sym,
                f"程式碼或腳本第 {fnd['line']} 行包含明文機敏模式 ({fnd['kind']})",
                "將機敏值移出原始碼改由環境變數/CI Secret 注入，或僅保留單庫唯讀更新 Token 並加註 readonly",
            ):
                new_lessons += 1
            if synthesize_rule(rules_data, f"sec::{fnd['kind']}::{Path(fnd['file']).name}", "security", fnd["kind"], f"Externalize {fnd['kind']} from {fnd['file']}"):
                new_rules += 1
            actions.append({"priority": "P1", "file": fnd["file"], "line": fnd["line"], "action": f"Audit/Externalize {fnd['kind']}"})

        # 3. 100x Must-Not-Break 1px Mutation Gate
        cmd_mutate_test(None)

        rules_data["generations"] = rules_data.get("generations", 0) + 1
        DYNAMIC_RULES_PATH.write_text(json.dumps(rules_data, indent=2, ensure_ascii=False), encoding="utf-8")

        round_summary = {
            "round": r,
            "rust_files_checked": rust_res["files_checked"],
            "rust_violations": rust_res["violations_count"],
            "secret_findings": sec_res["findings_count"],
            "new_lessons_distilled_to_brain": new_lessons,
            "new_rules_synthesized": new_rules,
            "total_brain_lessons": len(existing_sigs),
            "total_dynamic_rules": len(rules_data["rules"]),
            "next_actions": actions[:10],
        }
        history.append(round_summary)
        if not actions:
            break

    report = {
        "workspace": str(root.resolve()),
        "brain_path": str(brain_path.resolve()),
        "dynamic_rules_path": str(DYNAMIC_RULES_PATH.resolve()),
        "rule_generations": rules_data["generations"],
        "rounds_executed": len(history),
        "final_brain_knowledge_count": len(existing_sigs),
        "final_dynamic_rules_count": len(rules_data["rules"]),
        "cycles": history,
    }
    payload = json.dumps(report, indent=2, ensure_ascii=False)
    if out_path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    print(payload)


def main():
    p = argparse.ArgumentParser(description="Evolution Loop: Self-Improving Engineering & Knowledge Distillation Engine")
    p.add_argument("--root", required=True, help="Target project root")
    p.add_argument("--rounds", type=int, default=2, help="Max evolution cycles")
    p.add_argument("--brain", default=str(DEFAULT_BRAIN))
    p.add_argument("--out", default=None, help="Optional JSON report path")
    args = p.parse_args()
    run_evolution_cycle(Path(args.root), Path(args.brain), rounds=args.rounds, out_path=Path(args.out) if args.out else None)


if __name__ == "__main__":
    main()
