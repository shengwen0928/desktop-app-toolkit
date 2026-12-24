#!/usr/bin/env python3
"""Generic Command-Alias Parity Auditor.

100% portable (zero hardcoded paths). Audits a real target-application command
alias file (such as AutoCAD `.pgp` `ALIAS, *COMMAND` tables or JSON alias maps)
against the Rust port's live command catalog (from `--cli-cmd` or `--commands-json`)
to measure real alias resolution coverage and surface exact near-miss aliases
(e.g. `-ATTDEF` when `attdef` already exists) that can be wired immediately.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


def parse_pgp_aliases(path: Path) -> Tuple[List[Dict[str, str]], int]:
    """Parse standard `.pgp` `ALIAS, *COMMAND` lines; returns (aliases, external_cmd_count)."""
    text = path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
    aliases: List[Dict[str, str]] = []
    external_cmds = 0
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if "," not in line:
            continue
        left, right = line.split(",", 1)
        alias = left.strip()
        rhs = right.strip()
        if not alias or not rhs:
            continue
        if rhs.startswith("*"):
            target = rhs[1:].strip()
            if target:
                aliases.append({"line": str(idx), "alias": alias, "target": target})
        else:
            external_cmds += 1
    return aliases, external_cmds


def load_aliases(path: Path) -> Tuple[List[Dict[str, str]], int]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        out: List[Dict[str, str]] = []
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(k, str) and isinstance(v, str):
                    al = k.strip()
                    tgt = v.strip().lstrip("*").strip()
                    if al and tgt:
                        out.append({"line": "0", "alias": al, "target": tgt})
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and isinstance(item.get("alias"), str) and isinstance(item.get("command"), str):
                    al = item["alias"].strip()
                    tgt = item["command"].strip().lstrip("*").strip()
                    if al and tgt:
                        out.append({"line": "0", "alias": al, "target": tgt})
        else:
            raise ValueError("JSON alias file must be an object or a list of {alias, command} objects")
        return out, 0
    return parse_pgp_aliases(path)


def load_commands_catalog(commands_json: Optional[Path], cli_cmd: str) -> Tuple[Set[str], Dict[str, str]]:
    """Return (all_known_lower_names, lower_name -> canonical_id)."""
    if commands_json is not None:
        raw_text = commands_json.read_text(encoding="utf-8-sig")
    else:
        tokens = shlex.split(cli_cmd, posix=False)
        tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
        if not tokens:
            raise ValueError("CLI command (--cli-cmd) must not be empty")
        proc = subprocess.run(tokens, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"CLI command failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
        raw_text = proc.stdout.lstrip("\ufeff")

    data = json.loads(raw_text)
    if not isinstance(data, list):
        raise ValueError("Commands catalog JSON must be a list of command objects")

    known: Set[str] = set()
    to_id: Dict[str, str] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        cid = entry.get("id")
        if isinstance(cid, str) and cid.strip():
            low = cid.strip().lower()
            known.add(low)
            to_id[low] = cid.strip()
            for al in entry.get("aliases") or []:
                if isinstance(al, str) and al.strip():
                    al_low = al.strip().lower()
                    known.add(al_low)
                    to_id[al_low] = cid.strip()
    return known, to_id


def audit_aliases(
    alias_file: Path,
    commands_json: Optional[Path] = None,
    cli_cmd: str = "",
) -> Dict[str, Any]:
    aliases, external_cmds = load_aliases(alias_file)
    known, to_id = load_commands_catalog(commands_json, cli_cmd)

    resolved: List[Dict[str, str]] = []
    unresolved: List[Dict[str, str]] = []
    near_misses: List[Dict[str, str]] = []

    for row in aliases:
        target_low = row["target"].lower()
        if target_low in known:
            resolved.append({**row, "canonical_id": to_id[target_low]})
            continue
        # Detect dash-prefixed near-misses (e.g. `-ATTDEF` when `attdef` exists) or stripped-dash variants
        alt = target_low[1:] if target_low.startswith("-") else f"-{target_low}"
        if alt in known:
            near_misses.append({**row, "suggested_id": to_id[alt], "reason": "dash_prefix_variant"})
        unresolved.append(row)

    total = len(aliases)
    return {
        "alias_file": str(alias_file),
        "external_commands_skipped": external_cmds,
        "total_aliases": total,
        "resolved_count": len(resolved),
        "unresolved_count": len(unresolved),
        "resolution_pct": round((len(resolved) / total) * 100.0, 2) if total else 0.0,
        "near_miss_count": len(near_misses),
        "near_misses": near_misses,
        "unresolved_sample": unresolved[:40],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generic Command-Alias Parity Auditor (.pgp / .json vs live CLI commands).")
    parser.add_argument("--alias-file", required=True, help="Original app alias file (.pgp or .json).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--commands-json", help="Path to target app commands catalog JSON.")
    group.add_argument("--cli-cmd", help='CLI command that prints commands JSON, e.g. "app-cli commands".')
    parser.add_argument("--fail-on-near-miss", action="store_true", help="Exit 1 if any dash-prefix near-miss aliases remain.")
    parser.add_argument("--min-resolution-pct", type=float, default=-1.0, help="Exit 1 if resolution_pct is below this threshold.")
    parser.add_argument("--output-report", default="", help="Optional JSON report output path.")
    args = parser.parse_args(argv)

    alias_path = Path(args.alias_file)
    if not alias_path.is_file():
        print(f"error: alias file not found: {alias_path}", file=sys.stderr)
        return 2

    cmds_path = Path(args.commands_json) if args.commands_json else None
    if cmds_path is not None and not cmds_path.is_file():
        print(f"error: commands JSON not found: {cmds_path}", file=sys.stderr)
        return 2

    try:
        report = audit_aliases(alias_path, commands_json=cmds_path, cli_cmd=args.cli_cmd or "")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output_report:
        out = Path(args.output_report)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if args.fail_on_near_miss and report["near_miss_count"] > 0:
        return 1
    if args.min_resolution_pct >= 0.0 and report["resolution_pct"] < args.min_resolution_pct:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
