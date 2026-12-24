#!/usr/bin/env python3
"""Export raw Ghidra p-code for a list of selected functions in one native binary.

The batch runs one function at a time against an existing Ghidra project and
checkpoints a source/tool/output-hash-bound route manifest after every entry.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
SINGLE_RUNNER = SCRIPT_DIR / "analyze_native_raw_pcode_with_ghidra.py"
GHIDRA_SCRIPT = SCRIPT_DIR / "ghidra" / "ExportNativeRawPcode.java"
TOOLKIT_ENTRY = SCRIPT_DIR / "toolkit.py"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def load_entries(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.casefold() == ".json":
        payload = json.loads(text)
        if isinstance(payload, list):
            values = payload
        elif isinstance(payload, dict) and isinstance(payload.get("entries"), list):
            values = payload["entries"]
        else:
            raise ValueError("entry JSON must be an array or an object with an entries array")
    else:
        values = [line.strip() for line in text.splitlines() if line.strip()]

    entries: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, (str, int)):
            raise ValueError(f"entry must be a hexadecimal string or integer: {value!r}")
        entry = str(value).strip().removeprefix("0x").removeprefix("0X").lower()
        if not re.fullmatch(r"[0-9a-f]+", entry):
            raise ValueError(f"invalid function entry: {value!r}")
        if entry in seen:
            raise ValueError(f"duplicate function entry: {entry}")
        seen.add(entry)
        entries.append(entry)
    if not entries:
        raise ValueError("entry list is empty")
    return entries


def output_record(path: Path, output_root: Path) -> dict[str, Any]:
    return {
        "path": path.relative_to(output_root).as_posix(),
        "size_bytes": path.stat().st_size,
        "sha256": sha256(path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--entries", required=True, type=Path, help="JSON array/object or newline-separated function entries")
    parser.add_argument("--output-root", required=True, type=Path, help="Existing unpacked output root; per-entry outputs are new child directories")
    parser.add_argument("--supporting-file", action="append", default=[], type=Path, help="Additional existing evidence file under output-root; may be repeated")
    parser.add_argument("--manifest", required=True, type=Path, help="New toolkit-extraction-run-v1 JSON route manifest")
    parser.add_argument("--project-dir", required=True, type=Path, help="Existing Ghidra project directory")
    parser.add_argument("--project-name", required=True)
    parser.add_argument(
        "--ghidra-install",
        type=Path,
        default=Path(os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME") or "ghidra"),
        help="Ghidra installation directory (or set GHIDRA_INSTALL_DIR / GHIDRA_HOME)",
    )
    parser.add_argument("--max-memory", default="2G")
    parser.add_argument("--run-id", help="Optional stable route run id")
    args = parser.parse_args()

    if not re.fullmatch(r"[1-9][0-9]*[KMG]", args.max_memory):
        parser.error("max-memory must look like 512M, 2G, or 8192K")
    try:
        source_root = args.source_root.resolve(strict=True)
        binary = args.binary.resolve(strict=True)
        binary.relative_to(source_root)
        output_root = args.output_root.resolve(strict=True)
    except (OSError, ValueError) as error:
        parser.error(f"source/binary/output roots are invalid or overlap: {error}")
    if not output_root.is_dir():
        parser.error("output-root must be an existing directory")
    if output_root == source_root or source_root in output_root.parents or output_root in source_root.parents:
        parser.error("source-root and output-root must not overlap")
    if binary.suffix.casefold() in {".exe", ".dll", ".arx", ".crx", ".dbx", ".xmx"}:
        from analyze_native_binary_with_ghidra import pe_clr_directory

        if pe_clr_directory(binary):
            parser.error("native raw-p-code route rejects PE CLR metadata")
    project_dir = args.project_dir.resolve(strict=True)
    if not (project_dir / f"{args.project_name}.gpr").is_file():
        parser.error("an existing Ghidra project with the requested name is required")
    if args.manifest.exists():
        parser.error(f"manifest already exists: {args.manifest}")
    headless = args.ghidra_install.resolve(strict=True) / "support" / "analyzeHeadless.bat"
    if not headless.is_file():
        parser.error(f"Ghidra analyzeHeadless not found: {headless}")
    try:
        entries = load_entries(args.entries.resolve(strict=True))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        parser.error(f"cannot read entry list: {error}")

    supporting_paths: list[Path] = []
    for path in [args.entries, *args.supporting_file]:
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(output_root)
        except (OSError, ValueError) as error:
            parser.error(f"entries and supporting files must exist under output-root: {error}")
        if resolved not in supporting_paths:
            supporting_paths.append(resolved)

    output_names = [f"raw_pcode_{binary.stem}_{entry}" for entry in entries]
    collisions = [name for name in output_names if (output_root / name).exists() or (output_root / f"{name}.stdout.log").exists()]
    if collisions:
        parser.error(f"refusing to overwrite existing output paths: {', '.join(collisions)}")

    manifest_path = args.manifest.resolve()
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    relative_binary = binary.relative_to(source_root).as_posix()
    source_size = binary.stat().st_size
    source_hash = sha256(binary)
    run_id = args.run_id or f"native-raw-pcode-{binary.stem}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    tools = [TOOLKIT_ENTRY, Path(__file__).resolve(), SINGLE_RUNNER, GHIDRA_SCRIPT]
    state: dict[str, Any] = {
        "schema": "toolkit-extraction-run-v1",
        "run_id": run_id,
        "route_id": "native-raw-pcode",
        "source_root": str(source_root),
        "output_root": str(output_root),
        "supporting_root": str(output_root),
        "supporting_files": [
            {
                "path": path.relative_to(output_root).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": sha256(path),
            }
            for path in supporting_paths
        ],
        "tools": [{"path": str(path), "sha256": sha256(path)} for path in tools],
        "records": [],
        "run_status": "running",
        "started_utc": utc_now(),
    }
    write_json(manifest_path, state)

    for index, entry in enumerate(entries, start=1):
        output_dir = output_root / f"raw_pcode_{binary.stem}_{entry}"
        log_path = output_root / f"raw_pcode_{binary.stem}_{entry}.stdout.log"
        record: dict[str, Any] = {
            "source_relative_path": relative_binary,
            "source_size_bytes": source_size,
            "source_sha256": source_hash,
            "status": "running",
            "scope": f"raw p-code instruction walk for exact function entry 0x{entry}",
            "outputs": [],
            "function_entry": entry,
            "started_utc": utc_now(),
        }
        state["records"].append(record)
        write_json(manifest_path, state)
        command = [
            sys.executable,
            str(SINGLE_RUNNER),
            "--binary", str(binary),
            "--entry", entry,
            "--output", str(output_dir),
            "--project-dir", str(project_dir),
            "--project-name", args.project_name,
            "--reuse-project",
            "--ghidra-install", str(args.ghidra_install.resolve()),
            "--max-memory", args.max_memory,
        ]
        with log_path.open("w", encoding="utf-8", errors="replace") as log:
            completed = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, text=True, check=False)
        record["exit_code"] = completed.returncode
        record["completed_utc"] = utc_now()
        outputs: list[Path] = []
        summary_path = output_dir / "summary.json"
        raw_path = output_dir / "raw_pcode.tsv"
        if summary_path.is_file():
            try:
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError) as error:
                record["summary_error"] = str(error)
                summary = {}
            record["summary"] = summary
            if raw_path.is_file():
                outputs.append(raw_path)
            outputs.append(summary_path)
        if log_path.is_file():
            outputs.append(log_path)
        record["outputs"] = [output_record(path, output_root) for path in outputs]
        if completed.returncode == 0 and record.get("summary", {}).get("complete") is True and raw_path.is_file():
            record["status"] = "complete"
            record["scope"] += (
                f"; {record['summary'].get('instruction_count', 0)} instructions, "
                f"{record['summary'].get('operation_count', 0)} operations, "
                f"{record['summary'].get('no_pcode_instruction_count', 0)} no-p-code, "
                f"{record['summary'].get('instruction_error_count', 0)} instruction errors"
            )
        else:
            record["status"] = "partial" if summary_path.is_file() else "failed"
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-8000:]
            record["error"] = tail
        write_json(manifest_path, state)
        print(f"[{index}/{len(entries)}] {entry}: {record['status']} exit={completed.returncode}", flush=True)

    state["completed_utc"] = utc_now()
    statuses = [record["status"] for record in state["records"]]
    state["run_status"] = "complete" if all(status == "complete" for status in statuses) else "partial"
    state["status_counts"] = {status: statuses.count(status) for status in ("complete", "partial", "failed")}
    write_json(manifest_path, state)
    print(json.dumps(state["status_counts"], ensure_ascii=False))
    return 0 if state["run_status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
