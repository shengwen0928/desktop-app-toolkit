#!/usr/bin/env python3
"""Generic Parallel PE Dialog & Resource Batch Extractor (`pe-rsrc-dialog-batch`).

Scans any desktop application directory (`--source-root`) for PE binaries
(`.dll`, `.exe`, `.arx`, `.crx`, `.dbx`, `.mui`, `.ocx`, `.xmx`) and runs
`deep_pe_rsrc_extractor.extract_pe_resources` in parallel to emit up-to-date
`pe-resource-report.json` files containing full `DIALOG`/`DIALOGEX` metadata
(`style`, `ex_style`, `help_id`, `font` face/pt/weight/italic/charset,
`dlu_xywh`, and font-aware `px96_xywh`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
from pathlib import Path
from typing import Any

# Ensure parent `scripts/` is importable regardless of working directory
_SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from deep_pe_rsrc_extractor import extract_pe_resources  # noqa: E402


_PE_EXTS = {".dll", ".exe", ".arx", ".crx", ".dbx", ".mui", ".ocx"}


def _process_one(pe_path: Path, source_root: Path, out_root: Path) -> dict[str, Any]:
    rel = pe_path.relative_to(source_root).as_posix()
    try:
        rep = extract_pe_resources(pe_path)
    except Exception as exc:
        return {"rel": rel, "status": "error", "error": str(exc), "dialogs": 0}
    dlgs = rep.get("dialogs", [])
    if not dlgs:
        return {"rel": rel, "status": "no_dialogs", "dialogs": 0}
    safe_dir = rel.replace("/", "__").replace("\\", "__")
    dest = out_root / safe_dir / "pe-resource-report.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    rep["file_name"] = pe_path.name
    rep["relative_path"] = rel
    dest.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    nonzero_ex = sum(1 for d in dlgs if int(d.get("ex_style", 0) or 0) != 0)
    nonzero_ctrl_ex = sum(
        1 for d in dlgs for c in d.get("controls", []) if int(c.get("ex_style", 0) or 0) != 0
    )
    return {
        "rel": rel,
        "status": "ok",
        "dialogs": len(dlgs),
        "nonzero_dlg_ex_style": nonzero_ex,
        "nonzero_ctrl_ex_style": nonzero_ctrl_ex,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True, help="Application installation root")
    parser.add_argument("--output-root", type=Path, required=True, help="Output directory for fresh pe-resource-report.json files")
    parser.add_argument("--manifest", type=Path, required=True, help="Summary JSON manifest path")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    src_root = args.source_root.resolve(strict=True)
    out_root = args.output_root.resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    pe_files = [
        p for p in sorted(src_root.rglob("*"))
        if p.is_file() and p.suffix.lower() in _PE_EXTS
    ]

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = [pool.submit(_process_one, p, src_root, out_root) for p in pe_files]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())

    ok_files = [r for r in results if r["status"] == "ok"]
    err_files = [r for r in results if r["status"] == "error"]
    summary = {
        "schema": "toolkit-pe-rsrc-dialog-batch-v1",
        "source_root": str(src_root),
        "output_root": str(out_root),
        "pe_files_scanned": len(pe_files),
        "pe_files_with_dialogs": len(ok_files),
        "total_dialogs_extracted": sum(r["dialogs"] for r in ok_files),
        "dialogs_with_nonzero_ex_style": sum(r.get("nonzero_dlg_ex_style", 0) for r in ok_files),
        "controls_with_nonzero_ex_style": sum(r.get("nonzero_ctrl_ex_style", 0) for r in ok_files),
        "error_count": len(err_files),
        "sample_errors": err_files[:20],
    }
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    unexpected_errors = [e for e in err_files if not str(e.get("error", "")).startswith("Not a PE file:")]
    return 1 if unexpected_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
