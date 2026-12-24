"""Export instruction-level Ghidra p-code for one real native function.

This route bypasses function-level decompilation and preserves instruction bytes,
assembly text, and each instruction's raw p-code operations. It is not source code
and does not establish full semantics or runtime equivalence.
"""

import argparse
import os
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from analyze_native_binary_with_ghidra import pe_clr_directory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--entry", required=True, help="Exact Ghidra function entry address")
    parser.add_argument("--output", required=True, type=Path, help="New output directory")
    parser.add_argument("--project-dir", required=True, type=Path)
    parser.add_argument("--project-name", required=True)
    parser.add_argument("--reuse-project", action="store_true")
    parser.add_argument(
        "--ghidra-install",
        type=Path,
        default=Path(os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME") or "ghidra"),
        help="Ghidra installation directory (or set GHIDRA_INSTALL_DIR / GHIDRA_HOME)",
    )
    parser.add_argument("--max-memory", help="Optional Ghidra heap limit such as 4G")
    args = parser.parse_args()

    if not re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", args.entry):
        parser.error("entry must be a hexadecimal address, with or without 0x")
    if args.max_memory and not re.fullmatch(r"[1-9][0-9]*[KMG]", args.max_memory):
        parser.error("max-memory must look like 512M, 4G, or 8192K")

    binary = args.binary.resolve(strict=True)
    if binary.suffix.lower() in {".exe", ".dll", ".arx", ".crx", ".dbx", ".xmx"} and pe_clr_directory(binary):
        parser.error("raw native p-code route rejects PE CLR metadata")
    output = args.output.resolve()
    if output.exists():
        parser.error(f"output directory already exists: {output}")
    project_dir = args.project_dir.resolve()
    project_file = project_dir / f"{args.project_name}.gpr"
    if args.reuse_project:
        if not project_file.is_file():
            parser.error(f"Ghidra project not found for reuse: {project_file}")
    elif project_dir.exists():
        parser.error(f"project directory already exists: {project_dir}")

    headless = args.ghidra_install.resolve() / "support" / "analyzeHeadless.bat"
    if not headless.is_file():
        parser.error(f"Ghidra headless launcher not found: {headless}")
    script_dir = Path(__file__).resolve().parent / "ghidra"
    output.mkdir(parents=True, exist_ok=False)
    project_dir.parent.mkdir(parents=True, exist_ok=True)

    command = [str(headless), str(project_dir), args.project_name]
    if args.reuse_project:
        command += ["-process", binary.name, "-noanalysis"]
    else:
        command += ["-import", str(binary)]
    command += [
        "-scriptPath", str(script_dir), "-postScript", "ExportNativeRawPcode.java",
        str(output), args.entry.removeprefix("0x").removeprefix("0X"),
    ]
    environment = os.environ.copy()
    if args.max_memory:
        environment["GHIDRA_HEADLESS_MAXMEM"] = args.max_memory
    result = subprocess.run(command, text=True, encoding="utf-8", errors="replace", env=environment)
    if result.returncode:
        return result.returncode
    summary_path = output / "summary.json"
    raw_path = output / "raw_pcode.tsv"
    if not summary_path.is_file() or not raw_path.is_file():
        print("Ghidra exited successfully but did not produce raw_pcode.tsv and summary.json", file=sys.stderr)
        return 3
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if summary.get("complete") is True else 4


if __name__ == "__main__":
    raise SystemExit(main())
