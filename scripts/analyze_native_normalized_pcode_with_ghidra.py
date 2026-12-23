"""Export normalized high-p-code operations for one real native function.

This supplements a failed C decompilation with a separate normalized dataflow
representation. It is not valid C source and is not a semantic-equivalence claim.
"""
import argparse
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
    parser.add_argument("--reuse-project", action="store_true", help="Process the binary already saved in the specified Ghidra project")
    parser.add_argument("--ghidra-install", type=Path)
    parser.add_argument("--max-memory")
    parser.add_argument("--timeout-seconds", type=int, default=300)
    args = parser.parse_args()

    if not re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", args.entry):
        parser.error("entry must be a hexadecimal address, with or without 0x")
    if not 1 <= args.timeout_seconds <= 3600:
        parser.error("timeout-seconds must be between 1 and 3600")
    if args.max_memory and not re.fullmatch(r"[1-9][0-9]*[KMG]", args.max_memory, re.IGNORECASE):
        parser.error("max-memory must be a positive integer followed by K, M, or G")

    binary = args.binary.resolve(strict=True)
    if binary.suffix.lower() in {".exe", ".dll", ".arx", ".crx", ".dbx", ".xmx"} and pe_clr_directory(binary):
        parser.error("normalized native p-code route rejects PE CLR metadata")
    output = args.output.resolve()
    if output.exists():
        parser.error(f"output directory already exists: {output}")
    project_dir = args.project_dir.resolve()
    project_file = project_dir / f"{args.project_name}.gpr"
    if args.reuse_project:
        if not project_file.is_file():
            parser.error(f"Ghidra project does not exist: {project_file}")
    else:
        project_dir.mkdir(parents=True, exist_ok=True)

    install = args.ghidra_install or (Path(os.environ["GHIDRA_INSTALL_DIR"]) if os.environ.get("GHIDRA_INSTALL_DIR") else None)
    if install is None:
        parser.error("provide --ghidra-install or set GHIDRA_INSTALL_DIR")
    install = install.resolve(strict=True)
    headless = install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    if not headless.is_file():
        parser.error(f"Ghidra headless launcher not found: {headless}")
    script_dir = Path(__file__).resolve().parent / "ghidra"

    command = [str(headless), str(project_dir), args.project_name]
    if args.reuse_project:
        command += ["-process", binary.name, "-noanalysis"]
    else:
        command += ["-import", str(binary)]
    command += [
        "-scriptPath", str(script_dir), "-postScript", "ExportNativeNormalizedPcode.java",
        str(output), args.entry.removeprefix("0x").removeprefix("0X"), str(args.timeout_seconds),
    ]
    environment = os.environ.copy()
    if args.max_memory:
        environment["GHIDRA_HEADLESS_MAXMEM"] = args.max_memory
    result = subprocess.run(command, text=True, encoding="utf-8", errors="replace", env=environment)
    if result.returncode:
        return result.returncode
    if not (output / "pcode.tsv").is_file():
        print("Ghidra exited successfully but did not produce pcode.tsv", file=sys.stderr)
        return 3
    print(f"Normalized p-code exported; inspect operations at: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
