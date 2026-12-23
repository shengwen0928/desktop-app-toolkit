"""Statically analyze and decompile a real native binary with Ghidra headless.

This is evidence collection, not a source-code recovery guarantee or a runtime test.
The output directory must not already exist; the Ghidra project is retained.
"""
import argparse
import os
import re
import struct
import subprocess
import sys
from pathlib import Path


def pe_clr_directory(binary: Path) -> tuple[int, int] | None:
    with binary.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return None
        pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
        stream.seek(pe_offset)
        if stream.read(4) != b"PE\0\0":
            raise ValueError("MZ input has no valid PE signature")
        coff = stream.read(20)
        if len(coff) != 20:
            raise ValueError("truncated PE COFF header")
        optional_size = struct.unpack_from("<H", coff, 16)[0]
        optional = stream.read(optional_size)
        if len(optional) != optional_size or optional_size < 2:
            raise ValueError("truncated PE optional header")
        magic = struct.unpack_from("<H", optional)[0]
        if magic == 0x10B:
            count_offset, directory_offset = 92, 96
        elif magic == 0x20B:
            count_offset, directory_offset = 108, 112
        else:
            raise ValueError(f"unsupported PE optional-header magic 0x{magic:04x}")
        if optional_size < count_offset + 4:
            raise ValueError("PE optional header is too short for data-directory count")
        directory_count = struct.unpack_from("<I", optional, count_offset)[0]
        if directory_count <= 14:
            return None
        clr_offset = directory_offset + 14 * 8
        if optional_size < clr_offset + 8:
            raise ValueError("PE optional header declares a missing CLR data-directory entry")
        rva, size = struct.unpack_from("<II", optional, clr_offset)
        return (rva, size) if rva or size else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="Real PE/ELF/Mach-O input binary")
    parser.add_argument("--output", required=True, type=Path, help="New output directory for decompilation records")
    parser.add_argument("--project-dir", required=True, type=Path, help="Directory for the retained Ghidra project")
    parser.add_argument("--project-name", required=True, help="Ghidra project name")
    parser.add_argument("--ghidra-install", type=Path, help="Ghidra directory; defaults to GHIDRA_INSTALL_DIR")
    parser.add_argument("--max-memory", help="Optional Ghidra heap limit such as 8G; defaults to Ghidra's setting")
    parser.add_argument("--max-cpu", type=int, help="Optional Ghidra headless CPU-core limit")
    parser.add_argument("--decompile-timeout-seconds", type=int, default=60,
                        help="Per-function decompilation timeout in seconds (1..3600; default 60)")
    parser.add_argument("--allow-managed-pe", action="store_true",
                        help="Allow Ghidra native analysis of a PE with CLR metadata (for intentional mixed-mode analysis)")
    args = parser.parse_args()

    if args.max_memory and not re.fullmatch(r"[1-9][0-9]*[KMG]", args.max_memory, re.IGNORECASE):
        parser.error("max-memory must be a positive integer followed by K, M, or G")
    if args.max_cpu is not None and args.max_cpu < 1:
        parser.error("max-cpu must be a positive integer")
    if not 1 <= args.decompile_timeout_seconds <= 3600:
        parser.error("decompile-timeout-seconds must be between 1 and 3600")

    binary = args.binary.resolve(strict=True)
    try:
        clr_directory = pe_clr_directory(binary)
    except (OSError, ValueError, struct.error) as error:
        parser.error(f"unable to classify PE CLR metadata: {error}")
    if clr_directory and not args.allow_managed_pe:
        parser.error(
            f"PE contains a CLR metadata directory at RVA 0x{clr_directory[0]:x} "
            f"(size 0x{clr_directory[1]:x}); use a managed decompiler for CLR code, or pass "
            "--allow-managed-pe only when native analysis of a mixed-mode image is intentional"
        )
    output = args.output.resolve()
    project_dir = args.project_dir.resolve()
    ghidra = args.ghidra_install or (Path(os.environ["GHIDRA_INSTALL_DIR"]) if os.environ.get("GHIDRA_INSTALL_DIR") else None)
    if ghidra is None:
        parser.error("provide --ghidra-install or set GHIDRA_INSTALL_DIR")
    ghidra = ghidra.resolve(strict=True)
    headless = ghidra / "support" / "analyzeHeadless.bat"
    script_dir = Path(__file__).resolve().parent / "ghidra"
    if not headless.is_file():
        parser.error(f"Ghidra headless launcher not found: {headless}")
    if not (script_dir / "ExportNativeAudit.java").is_file():
        parser.error(f"Ghidra script missing: {script_dir / 'ExportNativeAudit.java'}")
    if output.exists():
        parser.error(f"output path already exists; choose a new path to prevent overwrite: {output}")
    ghidra_log = output.with_name(output.name + ".ghidra.log")
    if ghidra_log.exists():
        parser.error(f"Ghidra log path already exists; choose a new output path to prevent overwrite: {ghidra_log}")
    if not args.project_name or any(c in args.project_name for c in "\\/:*?\"<>|"):
        parser.error("project-name must be a non-empty filename-safe name")
    project_dir.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(headless), str(project_dir), args.project_name,
        "-log", str(ghidra_log), "-import", str(binary), "-scriptPath", str(script_dir),
        "-postScript", "ExportNativeAudit.java", str(output), str(args.decompile_timeout_seconds),
    ]
    if args.max_cpu is not None:
        command.extend(["-max-cpu", str(args.max_cpu)])
    environment = os.environ.copy()
    if args.max_memory:
        environment["GHIDRA_HEADLESS_MAXMEM"] = args.max_memory
    result = subprocess.run(command, text=True, encoding="utf-8", errors="replace", env=environment)
    if result.returncode:
        print(f"Ghidra headless exited with code {result.returncode}; log: {ghidra_log}", file=sys.stderr)
        return result.returncode
    if not (output / "functions.tsv").is_file() or not (output / "strings.tsv").is_file():
        print("Ghidra exited successfully but did not produce required audit indexes", file=sys.stderr)
        return 3
    print(f"Native static analysis complete; outputs: {output}; Ghidra log: {ghidra_log}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
