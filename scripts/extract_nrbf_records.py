"""Safely decode real NRBF payload records without BinaryFormatter object construction."""
import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="NRBF source file")
    parser.add_argument("--output", required=True, help="JSON record-tree destination")
    args = parser.parse_args()
    script = Path(__file__).with_name("decode_nrbf_records.ps1")
    pwsh = shutil.which("pwsh")
    if not pwsh:
        parser.error("PowerShell 7 (pwsh) is required to use the installed safe NRBF decoder.")
    completed = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(script), "-InputPath", str(Path(args.input)), "-OutputPath", str(Path(args.output))],
        check=False,
    )
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
