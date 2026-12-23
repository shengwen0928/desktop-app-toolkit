"""Index literal PE resource-ID references in a real Ghidra function export.

This is a candidate locator only. A literal and nearby loader API do not prove
which HMODULE is used, that a call executes, or what the resource means.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from pathlib import Path


RESOURCE_API = re.compile(
    r"\b(?:loadDataResource|loadString|FindResource(?:Ex)?[AW]?|"
    r"LoadString[AW]?|LoadResource|LockResource|SizeofResource)\b",
    re.IGNORECASE,
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def id_literal_pattern(resource_id: int) -> re.Pattern[str]:
    hex_digits = format(resource_id, "x")
    return re.compile(
        rf"(?<![\w])(?:0[xX]0*{hex_digits}(?![0-9A-Fa-f])|{resource_id}(?!\w))",
        re.IGNORECASE,
    )


def parse_id(value: str) -> int:
    try:
        result = int(value, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid integer resource ID: {value}") from error
    if not 1 <= result <= 0xFFFF:
        raise argparse.ArgumentTypeError("resource ID must be in the PE numeric-ID range 1..65535")
    return result


def scan(ghidra_output: Path, resource_ids: list[int]) -> dict[str, object]:
    table = ghidra_output / "functions.tsv"
    function_root = (ghidra_output / "functions").resolve(strict=True)
    if not table.is_file():
        raise ValueError(f"Ghidra function index not found: {table}")

    # Ghidra's caller-reference column can exceed csv's 128 KiB default.
    csv.field_size_limit(16 * 1024 * 1024)
    patterns = {resource_id: id_literal_pattern(resource_id) for resource_id in resource_ids}
    matches: list[dict[str, object]] = []
    function_count = complete_count = unavailable_count = 0
    scanned_files: set[Path] = set()

    with table.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        required = {"entry", "name", "decompile_status", "decompile_file"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("functions.tsv is missing required Ghidra export columns")
        for row in reader:
            function_count += 1
            if row["decompile_status"] != "complete":
                unavailable_count += 1
                continue
            complete_count += 1
            relative = Path(row["decompile_file"])
            if relative.is_absolute() or ".." in relative.parts:
                raise ValueError(f"unsafe decompile_file path in functions.tsv: {relative}")
            source = (function_root / relative).resolve(strict=True)
            if not source.is_relative_to(function_root) or not source.is_file():
                raise ValueError(f"decompiled function escapes its output directory: {relative}")
            scanned_files.add(source)
            function_bytes = source.read_bytes()
            function_hash = hashlib.sha256(function_bytes).hexdigest()
            lines = function_bytes.decode("utf-8", errors="replace").splitlines()
            for line_index, line in enumerate(lines):
                for resource_id, pattern in patterns.items():
                    for found in pattern.finditer(line):
                        start = max(0, line_index - 1)
                        end = min(len(lines), line_index + 2)
                        context = [
                            {"line": index + 1, "text": lines[index]}
                            for index in range(start, end)
                        ]
                        api_nearby = any(RESOURCE_API.search(item["text"]) for item in context)
                        matches.append({
                            "resource_id": resource_id,
                            "literal": found.group(0),
                            "classification": (
                                "literal_near_resource_api_candidate"
                                if api_nearby else "literal_candidate"
                            ),
                            "function_entry": row["entry"],
                            "function_name": row["name"],
                            "decompile_file": relative.as_posix(),
                            "decompile_file_sha256": function_hash,
                            "line": line_index + 1,
                            "context": context,
                        })

    matches.sort(key=lambda item: (item["resource_id"], item["function_entry"], item["line"]))
    return {
        "schema": "ghidra-resource-id-reference-candidates-v1",
        "scope": (
            "Literal search in exported Ghidra C function text. Candidate hits do not prove "
            "the runtime module handle, execution, resource type, or resource semantics."
        ),
        "ghidra_output": str(ghidra_output),
        "functions_tsv_sha256": sha256_file(table),
        "resource_ids_searched": resource_ids,
        "function_rows": function_count,
        "complete_functions": complete_count,
        "unavailable_functions": unavailable_count,
        "decompile_files_scanned": len(scanned_files),
        "literal_hit_count": len(matches),
        "matches": matches,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analyzed-pe", required=True, type=Path,
                        help="PE whose code was decompiled by Ghidra; used for provenance only")
    parser.add_argument("--resource-pe", type=Path,
                        help="Optional PE that owns the searched resource IDs; hash only, not independently parsed")
    parser.add_argument("--ghidra-output", required=True, type=Path,
                        help="Directory produced by analyze_native_binary_with_ghidra.py")
    parser.add_argument("--resource-id", required=True, type=parse_id, action="append",
                        help="Audited numeric resource ID (repeatable; decimal or 0x-prefixed)")
    parser.add_argument("--resource-type", default="unspecified",
                        help="Caller-supplied PE type label, e.g. RT_RCDATA; not independently checked")
    parser.add_argument("--out", required=True, type=Path,
                        help="New JSON report path; existing files are never overwritten")
    args = parser.parse_args()

    analyzed_pe = args.analyzed_pe.resolve(strict=True)
    resource_pe = args.resource_pe.resolve(strict=True) if args.resource_pe else None
    ghidra_output = args.ghidra_output.resolve(strict=True)
    out = args.out.resolve()
    if len(set(args.resource_id)) != len(args.resource_id):
        parser.error("resource IDs must not be repeated")
    if out.exists():
        parser.error(f"output already exists; choose a new path: {out}")
    try:
        report = scan(ghidra_output, args.resource_id)
        report["analyzed_pe"] = str(analyzed_pe)
        report["analyzed_pe_sha256"] = sha256_file(analyzed_pe)
        report["resource_owner_pe"] = str(resource_pe) if resource_pe else None
        report["resource_owner_pe_sha256"] = sha256_file(resource_pe) if resource_pe else None
        report["resource_type_label"] = args.resource_type
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except (OSError, UnicodeError, ValueError, csv.Error) as error:
        print(f"resource-ID reference audit failed: {error}", file=sys.stderr)
        return 2
    print(
        f"Indexed {report['function_rows']} Ghidra function rows; "
        f"found {report['literal_hit_count']} literal candidates for "
        f"{len(args.resource_id)} resource IDs -> {out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
