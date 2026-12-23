#!/usr/bin/env python3
"""Index Adobe PostScript CMap resources from real application assets."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MAGIC = b"%!PS-Adobe-3.0 Resource-CMap"
BLOCKS = {
    "begincodespacerange": ("endcodespacerange", "hex_pair"),
    "beginbfchar": ("endbfchar", "char_pair"),
    "beginbfrange": ("endbfrange", "char_range"),
    "begincidchar": ("endcidchar", "cid_pair"),
    "begincidrange": ("endcidrange", "cid_range"),
    "beginnotdefchar": ("endnotdefchar", "cid_pair"),
    "beginnotdefrange": ("endnotdefrange", "cid_range"),
}
HEADER_RE = re.compile(r"^\s*(\d+)\s+(begin\w+)\s*$")
TOKEN_RE = re.compile(r"<[0-9A-Fa-f\s]*>|\[|\]|/[^\s\[\]<>]+|[+-]?\d+|[^\s\[\]<>]+")


class CMapError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def strip_line_comment(line: str) -> str:
    return line.split("%", 1)[0]


def block_tokens(lines: list[tuple[int, str]]) -> list[tuple[str, int]]:
    tokens: list[tuple[str, int]] = []
    for line_number, line in lines:
        body = strip_line_comment(line)
        tokens.extend((match.group(), line_number) for match in TOKEN_RE.finditer(body))
    return tokens


def hex_token(token: str) -> tuple[str, int]:
    if len(token) < 2 or token[0] != "<" or token[-1] != ">":
        raise CMapError(f"expected a hexadecimal string, got {token!r}")
    value = "".join(token[1:-1].split()).upper()
    if len(value) % 2 or any(character not in "0123456789ABCDEF" for character in value):
        raise CMapError(f"invalid byte-aligned hexadecimal string: {token!r}")
    return value, int(value or "0", 16)


def take(tokens: list[tuple[str, int]], index: int, kind: str) -> tuple[dict[str, Any], int]:
    if index >= len(tokens):
        raise CMapError(f"truncated {kind} mapping record")
    start_line = tokens[index][1]
    raw: list[str] = []

    def pop() -> str:
        nonlocal index
        if index >= len(tokens):
            raise CMapError(f"truncated {kind} mapping record at line {start_line}")
        token = tokens[index][0]
        raw.append(token)
        index += 1
        return token

    source, source_value = hex_token(pop())
    record: dict[str, Any] = {"source_code_hex": source, "source_code_value": source_value}
    if kind == "hex_pair":
        target, target_value = hex_token(pop())
        record.update({"source_code_bytes": len(source) // 2,
                       "source_code_high_hex": target, "source_code_high_value": target_value})
    elif kind in {"cid_pair", "cid_range"}:
        if kind == "cid_range":
            high, high_value = hex_token(pop())
            record.update({"source_code_high_hex": high, "source_code_high_value": high_value})
        destination = pop()
        try:
            cid = int(destination, 10)
        except ValueError as error:
            raise CMapError(f"expected decimal CID at line {start_line}, got {destination!r}") from error
        record["destination_cid_start"] = cid
    elif kind in {"char_pair", "char_range"}:
        if kind == "char_range":
            high, high_value = hex_token(pop())
            record.update({"source_code_high_hex": high, "source_code_high_value": high_value})
        destination = pop()
        if destination == "[":
            values: list[dict[str, str]] = []
            while True:
                if index >= len(tokens):
                    raise CMapError(f"unterminated destination array at line {start_line}")
                if tokens[index][0] == "]":
                    raw.append(tokens[index][0])
                    index += 1
                    break
                value = pop()
                if value.startswith("<"):
                    value, _ = hex_token(value)
                    values.append({"kind": "hex", "value": value})
                elif value.startswith("/"):
                    values.append({"kind": "name", "value": value[1:]})
                else:
                    raise CMapError(f"unexpected destination-array token at line {start_line}: {value!r}")
            record["destination_array"] = values
        elif destination.startswith("<"):
            value, _ = hex_token(destination)
            record.update({"destination_kind": "hex", "destination_hex": value})
        elif destination.startswith("/"):
            record.update({"destination_kind": "name", "destination_name": destination[1:]})
        else:
            raise CMapError(f"unexpected character destination at line {start_line}: {destination!r}")
    record["source_line"] = start_line
    record["raw_mapping_tokens"] = raw
    return record, index


def parse_metadata(text: str) -> dict[str, Any]:
    comments = [line for line in text.splitlines() if line.startswith("%%")]

    def first(pattern: str) -> str | None:
        match = re.search(pattern, text, re.MULTILINE)
        return match.group(1) if match else None

    cid_system_info: dict[str, str] = {}
    start = re.search(r"/CIDSystemInfo\s+\d+\s+dict\s+dup\s+begin(.*?)\bend\s+def", text, re.DOTALL)
    if start:
        for key, value in re.findall(r"/(Registry|Ordering|Supplement)\s+(\([^)]*\)|/[^\s]+|[+-]?\d+)\s+def", start.group(1)):
            cid_system_info[key] = value[1:-1] if value.startswith("(") else value[1:] if value.startswith("/") else value
    usecmap = re.findall(r"(?m)^\s*/([^\s]+)\s+usecmap\b", text)
    return {
        "resource_name": first(r"(?m)^%%BeginResource:\s*CMap\s+\(([^)]*)\)"),
        "title": first(r"(?m)^%%Title:\s*\(([^)]*)\)"),
        "resource_version": first(r"(?m)^%%Version:\s*(\S+)"),
        "cmap_name": first(r"(?m)^/CMapName\s+/([^\s]+)\s+def"),
        "cmap_version": first(r"(?m)^/CMapVersion\s+(\S+)\s+def"),
        "cmap_type": first(r"(?m)^/CMapType\s+([+-]?\d+)\s+def"),
        "writing_mode": first(r"(?m)^/WMode\s+([+-]?\d+)\s+def"),
        "cid_system_info": cid_system_info,
        "usecmap": usecmap,
        "resource_comments": comments,
    }


def parse_cmap(data: bytes) -> dict[str, Any]:
    if not data.startswith(MAGIC):
        raise CMapError("signature mismatch: not an Adobe PostScript Resource-CMap")
    try:
        text = data.decode("ascii", errors="strict")
    except UnicodeDecodeError as error:
        raise CMapError(f"non-ASCII source byte at offset {error.start}") from error
    lines = text.splitlines()
    blocks: list[dict[str, Any]] = []
    totals: Counter[str] = Counter()
    begin_cmap_lines = [index + 1 for index, line in enumerate(lines) if line.strip() == "begincmap"]
    end_cmap_lines = [index + 1 for index, line in enumerate(lines) if line.strip() == "endcmap"]
    if len(begin_cmap_lines) != 1 or not end_cmap_lines:
        raise CMapError(f"expected one begincmap and at least one endcmap; observed {len(begin_cmap_lines)}/{len(end_cmap_lines)}")
    index = 0
    while index < len(lines):
        match = HEADER_RE.match(lines[index])
        if not match:
            index += 1
            continue
        declared = int(match.group(1))
        begin = match.group(2)
        if begin not in BLOCKS:
            raise CMapError(f"unrecognized counted block {begin!r} at line {index + 1}")
        end, kind = BLOCKS[begin]
        start_line = index + 1
        content: list[tuple[int, str]] = []
        index += 1
        while index < len(lines) and lines[index].strip() != end:
            candidate = lines[index].strip()
            if re.match(r"^\d+\s+begin\w+", candidate) or candidate in {"begincmap", "endcmap"}:
                raise CMapError(f"block {begin} at line {start_line} ended before {end}")
            content.append((index + 1, lines[index]))
            index += 1
        if index >= len(lines):
            raise CMapError(f"missing {end} for block beginning at line {start_line}")
        tokens = block_tokens(content)
        entries: list[dict[str, Any]] = []
        position = 0
        for _ in range(declared):
            entry, position = take(tokens, position, kind)
            entries.append(entry)
        if position != len(tokens):
            raise CMapError(f"block {begin} at line {start_line}: declared {declared} records but has extra tokens")
        blocks.append({"operator": begin, "end_operator": end, "declared_count": declared,
                       "start_line": start_line, "end_line": index + 1, "entries": entries})
        totals[begin] += declared
        index += 1

    # Every counted block operator must have been consumed by the bounded parser.
    observed_begins = sum(1 for line in lines if HEADER_RE.match(line) and HEADER_RE.match(line).group(2) in BLOCKS)
    if observed_begins != len(blocks):
        raise CMapError(f"counted-block reconciliation failed: observed {observed_begins}, parsed {len(blocks)}")
    first_end = end_cmap_lines[0]
    trailing = [line for line in lines[first_end:] if line.strip() and not line.lstrip().startswith("%")]
    return {
        "status": "parsed_adobe_postscript_cmap",
        "format": "Adobe_PostScript_Resource_CMap",
        "source_size_bytes": len(data),
        "source_sha256": sha256(data),
        "metadata": parse_metadata(text),
        "begincmap_line": begin_cmap_lines[0],
        "endcmap_lines": end_cmap_lines,
        "counted_block_count": len(blocks),
        "mapping_entry_count_by_operator": dict(sorted(totals.items())),
        "mapping_entry_count_total": sum(totals.values()),
        "trailing_noncomment_lines_after_first_endcmap": trailing,
        "blocks": blocks,
    }


def write_new_or_exact(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.is_file() and path.read_bytes() == data:
            return
        raise FileExistsError(f"refusing to replace non-matching output: {path}")
    with path.open("xb") as stream:
        stream.write(data)


def audit(source: Path, out_dir: Path) -> dict[str, Any]:
    resolved_out = out_dir.resolve(strict=False)
    if resolved_out.is_relative_to(source):
        raise ValueError("output directory must be outside the source tree")
    files: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    for path in sorted((p for p in source.rglob("*") if p.is_file() and not p.is_symlink()),
                       key=lambda p: p.relative_to(source).as_posix().casefold()):
        with path.open("rb") as stream:
            prefix = stream.read(len(MAGIC))
            if prefix != MAGIC:
                continue
            data = prefix + stream.read()
        relative = path.relative_to(source)
        row: dict[str, Any] = {"source_relative_path": relative.as_posix(), "source_size_bytes": len(data),
                               "source_sha256": sha256(data)}
        raw_output = (out_dir / relative).with_name(relative.name + ".cmap")
        try:
            parsed = parse_cmap(data)
            parsed_bytes = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            json_output = (out_dir / relative).with_name(relative.name + ".cmap.json")
            write_new_or_exact(raw_output, data)
            write_new_or_exact(json_output, parsed_bytes)
            raw_readback = raw_output.read_bytes()
            index_readback = json_output.read_bytes()
            if raw_readback != data:
                raise OSError("raw CMap copy failed byte-for-byte readback")
            if index_readback != parsed_bytes:
                raise OSError("structured CMap index differs from serialized source index")
            decoded_index = json.loads(index_readback.decode("utf-8", errors="strict"))
            if (decoded_index.get("source_sha256") != row["source_sha256"]
                    or decoded_index.get("mapping_entry_count_total") != parsed["mapping_entry_count_total"]):
                raise OSError("structured CMap readback source identity or mapping totals differ")
            row.update({"status": parsed["status"], "metadata": parsed["metadata"],
                        "counted_block_count": parsed["counted_block_count"],
                        "mapping_entry_count_by_operator": parsed["mapping_entry_count_by_operator"],
                        "mapping_entry_count_total": parsed["mapping_entry_count_total"],
                        "endcmap_count": len(parsed["endcmap_lines"]),
                        "trailing_noncomment_line_count": len(parsed["trailing_noncomment_lines_after_first_endcmap"]),
                        "raw_copy_path": raw_output.relative_to(out_dir).as_posix(),
                        "raw_copy_sha256": sha256(raw_readback),
                        "raw_copy_matches_source": True,
                        "structured_index_path": json_output.relative_to(out_dir).as_posix(),
                        "structured_index_sha256": sha256(index_readback),
                        "structured_index_readback_verified": True})
        except Exception as error:
            row.update({"status": "parse_error", "error": f"{type(error).__name__}: {error}"})
            parse_errors.append({"source_relative_path": relative.as_posix(), "error": row["error"]})
            write_new_or_exact(raw_output, data)
        files.append(row)
    statuses = Counter(row["status"] for row in files)
    return {
        "schema": "desktop-app-toolkit.adobe-cmap-audit.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_root": str(source), "output_root": str(resolved_out),
        "files_scanned": len(files), "by_status": dict(sorted(statuses.items())),
        "counted_mapping_entries": sum(row.get("mapping_entry_count_total", 0) for row in files),
        "mapping_entry_counts_by_operator": dict(sorted(sum_counters(files).items())),
        "parse_errors": parse_errors, "files": files,
        "scope_note": "Parses Adobe PostScript Resource-CMap headers, CIDSystemInfo, usecmap references, codespaces, bfchar/bfrange, cidchar/cidrange, and notdef mappings. Range rows remain compact declarations and are not expanded into individual code points. The exact source bytes are emitted separately. Does not execute PostScript, resolve inherited usecmap resources, or implement PDF/AutoCAD font shaping/rendering.",
    }


def sum_counters(files: list[dict[str, Any]]) -> Counter[str]:
    totals: Counter[str] = Counter()
    for row in files:
        totals.update(row.get("mapping_entry_count_by_operator", {}))
    return totals


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source/artifact tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New extraction directory outside source")
    parser.add_argument("--manifest", required=True, type=Path, help="New JSON manifest outside source")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 evidence manifest for every parsed source and emitted output")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    manifest = args.manifest.resolve(strict=False)
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if not source.is_dir():
        parser.error("--source must be a directory")
    if manifest.exists() or manifest.is_relative_to(source):
        parser.error("--manifest must be a new path outside source; matching existing output files may be re-verified")
    if run_manifest is not None and (run_manifest.exists() or run_manifest.is_relative_to(source)
                                     or run_manifest == manifest):
        parser.error("--run-manifest must be a distinct new path outside source")
    report = audit(source, args.out_dir)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with manifest.open("xb") as stream:
        stream.write((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    if run_manifest is not None:
        output_root = Path(report["output_root"]).resolve(strict=True)
        records = []
        for row in report["files"]:
            outputs = []
            for key in ("raw_copy_path", "structured_index_path"):
                relative = row.get(key)
                if not relative:
                    continue
                output = output_root.joinpath(*Path(relative).parts).resolve(strict=True)
                output.relative_to(output_root)
                outputs.append({"path": output.relative_to(output_root).as_posix(),
                                "size_bytes": output.stat().st_size,
                                "sha256": sha256_file(output)})
            records.append({
                "source_relative_path": row["source_relative_path"],
                "source_size_bytes": row["source_size_bytes"],
                "source_sha256": row["source_sha256"],
                "status": "complete" if row.get("status") == "parsed_adobe_postscript_cmap" else "partial",
                "scope": report["scope_note"],
                "outputs": outputs,
            })
        route_run = {
            "schema": "toolkit-extraction-run-v1",
            "run_id": f"adobe-cmap-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
            "route_id": "adobe-cmap-resource-parser",
            "source_root": str(source),
            "output_root": str(output_root),
            "supporting_root": str(manifest.parent.resolve()),
            "supporting_files": [{"path": manifest.name, "size_bytes": manifest.stat().st_size,
                                  "sha256": sha256_file(manifest)}],
            "tools": [{"path": str(Path(__file__).resolve()),
                       "sha256": sha256_file(Path(__file__).resolve())}],
            "records": records,
        }
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"files_scanned": report["files_scanned"], "by_status": report["by_status"],
                      "counted_mapping_entries": report["counted_mapping_entries"],
                      "mapping_entry_counts_by_operator": report["mapping_entry_counts_by_operator"],
                      "run_manifest": str(run_manifest) if run_manifest else None,
                      "parse_error_count": len(report["parse_errors"])}, ensure_ascii=False, indent=2))
    return 0 if not report["parse_errors"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
