#!/usr/bin/env python3
"""Inventory native PE exports against an installed source tree.

This is a read-only source audit. It records named, ordinal-only and forwarded
exports with module hashes and addresses, and can reconcile a legacy
native_exports.json without treating a filename match as semantic equivalence.
It uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
from collections import Counter, defaultdict
from pathlib import Path

DEFAULT_SUFFIXES = {".dll", ".exe", ".arx", ".crx", ".dbx", ".ocx", ".mui"}


class PEFormatError(ValueError):
    pass


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise PEFormatError(f"16-bit field outside file at 0x{offset:x}")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise PEFormatError(f"32-bit field outside file at 0x{offset:x}")
    return struct.unpack_from("<I", data, offset)[0]


def _cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        raise PEFormatError(f"string outside file at 0x{offset:x}")
    end = data.find(b"\0", offset, min(len(data), offset + limit))
    if end < 0:
        raise PEFormatError(f"unterminated export string at 0x{offset:x}")
    return data[offset:end].decode("ascii", errors="replace")


def parse_exports(data: bytes) -> dict:
    if data[:2] != b"MZ":
        raise PEFormatError("missing DOS MZ signature")
    pe_off = _u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise PEFormatError("missing PE signature at e_lfanew")
    machine = _u16(data, pe_off + 4)
    section_count = _u16(data, pe_off + 6)
    optional_size = _u16(data, pe_off + 20)
    optional = pe_off + 24
    magic = _u16(data, optional)
    if magic == 0x20B:
        directory_offset = optional + 112
        bits = 64
    elif magic == 0x10B:
        directory_offset = optional + 96
        bits = 32
    else:
        raise PEFormatError(f"unsupported optional-header magic 0x{magic:x}")
    if optional + optional_size > len(data) or directory_offset + 8 > optional + optional_size:
        raise PEFormatError("truncated optional header/export data directory")
    export_rva, export_size = struct.unpack_from("<II", data, directory_offset)
    section_offset = optional + optional_size
    sections = []
    for index in range(section_count):
        entry = section_offset + index * 40
        if entry + 40 > len(data):
            raise PEFormatError("truncated section table")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", data, entry + 8)
        sections.append((virtual_address, max(virtual_size, raw_size), raw_offset, raw_size))

    def rva_to_raw(rva: int, size: int = 1) -> int:
        for va, span, raw, raw_size in sections:
            if va <= rva and rva + size <= va + span:
                delta = rva - va
                if delta + size > raw_size or raw + delta + size > len(data):
                    raise PEFormatError(f"RVA 0x{rva:x} maps outside raw section data")
                return raw + delta
        raise PEFormatError(f"unmapped RVA 0x{rva:x}")

    if not export_rva or not export_size:
        return {"machine": machine, "bits": bits, "export_directory_rva": 0, "exports": []}
    export_raw = rva_to_raw(export_rva, 40)
    ordinal_base = _u32(data, export_raw + 16)
    function_count = _u32(data, export_raw + 20)
    name_count = _u32(data, export_raw + 24)
    functions_rva, names_rva, ordinals_rva = struct.unpack_from("<III", data, export_raw + 28)
    if function_count > len(data) // 4 or name_count > len(data) // 4:
        raise PEFormatError("implausible export table count")
    functions_raw = rva_to_raw(functions_rva, function_count * 4) if function_count else 0
    names_raw = rva_to_raw(names_rva, name_count * 4) if name_count else 0
    ordinals_raw = rva_to_raw(ordinals_rva, name_count * 2) if name_count else 0
    names_by_index: dict[int, list[str]] = defaultdict(list)
    for index in range(name_count):
        name_rva = _u32(data, names_raw + index * 4)
        ordinal_index = _u16(data, ordinals_raw + index * 2)
        if ordinal_index >= function_count:
            raise PEFormatError(f"name ordinal index {ordinal_index} exceeds function table")
        names_by_index[ordinal_index].append(_cstring(data, rva_to_raw(name_rva)))

    exports = []
    for index in range(function_count):
        function_rva = _u32(data, functions_raw + index * 4)
        if function_rva == 0:
            continue
        forwarded = export_rva <= function_rva < export_rva + export_size
        forwarder = _cstring(data, rva_to_raw(function_rva)) if forwarded else None
        names = names_by_index.get(index) or [None]
        for name in names:
            exports.append({
                "name": name,
                "ordinal": ordinal_base + index,
                "rva": function_rva,
                "forwarder": forwarder,
            })
    return {
        "machine": machine,
        "bits": bits,
        "export_directory_rva": export_rva,
        "function_table_count": function_count,
        "name_pointer_count": name_count,
        "exports": exports,
    }


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Installed source root")
    parser.add_argument("--output", type=Path, required=True, help="JSON report path")
    parser.add_argument("--native-exports", type=Path, help="Optional legacy name-to-symbols JSON")
    parser.add_argument("--extensions", default=",".join(sorted(DEFAULT_SUFFIXES)), help="Comma-separated PE suffixes")
    args = parser.parse_args()
    source = args.source.resolve()
    suffixes = {("." + value.strip().lstrip(".")).casefold() for value in args.extensions.split(",") if value.strip()}
    legacy = json.loads(args.native_exports.read_text(encoding="utf-8-sig")) if args.native_exports else None
    legacy_items = legacy if isinstance(legacy, dict) else {}
    legacy_keys: dict[str, list[str]] = defaultdict(list)
    for key in legacy_items:
        normalized = Path(str(key).replace("\\", "/")).as_posix().casefold()
        legacy_keys[normalized].append(key)
        legacy_keys[Path(normalized).name].append(key)

    files = sorted((path for path in source.rglob("*") if path.is_file() and path.suffix.casefold() in suffixes),
                   key=lambda path: path.relative_to(source).as_posix().casefold())
    records = []
    errors = []
    totals = Counter()
    for path in files:
        relative = path.relative_to(source).as_posix()
        try:
            data = path.read_bytes()
            parsed = parse_exports(data)
            exports = parsed["exports"]
            named = sorted(item["name"] for item in exports if item["name"] is not None)
            ordinal_only = [item for item in exports if item["name"] is None]
            candidates = list(dict.fromkeys(legacy_keys.get(relative.casefold(), []) + legacy_keys.get(path.name.casefold(), [])))
            if len(candidates) == 1:
                indexed = sorted(str(value) for value in legacy_items[candidates[0]])
                index_status = "match" if indexed == named else "mismatch"
                index_diff = {"missing_names": sorted(set(named) - set(indexed)), "extra_names": sorted(set(indexed) - set(named))}
            elif len(candidates) > 1:
                index_status, index_diff = "ambiguous_legacy_key", None
            elif legacy is not None:
                index_status, index_diff = "missing_legacy_key", None
            else:
                index_status, index_diff = "not_compared", None
            record = {
                "path": relative,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "machine": f"0x{parsed['machine']:04x}",
                "bits": parsed["bits"],
                "export_directory_rva": parsed["export_directory_rva"],
                "export_entry_count": len(exports),
                "named_export_count": len(named),
                "ordinal_only_export_count": len(ordinal_only),
                "forwarded_export_count": sum(item["forwarder"] is not None for item in exports),
                "legacy_index_status": index_status,
                "legacy_index_diff": index_diff,
                "exports": exports,
            }
            records.append(record)
            totals.update({
                "module_count": 1,
                "export_entry_count": len(exports),
                "named_export_count": len(named),
                "ordinal_only_export_count": len(ordinal_only),
                "forwarded_export_count": sum(item["forwarder"] is not None for item in exports),
            })
            totals[f"legacy_index_{index_status}"] += 1
        except (OSError, PEFormatError, struct.error) as error:
            errors.append({"path": relative, "error": f"{type(error).__name__}: {error}"})
    report = {
        "schema": "desktop-app-toolkit.native-pe-export-coverage.v1",
        "source_root": str(source),
        "suffixes": sorted(suffixes),
        "legacy_index": str(args.native_exports.resolve()) if args.native_exports else None,
        "summary": dict(totals),
        "parse_error_count": len(errors),
        "parse_errors": errors,
        "modules": records,
        "interpretation_limit": "Export tables prove declared symbols and their PE locations only. They do not recover function bodies, calling conventions beyond decorated names, runtime reachability, host dependencies or behavior equivalence.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output.resolve()), "summary": report["summary"], "parse_error_count": len(errors)}, ensure_ascii=False))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
