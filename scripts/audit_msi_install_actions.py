#!/usr/bin/env python3
"""Read-only inventory of MSI custom actions and execution/UI sequence rows.

This script opens genuine MSI databases through the Windows Installer API in
read-only mode. It records declarations and links sequence rows to custom
action definitions; it never executes an MSI, action, EXE, or DLL.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from extract_msi_cabinets import InstallerApi


BASE_TYPES = {
    1: ("dll_binary", "Binary"), 2: ("exe_binary", "Binary"),
    5: ("jscript_binary", "Binary"), 6: ("vbscript_binary", "Binary"),
    7: ("concurrent_install", "Property"),
    17: ("dll_installed_file", "File"), 18: ("exe_installed_file", "File"),
    19: ("error_message", "Error"),
    21: ("jscript_installed_file", "File"), 22: ("vbscript_installed_file", "File"),
    23: ("concurrent_install", "Property"), 34: ("exe_directory", "Directory"),
    35: ("directory_set", "Directory"), 37: ("jscript_literal", None),
    38: ("vbscript_literal", None), 39: ("concurrent_install", "Property"),
    50: ("exe_property", "Property"),
    51: ("property_set", "Property"),
    53: ("jscript_property", "Property"), 54: ("vbscript_property", "Property"),
}


def safe_name(value: str) -> str:
    encoded = re.sub(r"[^A-Za-z0-9._() -]", lambda m: f"%{ord(m.group(0)):02X}", value).rstrip(". ")
    if encoded in ("", ".", ".."):
        raise ValueError(f"unsafe empty output name for {value!r}")
    return encoded


def read_rows(api: InstallerApi, database: int, query: str, width: int) -> list[list[str]]:
    rows: list[list[str]] = []
    try:
        for record in api.rows(database, query):
            try:
                rows.append([api.string(record, index) for index in range(1, width + 1)])
            finally:
                api.close(record)
    except Exception as exc:
        raise ValueError(f"MSI query failed {query!r}: {exc}") from exc
    return rows


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def audit(input_root: Path, output: Path, payload_map_path: Path | None) -> dict[str, Any]:
    files = sorted((p for p in input_root.rglob("*") if p.is_file() and p.suffix.casefold() == ".msi"),
                   key=lambda p: str(p).casefold())
    if not files:
        raise ValueError(f"no MSI files under {input_root}")
    if output.exists():
        raise FileExistsError(f"refusing to overwrite existing output: {output}")
    output.mkdir(parents=True)
    api = InstallerApi()
    file_payloads: dict[str, dict[str, Any]] = {}
    if payload_map_path:
        payload_manifest = json.loads(payload_map_path.read_text(encoding="utf-8-sig"))
        for msi_result in payload_manifest.get("results", []):
            for item in msi_result.get("files", []):
                if item.get("mapping"):
                    file_payloads[(msi_result["msi_relative_path"] + "|" + item["file_key"]).casefold()] = item["mapping"]
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in files:
        db = 0
        try:
            db = api.open_database(path)
            tables = {r[0] for r in read_rows(api, db, "SELECT `Name` FROM `_Tables`", 1)}
            binary_stream_dir = output / "binary_streams" / Path(*path.relative_to(input_root).parts)
            binary_rows: dict[str, dict[str, Any]] = {}
            if "Binary" in tables:
                binary_stream_dir.mkdir(parents=True, exist_ok=True)
                for record in api.rows(db, "SELECT `Name`, `Data` FROM `Binary`"):
                    try:
                        name = api.string(record, 1)
                        destination = binary_stream_dir / (safe_name(name) + ".bin")
                        size, digest = api.read_stream(record, 2, destination)
                        if destination.stat().st_size != size or sha256_file(destination) != digest:
                            raise ValueError(f"Binary stream readback mismatch for {name!r}")
                        binary_rows[name] = {"binary_key": name, "size_bytes": size, "sha256": digest,
                                             "extracted_path": str(destination)}
                    finally:
                        api.close(record)
            actions = []
            if "CustomAction" in tables:
                for name, typ, source, target in read_rows(
                    api, db, "SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`", 4
                ):
                    raw_type = int(typ)
                    base_type = raw_type & 0x003F
                    kind, source_table = BASE_TYPES.get(base_type, ("unknown_or_extension", None))
                    source_detail = None
                    if source_table == "Binary":
                        source_detail = binary_rows.get(source)
                        if source_detail is None:
                            source_detail = {"status": "unresolved_binary_key", "binary_key": source}
                    elif source_table == "File" and source:
                        source_detail = file_payloads.get((path.relative_to(input_root).as_posix() + "|" + source).casefold())
                        if source_detail is None:
                            source_detail = {"status": "unresolved_file_key", "file_key": source}
                    elif source_table in ("Directory", "Property") and source:
                        lookup = {"Directory": ("SELECT `Directory`, `DefaultDir` FROM `Directory`", 2),
                                  "Property": ("SELECT `Property`, `Value` FROM `Property`", 2)}[source_table]
                        pairs = read_rows(api, db, lookup[0], lookup[1])
                        match = next((row[1] for row in pairs if row[0] == source), None)
                        source_detail = {"key": source, "raw_value": match,
                                         "status": "resolved_table_row" if match is not None else "unresolved_table_key"}
                    actions.append({"action": name, "type_raw": raw_type, "source_raw": source,
                                    "target_raw": target, "base_type": base_type, "base_type_kind": kind,
                                    "source_table_kind": source_table, "source_payload": source_detail,
                                    "in_script": bool(raw_type & 0x0400),
                                    "rollback": bool(raw_type & 0x0100), "commit": bool(raw_type & 0x0200),
                                    "async": bool(raw_type & 0x0080), "continue_on_return": bool(raw_type & 0x0040)})
            action_by_name = {row["action"]: row for row in actions}
            sequences = {}
            for table in ("InstallExecuteSequence", "InstallUISequence", "AdminExecuteSequence",
                          "AdminUISequence", "AdvertiseExecuteSequence"):
                if table not in tables:
                    continue
                rows = read_rows(api, db, f"SELECT `Action`, `Condition`, `Sequence` FROM `{table}`", 3)
                sequences[table] = [{"action": action, "condition": condition,
                                     "sequence": int(sequence) if sequence else None,
                                     "custom_action_definition": action_by_name.get(action),
                                     "action_kind": "custom_action" if action in action_by_name else "standard_or_unresolved"}
                                    for action, condition, sequence in rows]
            results.append({"msi_relative_path": path.relative_to(input_root).as_posix(),
                            "msi_size_bytes": path.stat().st_size, "msi_sha256": sha256_file(path),
                            "table_names": sorted(tables), "custom_action_count": len(actions),
                            "binary_stream_count": len(binary_rows),
                            "binary_stream_bytes": sum(x["size_bytes"] for x in binary_rows.values()),
                            "binary_streams": sorted(binary_rows.values(), key=lambda row: row["binary_key"].casefold()),
                            "custom_actions": actions, "sequences": sequences,
                            "sequence_row_count": sum(map(len, sequences.values()))})
        except Exception as exc:
            errors.append({"msi": str(path), "error": f"{type(exc).__name__}: {exc}"})
        finally:
            if db:
                api.close(db)
    manifest = {"schema": "desktop-app-toolkit.msi-install-actions.v1",
                "generated_utc": datetime.now(timezone.utc).isoformat(), "input_root": str(input_root),
                "msi_count": len(files), "processed_msi_count": len(results),
                "custom_action_count": sum(x["custom_action_count"] for x in results),
                "binary_stream_count": sum(x["binary_stream_count"] for x in results),
                "binary_stream_bytes": sum(x["binary_stream_bytes"] for x in results),
                "sequence_row_count": sum(x["sequence_row_count"] for x in results),
                "errors": errors, "results": results,
                "scope_note": "Static MSI table inventory only. CustomAction type values, sequence conditions, Binary data streams, and optional File payload mappings are preserved; no condition evaluation, property resolution, MSI execution, custom action execution, or child process launch is performed. standard_or_unresolved includes standard Windows Installer actions and any sequence action without a matching CustomAction row."}
    (output / "msi-install-actions-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("msi_count", "processed_msi_count", "custom_action_count",
                                               "sequence_row_count", "errors")}, ensure_ascii=False))
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Directory containing genuine MSI files")
    parser.add_argument("--output", required=True, help="New output directory; existing directories are refused")
    parser.add_argument("--payload-map", help="Optional MSI File-to-real-payload manifest from msi-payload-map")
    args = parser.parse_args()
    manifest = audit(Path(args.input).resolve(strict=True), Path(args.output).resolve(strict=False),
                     Path(args.payload_map).resolve(strict=True) if args.payload_map else None)
    return 1 if manifest["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
