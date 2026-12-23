#!/usr/bin/env python3
"""Reconcile real MSI payload rows with Windows Installer registered component paths.

The database is opened read-only, the product's registered transform is applied
to that database handle, and MsiGetComponentPathW is used only to query the
current machine's registered state. No install, repair, remove, or MSI action is
run. Component key paths can identify one sibling file; any directory-based
derivation is explicitly recorded as a candidate rather than asserted as fact.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

from extract_msi_cabinets import InstallerApi, sha256_file


INSTALL_STATES = {
    -7: "not_used_component_disabled", -6: "bad_config", -5: "incomplete", -4: "source_absent",
    -3: "more_data", -2: "invalid_argument", -1: "unknown", 0: "broken",
    1: "advertised", 2: "absent", 3: "local", 4: "source", 5: "default",
}
INSTALL_CONTEXTS = {"user_managed": 1, "user_unmanaged": 2, "machine": 4}


def msi_rows(api: InstallerApi, database: int, query: str, fields: int) -> list[list[str]]:
    rows = []
    for record in api.rows(database, query):
        try:
            rows.append([api.string(record, index) for index in range(1, fields + 1)])
        finally:
            api.close(record)
    return rows


def audit_one(api: InstallerApi, payload: dict[str, Any], msi_relative_path: str,
              product_code: str) -> dict[str, Any]:
    matched = [row for row in payload["results"] if row["msi_relative_path"].casefold() == msi_relative_path.casefold()]
    if len(matched) != 1:
        raise ValueError(f"payload manifest has {len(matched)} rows for MSI path {msi_relative_path!r}")
    source_msi = matched[0]
    cached_msi = Path(api.product_info(product_code, "LocalPackage")).resolve(strict=True)
    cached_hash = sha256_file(cached_msi)
    if cached_hash.casefold() != source_msi["msi_sha256"].casefold():
        raise ValueError(f"registered cached MSI SHA-256 differs from payload manifest: {cached_msi}")

    transform_value = api.product_info(product_code, "Transforms")
    transforms = [Path(value).resolve(strict=True) for value in transform_value.split(";") if value]
    database = api.open_database(cached_msi)
    try:
        for transform in transforms:
            api.apply_transform(database, str(transform))
        file_rows = msi_rows(api, database, "SELECT `File`, `Component_` FROM `File`", 2)
        component_rows = msi_rows(api, database,
                                  "SELECT `Component`, `ComponentId`, `Directory_`, `KeyPath` FROM `Component`", 4)
    finally:
        api.close(database)

    file_components = {row[0]: row[1] for row in file_rows}
    components = {row[0]: {"component_id": row[1], "directory": row[2], "key_path": row[3]}
                  for row in component_rows}
    file_keys = set(file_components)
    result_rows = []
    for item in source_msi["files"]:
        source = item.get("mapping")
        if not source or item.get("mapping_candidate_count") != 1:
            result_rows.append({"file_key": item["file_key"], "filename": item["filename_long"],
                                "status": "source_mapping_unresolved"})
            continue
        component_key = file_components.get(item["file_key"])
        component = components.get(component_key, {})
        component_id = component.get("component_id")
        if not component_id:
            result_rows.append({"file_key": item["file_key"], "filename": item["filename_long"],
                                "component": component_key, "status": "component_id_missing",
                                "source_path": source["source_path"], "source_sha256": source["source_sha256"]})
            continue

        state, registered_path = api.component_path(product_code, component_id)
        context_states = {}
        for context_name, context_code in INSTALL_CONTEXTS.items():
            error_code, context_state = api.query_component_state(product_code, component_id, context_code)
            context_states[context_name] = {"error_code": error_code, "install_state_code": context_state,
                                            "install_state": INSTALL_STATES.get(context_state, "unrecognized")}
        candidate = registered_path or None
        method = "windows_installer_component_path"
        key_path = component.get("key_path") or ""
        if candidate and key_path in file_keys and key_path != item["file_key"]:
            candidate = str(PureWindowsPath(candidate).parent / item["filename_long"])
            method = "component_file_keypath_directory_plus_msi_filename"
        elif candidate and key_path and key_path not in file_keys:
            candidate = None
            method = "not_derived_non_file_component_keypath"
        elif candidate and not key_path:
            candidate = str(PureWindowsPath(candidate) / item["filename_long"])
            method = "component_directory_keypath_plus_msi_filename"

        target = Path(candidate) if candidate else None
        if target and target.is_file():
            installed_size = target.stat().st_size
            installed_hash = sha256_file(target)
            status = "exact_bytes" if installed_hash.casefold() == source["source_sha256"].casefold() else "different_bytes"
        elif target:
            installed_size = None
            installed_hash = None
            status = "component_path_target_missing"
        else:
            installed_size = None
            installed_hash = None
            if registered_path:
                status = "path_not_derived"
            else:
                status = {
                    -7: "component_disabled", 2: "component_absent", -1: "component_state_unknown",
                    -6: "component_state_bad_config", 0: "component_broken", 1: "component_advertised",
                    4: "component_source_state", -4: "component_source_absent",
                }.get(state, "component_path_not_reported")
        result_rows.append({
            "file_key": item["file_key"], "filename": item["filename_long"],
            "component": component_key, "component_id": component_id,
            "component_key_path": key_path or None, "install_state_code": state,
            "install_state": INSTALL_STATES.get(state, "unrecognized"),
            "context_states": context_states,
            "component_path": registered_path or None, "target_candidate": candidate,
            "path_method": method, "status": status,
            "source_path": source["source_path"], "source_size_bytes": source["source_size_bytes"],
            "source_sha256": source["source_sha256"],
            "installed_size_bytes": installed_size, "installed_sha256": installed_hash,
        })

    return {
        "msi_relative_path": source_msi["msi_relative_path"], "product_code": product_code,
        "product_name": api.product_info(product_code, "ProductName"),
        "install_location": api.product_info(product_code, "InstallLocation"),
        "cached_msi": str(cached_msi), "cached_msi_sha256": cached_hash,
        "transforms": [{"path": str(path), "size_bytes": path.stat().st_size, "sha256": sha256_file(path)}
                       for path in transforms],
        "file_rows": result_rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload-map", required=True, help="msi-payload-map JSON manifest")
    parser.add_argument("--msi-relative-path", required=True, help="Exact MSI relative path from that manifest")
    parser.add_argument("--product-code", required=True, help="Registered Windows Installer ProductCode GUID")
    parser.add_argument("--out", required=True, help="New JSON output file; existing files are refused")
    args = parser.parse_args()
    payload_path = Path(args.payload_map).resolve(strict=True)
    output = Path(args.out).resolve(strict=False)
    if output.exists():
        parser.error(f"output already exists: {output}")
    payload = json.loads(payload_path.read_text(encoding="utf-8-sig"))
    api = InstallerApi()
    result = audit_one(api, payload, args.msi_relative_path, args.product_code)
    rows = result["file_rows"]
    manifest = {
        "schema": "desktop-app-toolkit.msi-installed-component-paths.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "payload_manifest": str(payload_path), "payload_manifest_sha256": sha256_file(payload_path),
        "method": "Read-only cached MSI database with registered transforms; transformed File/Component rows; MsiGetComponentPathW and MsiQueryComponentStateW across all install contexts; exact target SHA-256 comparison",
        "row_count": len(rows), "exact_bytes": sum(row["status"] == "exact_bytes" for row in rows),
        "different_bytes": sum(row["status"] == "different_bytes" for row in rows),
        "component_disabled": sum(row["status"] == "component_disabled" for row in rows),
        "component_absent": sum(row["status"] == "component_absent" for row in rows),
        "component_path_not_reported": sum(row["status"] == "component_path_not_reported" for row in rows),
        "other_unresolved": sum(row["status"] not in {"exact_bytes", "different_bytes", "component_disabled",
                                                          "component_absent", "component_path_not_reported"} for row in rows),
        "result": result,
        "scope_note": "Queries the current registered product/component state only. Unreported paths do not prove payload absence. Directory-derived sibling paths are labelled candidates. No MSI install, repair, remove, custom action, or application execution occurs.",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: manifest[key] for key in
                      ("row_count", "exact_bytes", "different_bytes", "component_disabled", "component_absent",
                       "component_path_not_reported", "other_unresolved")},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
