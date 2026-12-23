#!/usr/bin/env python3
"""Extract COM type-library metadata from verified PE TYPELIB payloads, including nested PE resources."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rust(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--coverage", type=Path, required=True)
    ap.add_argument("--resource-types", nargs="+", default=["TYPELIB"])
    ap.add_argument("--export-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--typelib-extractor", type=Path, default=Path(__file__).with_name("extract_com_typelib_metadata.ps1"))
    ap.add_argument("--pe-extractor", type=Path, default=Path(__file__).with_name("deep_pe_rsrc_extractor.py"))
    args = ap.parse_args()
    cov = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if cov.get("schema") != "pe-resource-payload-coverage-v1" or cov.get("raw_payload_dump_validation_error_count") != 0:
        ap.error("coverage must be verified pe-resource-payload-coverage-v1 JSON")
    source_root = Path(cov["source_root"]).resolve()
    raw_root = Path(cov["raw_payload_supplement_root"]).resolve()
    out = args.export_dir.resolve(strict=False)
    report_path = args.out.resolve(strict=False)
    for name, path in (("type-library extractor", args.typelib_extractor), ("PE extractor", args.pe_extractor)):
        if not path.is_file():
            ap.error(f"{name} is absent: {path}")
    if not source_root.is_dir() or not raw_root.is_dir():
        ap.error("coverage source and raw payload roots must exist")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        ap.error("export directory must be new or empty")
    if out.is_relative_to(source_root) or out.is_relative_to(raw_root):
        ap.error("export directory must be outside source trees")
    if report_path.exists() or report_path.is_relative_to(source_root) or report_path.is_relative_to(raw_root) or report_path.is_relative_to(out):
        ap.error("report path must be new and outside source/export trees")
    requested = set(args.resource_types)
    rows = [r for r in cov.get("matches", []) + cov.get("unmatched_payloads", [])
            if r.get("resource_path") and r["resource_path"][0] in requested]
    if not rows or requested - {r["resource_path"][0] for r in rows}:
        ap.error("requested resource type absent from verified inventory")
    out.mkdir(parents=True, exist_ok=True)
    input_dir = out / "typelib_inputs"
    input_dir.mkdir()
    nested_dir = out / "nested_pe"
    nested_dir.mkdir()
    root_payload_dir = out / "root_payloads"
    root_payload_dir.mkdir()
    nested_resource_dir = out / "nested_pe_resources"
    nested_resource_dir.mkdir()
    metadata_dir = out / "com_metadata"
    metadata_static_dir = out / "metadata_static"
    metadata_static_dir.mkdir()
    source_hashes: dict[str, str] = {}
    module_errors: list[dict[str, Any]] = []
    payload_errors: list[dict[str, Any]] = []
    nested_errors: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    root_records: list[dict[str, Any]] = []
    child_records: list[dict[str, Any]] = []
    typelib_inputs: list[dict[str, Any]] = []

    def stage_typelib(data: bytes, origin: dict[str, Any], suffix: str = "tlb") -> None:
        digest = sha(data)
        key = hashlib.sha256((origin["source_file"] + "/" + "/".join(origin["resource_path"]) + "/" + str(origin.get("nested_resource_path", []))).encode()).hexdigest()
        target = input_dir / f"{key}.{suffix}"
        target.write_bytes(data)
        if target.read_bytes() != data:
            payload_errors.append({"file": str(target), "error": "staged type-library payload readback mismatch"})
            return
        typelib_inputs.append({**origin, "staged_path": str(target), "type_library_size": len(data),
                               "type_library_sha256": digest})

    for row in sorted(rows, key=lambda r: (r["source_file"].casefold(), r["resource_path"])):
        source_file = row["source_file"]
        module = (source_root / source_file).resolve()
        if not module.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "module path escapes source root"})
            continue
        if source_file not in source_hashes:
            try:
                value = sha(module.read_bytes())
                expected = cov.get("source_modules", {}).get(source_file, {}).get("sha256")
                if value != expected:
                    raise ValueError("module SHA-256 differs from verified inventory")
                source_hashes[source_file] = value
            except Exception as exc:
                module_errors.append({"source_file": source_file, "error": f"{type(exc).__name__}: {exc}"})
                continue
        rel = row.get("dumped_file")
        raw_path = (raw_root / rel).resolve() if rel else raw_root
        try:
            if not rel or not raw_path.is_relative_to(raw_root):
                raise ValueError("payload path absent or escapes raw root")
            data = raw_path.read_bytes()
            digest = sha(data)
            if len(data) != row["size"] or digest != row["sha256"]:
                raise ValueError("payload size/SHA-256 differs from verified inventory")
        except Exception as exc:
            payload_errors.append({"source_file": source_file, "resource_path": row["resource_path"],
                                   "error": f"{type(exc).__name__}: {exc}"})
            continue
        origin = {"source_file": source_file, "source_module_sha256": source_hashes[source_file],
                  "resource_path": row["resource_path"], "parent_payload_sha256": digest}
        root_payload = root_payload_dir / f"{digest}.bin"
        if root_payload.exists() and root_payload.read_bytes() != data:
            payload_errors.append({"source_file": source_file, "resource_path": row["resource_path"],
                                   "error": "same payload hash has unequal root resource bytes"})
            continue
        if not root_payload.exists():
            root_payload.write_bytes(data)
        if root_payload.read_bytes() != data:
            payload_errors.append({"source_file": source_file, "resource_path": row["resource_path"],
                                   "error": "root resource payload output readback mismatch"})
            continue
        root_records.append({**origin, "payload_size": len(data), "payload_sha256": digest,
                             "payload_file": root_payload.relative_to(out).as_posix(),
                             "payload_signature_hex": data[:4].hex().upper()})
        if data.startswith(b"MSFT"):
            stage_typelib(data, origin)
            root_records[-1]["classification"] = "direct_msft_type_library"
        elif data.startswith(b"MZ"):
            root_name = hashlib.sha256((source_file + "/" + "/".join(row["resource_path"])).encode()).hexdigest()
            pe_path = nested_dir / f"{root_name}.bin"
            pe_path.write_bytes(data)
            nested_out = nested_dir / f"{root_name}.resources"
            nested_report = nested_dir / f"{root_name}.pe.json"
            try:
                proc = subprocess.run([sys.executable, str(args.pe_extractor), "--pe", str(pe_path),
                                       "--dump-resources", str(nested_out), "--out", str(nested_report)],
                                      capture_output=True, text=True, encoding="utf-8", errors="replace")
                if proc.returncode != 0:
                    raise RuntimeError(f"nested PE extractor exited {proc.returncode}: {proc.stderr[-2000:]}")
                pe_index = json.loads(nested_report.read_text(encoding="utf-8-sig"))
                dump = pe_index.get("raw_resource_dump", {})
                if pe_index.get("source_sha256") != digest or dump.get("status") != "complete" or dump.get("errors"):
                    raise ValueError("nested PE source/resource dump status or hash mismatch")
                root_records[-1]["classification"] = "embedded_pe_container"
                root_records[-1]["nested_pe_resource_count"] = dump.get("resource_count")
                for leaf in dump.get("resources", []):
                    child_path = Path(leaf["file"]).resolve()
                    if not child_path.is_relative_to(nested_out.resolve()):
                        raise ValueError("nested PE output escaped its output root")
                    child_data = child_path.read_bytes()
                    child_sha = sha(child_data)
                    if len(child_data) != leaf["size"] or child_sha != leaf["sha256"]:
                        raise ValueError("nested PE leaf size/SHA-256 mismatch")
                    preserved = nested_resource_dir / f"{child_sha}.bin"
                    if not preserved.exists():
                        preserved.write_bytes(child_data)
                    if preserved.read_bytes() != child_data:
                        raise ValueError("nested PE leaf output byte mismatch")
                    child = {**origin, "nested_resource_path": leaf["resource_path"],
                             "nested_resource_size": len(child_data), "nested_resource_sha256": child_sha,
                             "nested_payload_file": str(preserved.relative_to(out).as_posix())}
                    child_records.append(child)
                    if leaf["resource_path"] and leaf["resource_path"][0] == "TYPELIB" and child_data.startswith(b"MSFT"):
                        stage_typelib(child_data, child)
                    elif leaf["resource_path"] and leaf["resource_path"][0] == "TYPELIB":
                        unresolved.append({**child, "reason": "nested TYPELIB leaf is not MSFT"})
            except Exception as exc:
                nested_errors.append({"source_file": source_file, "resource_path": row["resource_path"],
                                      "error": f"{type(exc).__name__}: {exc}"})
        else:
            root_records[-1]["classification"] = "unresolved_signature"
            unresolved.append({**origin, "payload_signature_hex": data[:16].hex().upper(),
                               "reason": "resource is neither an MSFT TLB nor an embedded MZ/PE"})

    metadata_records: list[dict[str, Any]] = []
    typelib_manifest_path = None
    if typelib_inputs and not payload_errors and not nested_errors:
        source_list = out / "typelib-source-list.json"
        source_list.write_text(json.dumps([x["staged_path"] for x in typelib_inputs], indent=2) + "\n", encoding="utf-8")
        proc = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                               str(args.typelib_extractor), "-SourceListJson", str(source_list), "-OutDir", str(metadata_dir)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            nested_errors.append({"stage": "LoadTypeLibEx", "returncode": proc.returncode,
                                  "stderr_tail": proc.stderr[-4000:], "stdout_tail": proc.stdout[-2000:]})
        else:
            typelib_manifest_path = metadata_dir / "manifest.json"
            manifest = json.loads(typelib_manifest_path.read_text(encoding="utf-8-sig"))
            if manifest.get("source_count") != len(typelib_inputs):
                nested_errors.append({"stage": "LoadTypeLibEx", "error": "metadata source count mismatch"})
            by_path = {str(Path(x["staged_path"]).resolve()).casefold(): x for x in typelib_inputs}
            for file_row in manifest.get("files", []):
                lineage = by_path.get(str(Path(file_row["source"]).resolve()).casefold())
                if lineage is None or file_row["source_sha256"] != lineage["type_library_sha256"]:
                    nested_errors.append({"stage": "LoadTypeLibEx", "source": file_row.get("source"),
                                          "error": "metadata source does not reconcile to staged resource"})
                    continue
                meta_path = Path(file_row["json"])
                meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
                stable_metadata = {
                    "type_library_size": file_row["source_size_bytes"],
                    "type_library_sha256": file_row["source_sha256"],
                    "type_count": file_row["type_count"],
                    "function_count": file_row["function_count"],
                    "variable_count": file_row["variable_count"],
                    "metadata": meta.get("metadata"),
                    "limitations": meta.get("limitations"),
                }
                stable_bytes = (json.dumps(stable_metadata, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                stable_path = metadata_static_dir / f"{lineage['type_library_sha256']}.typelib.json"
                if stable_path.exists() and stable_path.read_bytes() != stable_bytes:
                    nested_errors.append({"stage": "metadata canonicalization", "file": str(stable_path),
                                          "error": "same TLB hash produced unequal canonical metadata"})
                    continue
                stable_path.write_bytes(stable_bytes)
                metadata_records.append({**lineage, "metadata_relative_path": stable_path.relative_to(out).as_posix(),
                                         "metadata_json_sha256": sha(stable_bytes),
                                         "type_count": file_row["type_count"],
                                         "function_count": file_row["function_count"],
                                         "variable_count": file_row["variable_count"],
                                         "metadata": meta.get("metadata")})
            if len(metadata_records) != len(typelib_inputs):
                nested_errors.append({"stage": "LoadTypeLibEx", "error": "metadata record count mismatch"})

    rust_lines = ["// COM typelib metadata and exact PE resource bytes with provenance.",
                  "#[derive(Clone, Copy, Debug)]",
                  "pub struct PeRootTypeLibResource { pub source_file: &'static str, pub resource_path: &'static str, pub source_module_sha256: &'static str, pub payload_sha256: &'static str, pub bytes: &'static [u8] }",
                  "pub static ROOT_TYPELIB_RESOURCES: &[PeRootTypeLibResource] = &[" ]
    for record in root_records:
        rust_lines.append("    PeRootTypeLibResource { source_file: %s, resource_path: %s, source_module_sha256: %s, payload_sha256: %s, bytes: include_bytes!(%s) }," % (
            rust(record["source_file"]), rust("/".join(record["resource_path"])),
            rust(record["source_module_sha256"]), rust(record["payload_sha256"]), rust(record["payload_file"])))
    rust_lines.extend(["];", "#[derive(Clone, Copy, Debug)]",
                       "pub struct NestedPeResourceLeaf { pub source_file: &'static str, pub container_resource_path: &'static str, pub nested_resource_path: &'static str, pub parent_payload_sha256: &'static str, pub payload_sha256: &'static str, pub bytes: &'static [u8] }",
                       "pub static NESTED_PE_RESOURCE_LEAVES: &[NestedPeResourceLeaf] = &[" ])
    for record in child_records:
        rust_lines.append("    NestedPeResourceLeaf { source_file: %s, container_resource_path: %s, nested_resource_path: %s, parent_payload_sha256: %s, payload_sha256: %s, bytes: include_bytes!(%s) }," % (
            rust(record["source_file"]), rust("/".join(record["resource_path"])),
            rust("/".join(record["nested_resource_path"])), rust(record["parent_payload_sha256"]),
            rust(record["nested_resource_sha256"]), rust(record["nested_payload_file"])))
    rust_lines.extend(["];", "#[derive(Clone, Copy, Debug)]",
                  "pub struct PeTypeLibraryResource { pub source_file: &'static str, pub resource_path: &'static str, pub nested_resource_path: &'static str, pub source_module_sha256: &'static str, pub parent_payload_sha256: &'static str, pub typelib_sha256: &'static str, pub metadata_sha256: &'static str, pub type_count: u32, pub function_count: u32, pub variable_count: u32, pub bytes: &'static [u8], pub metadata_json: &'static [u8] }",
                  "pub static TYPELIBS: &[PeTypeLibraryResource] = &[" ])
    for record in metadata_records:
        rel = "typelib_inputs/" + Path(record["staged_path"]).name
        nested = "/".join(record.get("nested_resource_path", []))
        rust_lines.append("    PeTypeLibraryResource { source_file: %s, resource_path: %s, nested_resource_path: %s, source_module_sha256: %s, parent_payload_sha256: %s, typelib_sha256: %s, metadata_sha256: %s, type_count: %d, function_count: %d, variable_count: %d, bytes: include_bytes!(%s), metadata_json: include_bytes!(%s) }," % (
            rust(record["source_file"]), rust("/".join(record["resource_path"])), rust(nested),
            rust(record["source_module_sha256"]), rust(record["parent_payload_sha256"]),
            rust(record["type_library_sha256"]), rust(record["metadata_json_sha256"]),
            record["type_count"], record["function_count"], record["variable_count"],
            rust(rel), rust(record["metadata_relative_path"])))
    rust_lines.append("];\n")
    rust_path = out / "pe_typelib_metadata.rs"
    rust_path.write_text("\n".join(rust_lines), encoding="utf-8", newline="\n")
    report = {
        "schema": "pe-resource-typelib-index-v1", "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root), "raw_payload_root": str(raw_root),
        "resource_types": sorted(requested), "selected_root_resource_count": len(rows),
        "source_modules_hash_verified": len(source_hashes), "source_module_errors": module_errors,
        "source_module_error_count": len(module_errors), "payload_integrity_errors": payload_errors,
        "payload_integrity_error_count": len(payload_errors), "nested_pe_errors": nested_errors,
        "nested_pe_error_count": len(nested_errors), "unresolved_resources": unresolved,
        "unresolved_resource_count": len(unresolved), "root_resources": root_records,
        "unique_root_payload_count": len({r["payload_sha256"] for r in root_records}),
        "nested_pe_resource_count": len(child_records), "nested_pe_resources": child_records,
        "type_library_input_count": len(typelib_inputs), "type_library_metadata_count": len(metadata_records),
        "type_library_metadata_records": metadata_records,
        "aggregate_type_count": sum(x["type_count"] for x in metadata_records),
        "aggregate_function_count": sum(x["function_count"] for x in metadata_records),
        "aggregate_variable_count": sum(x["variable_count"] for x in metadata_records),
        "com_metadata_manifest": str(typelib_manifest_path) if typelib_manifest_path else None,
        "rust_source": str(rust_path.resolve()), "rust_source_sha256": sha(rust_path.read_bytes()),
        "scope": "MSFT COM type-library metadata read with LoadTypeLibEx(REGKIND_NONE), exact TLB/payload bytes, and resource provenance only. This does not implement COM ABI, marshaling, server behavior, or AutoCAD functionality in Rust.",
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    hard_errors = module_errors or payload_errors or nested_errors or len(metadata_records) != len(typelib_inputs)
    if hard_errors or unresolved or len(root_records) != len(rows):
        return 1
    print(json.dumps({k: report[k] for k in ("selected_root_resource_count", "source_modules_hash_verified", "nested_pe_resource_count", "type_library_input_count", "type_library_metadata_count", "aggregate_type_count", "aggregate_function_count", "aggregate_variable_count", "unresolved_resource_count", "rust_source_sha256")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
