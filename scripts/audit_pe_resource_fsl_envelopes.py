#!/usr/bin/env python3
"""Index observed #1Y# envelopes in real PE resource payloads and bind exact bytes to Rust."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from extract_visual_lisp_fsl import index_fsl


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rust_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--coverage", type=Path, required=True)
    ap.add_argument("--resource-types", nargs="+", default=["#1212"])
    ap.add_argument("--export-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    cov = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if cov.get("schema") != "pe-resource-payload-coverage-v1" or cov.get("raw_payload_dump_validation_error_count") != 0:
        ap.error("coverage must be verified pe-resource-payload-coverage-v1 JSON")
    source_root = Path(cov["source_root"]).resolve()
    raw_root = Path(cov["raw_payload_supplement_root"]).resolve()
    out_root, out_path = args.export_dir.resolve(strict=False), args.out.resolve(strict=False)
    if not source_root.is_dir() or not raw_root.is_dir():
        ap.error("coverage source and raw payload roots must exist")
    if out_root.exists() and (not out_root.is_dir() or any(out_root.iterdir())):
        ap.error("export directory must be new or empty")
    if out_root.is_relative_to(source_root) or out_root.is_relative_to(raw_root):
        ap.error("export directory must be outside source trees")
    if out_path.exists() or out_path.is_relative_to(source_root) or out_path.is_relative_to(raw_root) or out_path.is_relative_to(out_root):
        ap.error("report path must be new and outside source/export trees")
    requested = set(args.resource_types)
    all_rows = cov.get("matches", []) + cov.get("unmatched_payloads", [])
    selected = [r for r in all_rows if r.get("resource_path") and r["resource_path"][0] in requested]
    present = {r["resource_path"][0] for r in selected}
    if not selected or requested - present:
        ap.error("requested resource type absent from verified coverage")

    module_hashes: dict[str, str] = {}
    module_errors: list[dict[str, Any]] = []
    payload_errors: list[dict[str, Any]] = []
    envelope_errors: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    unique_payloads: dict[str, bytes] = {}
    for row in sorted(selected, key=lambda r: (r["source_file"].casefold(), r["resource_path"])):
        src = row["source_file"]
        module_path = (source_root / src).resolve()
        if not module_path.is_relative_to(source_root):
            module_errors.append({"source_file": src, "error": "source path escapes source root"})
            continue
        if src not in module_hashes:
            try:
                digest = sha256(module_path.read_bytes())
                expected = cov.get("source_modules", {}).get(src, {}).get("sha256")
                if digest != expected:
                    raise ValueError("source PE SHA-256 differs from verified inventory")
                module_hashes[src] = digest
            except Exception as exc:
                module_errors.append({"source_file": src, "error": f"{type(exc).__name__}: {exc}"})
                continue
        rel = row.get("dumped_file")
        payload_path = (raw_root / rel).resolve() if rel else raw_root
        try:
            if not rel or not payload_path.is_relative_to(raw_root):
                raise ValueError("payload path absent or escapes raw root")
            data = payload_path.read_bytes()
            digest = sha256(data)
            if len(data) != row["size"] or digest != row["sha256"]:
                raise ValueError("payload size/SHA-256 differs from verified inventory")
        except Exception as exc:
            payload_errors.append({"source_file": src, "resource_path": row["resource_path"],
                                   "error": f"{type(exc).__name__}: {exc}"})
            continue
        try:
            envelope = index_fsl(data)
        except Exception as exc:
            envelope_errors.append({"source_file": src, "resource_path": row["resource_path"],
                                    "source_payload_sha256": digest,
                                    "error": f"{type(exc).__name__}: {exc}"})
            continue
        prior = unique_payloads.get(digest)
        if prior is not None and prior != data:
            envelope_errors.append({"source_file": src, "resource_path": row["resource_path"],
                                    "source_payload_sha256": digest, "error": "SHA-256 collision with unequal bytes"})
            continue
        unique_payloads[digest] = data
        records.append({"source_file": src, "source_module_sha256": module_hashes[src],
                        "resource_path": row["resource_path"], "source_payload_size": len(data),
                        "source_payload_sha256": digest,
                        "observed_envelope_format": "#1Y# header + opaque body",
                        "header_hex": envelope["header_hex"], "header_bytes": envelope["header_bytes"],
                        "header_line_ending": envelope["header_line_ending"],
                        "body_offset": envelope["body_offset"], "body_bytes": envelope["body_bytes"],
                        "body_sha256": envelope["body_sha256"]})

    out_root.mkdir(parents=True, exist_ok=True)
    payload_dir = out_root / "payloads"
    payload_dir.mkdir()
    output_payloads = []
    for digest, data in sorted(unique_payloads.items()):
        target = payload_dir / f"{digest}.fsl-envelope"
        target.write_bytes(data)
        readback = target.read_bytes()
        if readback != data or sha256(readback) != digest:
            payload_errors.append({"file": str(target), "error": "exported envelope readback mismatch"})
        output_payloads.append({"file": target.relative_to(out_root).as_posix(),
                                "size": len(readback), "sha256": sha256(readback)})
    rust_lines = [
        "// Exact PE #1Y# resource envelopes; opaque bodies are not executed or translated.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct PeFslEnvelopeResource { pub source_file: &'static str, pub resource_path: &'static str, pub source_module_sha256: &'static str, pub payload_sha256: &'static str, pub header_bytes: u32, pub body_offset: u32, pub body_bytes: u32, pub body_sha256: &'static str, pub bytes: &'static [u8] }",
        "pub static RESOURCES: &[PeFslEnvelopeResource] = &[",
    ]
    for row in records:
        rust_lines.append("    PeFslEnvelopeResource { source_file: %s, resource_path: %s, source_module_sha256: %s, payload_sha256: %s, header_bytes: %d, body_offset: %d, body_bytes: %d, body_sha256: %s, bytes: include_bytes!(%s) }," % (
            rust_string(row["source_file"]), rust_string("/".join(row["resource_path"])),
            rust_string(row["source_module_sha256"]), rust_string(row["source_payload_sha256"]),
            row["header_bytes"], row["body_offset"], row["body_bytes"], rust_string(row["body_sha256"]),
            rust_string("payloads/" + row["source_payload_sha256"] + ".fsl-envelope")))
    rust_lines.append("];\n")
    rust_path = out_root / "pe_fsl_envelopes.rs"
    rust_path.write_text("\n".join(rust_lines), encoding="utf-8", newline="\n")
    report = {
        "schema": "pe-resource-fsl-envelope-index-v1", "source_root": str(source_root),
        "raw_payload_root": str(raw_root), "coverage_report": str(args.coverage.resolve()),
        "resource_types": sorted(requested), "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(module_hashes), "source_module_errors": module_errors,
        "source_module_error_count": len(module_errors), "payload_integrity_errors": payload_errors,
        "payload_integrity_error_count": len(payload_errors), "envelope_parse_errors": envelope_errors,
        "envelope_parse_error_count": len(envelope_errors), "indexed_resource_count": len(records),
        "unique_payload_count": len(unique_payloads), "output_payloads": output_payloads,
        "rust_source": str(rust_path.resolve()), "rust_source_sha256": sha256(rust_path.read_bytes()),
        "resources": records,
        "scope": "Recognizes the observed #1Y# header boundary and preserves exact envelope bytes. Header fields and body semantics remain unassigned; no decrypt, disassembly, execution, or application behavior is claimed.",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if module_errors or payload_errors or envelope_errors or len(records) != len(selected):
        return 1
    print(json.dumps({k: report[k] for k in ("selected_resource_leaf_count", "source_modules_hash_verified", "indexed_resource_count", "unique_payload_count", "envelope_parse_error_count", "rust_source_sha256")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
