#!/usr/bin/env python3
"""Verify real HLSL PE resource payloads, compile named entries and emit Rust byte bindings."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rust_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def entry_points(text: str) -> list[dict[str, str]]:
    # Mask comments and string literals without changing offsets or newlines.
    masked = list(text)
    pattern = re.compile(r'//[^\r\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
    for match in pattern.finditer(text):
        for i in range(match.start(), match.end()):
            if masked[i] not in "\r\n":
                masked[i] = " "
    clean = "".join(masked)
    found = {}
    for match in re.finditer(r"(?m)^\s*[\w<>:,\[\] ]+?\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?::[^{}\r\n]+)?\s*\{", clean):
        name = match.group(1)
        stage = name.rsplit("_", 1)[-1]
        if stage in {"VS", "GS", "PS"}:
            found[name] = stage.lower()
    return [{"entry": name, "stage": stage} for name, stage in sorted(found.items())]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--coverage", type=Path, required=True)
    ap.add_argument("--resource-types", nargs="+", default=["PC_SHADER"])
    ap.add_argument("--export-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--dxc", type=Path)
    ap.add_argument("--fxc", type=Path)
    a = ap.parse_args()
    cov = json.loads(a.coverage.read_text(encoding="utf-8-sig"))
    if cov.get("schema") != "pe-resource-payload-coverage-v1" or cov.get("raw_payload_dump_validation_error_count") != 0:
        ap.error("coverage must be verified pe-resource-payload-coverage-v1 JSON")
    source_root = Path(cov["source_root"]).resolve()
    raw_root = Path(cov["raw_payload_supplement_root"]).resolve()
    export_root, out_path = a.export_dir.resolve(strict=False), a.out.resolve(strict=False)
    if export_root.exists() and (not export_root.is_dir() or any(export_root.iterdir())):
        ap.error("export directory must be new or empty")
    if export_root.is_relative_to(source_root) or export_root.is_relative_to(raw_root):
        ap.error("export directory must be outside source trees")
    if out_path.exists() or out_path.is_relative_to(source_root) or out_path.is_relative_to(raw_root) or out_path.is_relative_to(export_root):
        ap.error("report must be new and outside source/export trees")
    dxc = a.dxc or (Path(shutil.which("dxc.exe") or shutil.which("dxc")) if shutil.which("dxc.exe") or shutil.which("dxc") else None)
    fxc = a.fxc or (Path(shutil.which("fxc.exe") or shutil.which("fxc")) if shutil.which("fxc.exe") or shutil.which("fxc") else None)
    if not dxc or not dxc.is_file():
        ap.error("DXC not found; pass --dxc")
    requested = set(a.resource_types)
    rows = cov.get("matches", []) + cov.get("unmatched_payloads", [])
    selected = [r for r in rows if r.get("resource_path") and r["resource_path"][0] in requested]
    if not selected or requested - {r["resource_path"][0] for r in selected}:
        ap.error("requested resource type absent from coverage")
    export_root.mkdir(parents=True, exist_ok=True)
    (export_root / "payloads").mkdir()
    (export_root / "compiled").mkdir()
    modules, errors, records, outputs = {}, [], [], {}
    for row in sorted(selected, key=lambda r: (r["source_file"].casefold(), r["resource_path"])):
        module = row["source_file"]
        try:
            mp = (source_root / module).resolve()
            if not mp.is_relative_to(source_root):
                raise ValueError("source path escapes source root")
            if module not in modules:
                modules[module] = sha256(mp.read_bytes())
                expected = cov.get("source_modules", {}).get(module, {}).get("sha256")
                if modules[module] != expected:
                    raise ValueError("source PE SHA-256 differs from coverage")
            rel = row.get("dumped_file")
            pp = (raw_root / rel).resolve() if rel else raw_root
            if not rel or not pp.is_relative_to(raw_root):
                raise ValueError("payload path absent or escapes raw root")
            blob = pp.read_bytes()
            digest = sha256(blob)
            if len(blob) != row["size"] or digest != row["sha256"]:
                raise ValueError("payload size/SHA-256 differs from coverage")
            text = blob.decode("utf-8-sig", "strict")
            entries = entry_points(text)
            pay_name = digest + ".hlsl"
            pay_path = export_root / "payloads" / pay_name
            if pay_path.exists() and pay_path.read_bytes() != blob:
                raise ValueError("same payload hash maps to different bytes")
            pay_path.write_bytes(blob)
            compiles = []
            dx11 = any("DX11" in str(p).upper() for p in row["resource_path"])
            compilers = [("dxc", dxc, {"vs": "vs_6_0", "gs": "gs_6_0", "ps": "ps_6_0"})]
            if dx11 and fxc and fxc.is_file():
                compilers.append(("fxc", fxc, {"vs": "vs_5_0", "gs": "gs_5_0", "ps": "ps_5_0"}))
            for compiler, exe, profiles in compilers:
                for ep in entries:
                    stage, name = ep["stage"], ep["entry"]
                    suffix = ".dxil" if compiler == "dxc" else ".cso"
                    out_name = f"{digest}-{name}-{compiler}{suffix}"
                    binary = export_root / "compiled" / out_name
                    if compiler == "dxc":
                        cmd = [str(exe), "-T", profiles[stage], "-E", name, "-Fo", str(binary), str(pp)]
                    else:
                        cmd = [str(exe), "/T", profiles[stage], "/E", name, "/Fo", str(binary), str(pp)]
                    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
                    ok = proc.returncode == 0 and binary.is_file()
                    item = {"compiler": compiler, "entry": name, "stage": stage, "profile": profiles[stage],
                            "exit_code": proc.returncode, "success": ok,
                            "diagnostic": (proc.stderr or proc.stdout).strip()}
                    if ok:
                        built = binary.read_bytes()
                        item.update({"file": "compiled/" + out_name, "size_bytes": len(built), "sha256": sha256(built)})
                        outputs[item["file"]] = (out_name, built)
                    compiles.append(item)
            records.append({"source_file": module, "resource_path": row["resource_path"],
                            "source_module_sha256": modules[module], "source_payload_sha256": digest,
                            "source_size_bytes": len(blob), "encoding": "UTF-8", "entry_points": entries,
                            "payload_file": "payloads/" + pay_name, "compilations": compiles})
        except Exception as exc:
            errors.append({"source_file": module, "resource_path": row.get("resource_path"),
                           "error": f"{type(exc).__name__}: {exc}"})
    rust = ["// Exact HLSL PE resources and successfully compiled shader outputs; no runtime behavior is implied.",
            "#[derive(Clone, Copy, Debug)]", "pub struct PeHlslResource { pub source_file: &'static str, pub resource_path: &'static str, pub payload_sha256: &'static str, pub source: &'static [u8] }", "pub static RESOURCES: &[PeHlslResource] = &[" ]
    for rec in records:
        rust.append("    PeHlslResource { source_file: %s, resource_path: %s, payload_sha256: %s, source: include_bytes!(%s) }," % (
            rust_string(rec["source_file"]), rust_string("/".join(rec["resource_path"])), rust_string(rec["source_payload_sha256"]), rust_string(rec["payload_file"])))
    rust.extend([" ];", "#[derive(Clone, Copy, Debug)]", "pub struct PeHlslBinary { pub payload_sha256: &'static str, pub entry: &'static str, pub compiler: &'static str, pub bytes: &'static [u8] }", "pub static BINARIES: &[PeHlslBinary] = &[" ])
    for rec in records:
        for item in rec["compilations"]:
            if item["success"]:
                rust.append("    PeHlslBinary { payload_sha256: %s, entry: %s, compiler: %s, bytes: include_bytes!(%s) }," % (
                    rust_string(rec["source_payload_sha256"]), rust_string(item["entry"]), rust_string(item["compiler"]), rust_string(item["file"])))
    rust.append("];")
    rust_path = export_root / "hlsl_resources.rs"
    rust_path.write_text("\n".join(rust) + "\n", encoding="utf-8", newline="\n")
    report = {"schema": "pe-resource-hlsl-rust-build-v1", "source_root": str(source_root), "raw_payload_root": str(raw_root),
              "coverage_report": str(a.coverage.resolve()), "resource_types": sorted(requested),
              "selected_resource_leaf_count": len(selected), "source_modules_hash_verified": len(modules),
              "source_errors": errors, "source_error_count": len(errors), "resource_count": len(records),
              "entry_count": sum(len(r["entry_points"]) for r in records), "compilation_count": sum(len(r["compilations"]) for r in records),
              "compilation_success_count": sum(i["success"] for r in records for i in r["compilations"]),
              "compilation_failure_count": sum(not i["success"] for r in records for i in r["compilations"]),
              "rust_source": str(rust_path.resolve()), "rust_source_sha256": sha256(rust_path.read_bytes()),
              "resources": records, "scope": "Verified UTF-8 HLSL PE payloads, heuristically named VS/GS/PS entry compilation and exact Rust byte bindings; no GPU runtime or AutoCAD behavior is implemented."}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("selected_resource_leaf_count", "resource_count", "entry_count", "compilation_count", "compilation_success_count", "compilation_failure_count", "source_error_count", "rust_source_sha256")}))
    return 1 if errors or report["compilation_failure_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
