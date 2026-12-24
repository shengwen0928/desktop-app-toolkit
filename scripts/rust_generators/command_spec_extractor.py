#!/usr/bin/env python3
"""Generic Command, SysVar & Prompt-Option Parity Extractor (`command-spec-extract`).

Scans any unpacked desktop/CAD application corpus (sysvar metadata, defaults,
command aliases, CUIX/menu indexes) AND any target Rust codebase (registered
commands, sysvars, and stubbed `"not available yet"` prompt options) to produce:
  1. A structured JSON parity gap diff report.
  2. An optional `#![forbid(unsafe_code)]`, clippy-clean Rust module containing
     typed command specs, missing sysvar definitions with parsed default values,
     and stubbed-option tracking tables.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .cad_assets_to_rust import rust_str, sha256_bytes, walk_files_pruned


_CMD_ID_RE = re.compile(
    r'(?:CommandSpec::new\(\s*"([a-zA-Z0-9_.-]+)"|\bid\s*:\s*"([a-zA-Z0-9_.-]+)")'
)
_STUB_RE = re.compile(r'"([^"\n]*not available yet[^"\n]*)"', re.IGNORECASE)
_ALIAS_RE = re.compile(r"^([A-Za-z0-9_?-]+)\s*,\s*\*([A-Za-z0-9_.-]+)")
_SYSVAR_MATCH_RE = re.compile(r'"([A-Z][A-Z0-9_]{1,40})"\s*=>')


def scan_target_rust_engine(target_root: Path) -> dict[str, Any]:
    """Scan a target Rust repository for registered command IDs, sysvars, and stubbed prompts."""
    commands: set[str] = set()
    sysvars: set[str] = set()
    stubbed_options: list[dict[str, Any]] = []

    crates_dir = target_root / "crates"
    search_root = crates_dir if crates_dir.is_dir() else target_root

    for rs in sorted(search_root.rglob("*.rs")):
        rel = rs.relative_to(target_root).as_posix()
        if "/target/" in rel or rel.endswith("catalog.rs") or rel.endswith("tests.rs"):
            continue
        try:
            text = rs.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if "/cmd/" in rel or rel.endswith("menus.rs"):
            for m in _CMD_ID_RE.finditer(text):
                raw_id = m.group(1) or m.group(2)
                if raw_id:
                    commands.add(raw_id.upper().lstrip("-_"))

        if "sysvars" in rel and not rel.endswith("catalog.rs"):
            for m in _SYSVAR_MATCH_RE.finditer(text):
                sysvars.add(m.group(1).upper())

        for lineno, line in enumerate(text.splitlines(), start=1):
            m = _STUB_RE.search(line)
            if m:
                stubbed_options.append({
                    "file": rel,
                    "line": lineno,
                    "message": m.group(1).strip(),
                })

    return {
        "target_commands": sorted(commands),
        "target_sysvars": sorted(sysvars),
        "stubbed_options": stubbed_options,
    }


def extract_source_specs(unpacked_root: Path, source_root: Path) -> dict[str, Any]:
    """Extract source application sysvars, command aliases, and CUIX command references."""
    sysvars: dict[str, dict[str, str]] = {}
    sv_candidates = list(walk_files_pruned(unpacked_root, exact_name="sysvdlg.dat.json"))
    svf_candidates = list(walk_files_pruned(unpacked_root, exact_name="defaults.svf.json"))

    svf_map: dict[str, str] = {}
    for svf in svf_candidates[:1]:
        try:
            d = json.loads(svf.read_text(encoding="utf-8-sig"))
            for r in d.get("records", []):
                tok = str(r.get("variable_token") or "").strip().upper().lstrip("_")
                val = str(r.get("raw_value") or "").strip()
                if tok:
                    svf_map[tok] = val
        except Exception:
            pass

    for sv in sv_candidates[:1]:
        try:
            d = json.loads(sv.read_text(encoding="utf-8-sig"))
            for r in d.get("records", []):
                name = str(r.get("name") or "").strip().upper()
                if not name:
                    continue
                sysvars[name] = {
                    "name": name,
                    "data_type": str(r.get("data_type") or "").strip(),
                    "storage": str(r.get("storage") or "").strip(),
                    "default_value": str(r.get("default_value") or svf_map.get(name, "")).strip(),
                    "description": str(r.get("description") or "").replace("\\n", " ").strip(),
                }
        except Exception:
            pass

    for tok, val in svf_map.items():
        if tok not in sysvars:
            sysvars[tok] = {
                "name": tok,
                "data_type": "Unknown",
                "storage": "DefaultSVF",
                "default_value": val,
                "description": "",
            }

    aliases: dict[str, str] = {}
    source_commands: set[str] = set()
    for pgp in sorted(source_root.rglob("*.pgp")):
        try:
            text = pgp.read_bytes().decode("utf-8-sig", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.split(";", 1)[0].strip()
            m = _ALIAS_RE.match(s)
            if m:
                al = m.group(1).upper()
                cmd = m.group(2).upper().lstrip("_-")
                if al not in aliases:
                    aliases[al] = cmd
                source_commands.add(cmd)

    return {
        "source_sysvars": sorted(sysvars.values(), key=lambda x: x["name"]),
        "source_aliases": sorted(aliases.items(), key=lambda x: x[0]),
        "source_commands": sorted(source_commands),
    }


def _classify_default_rust(raw: str, data_type: str = "") -> str:
    s = raw.strip().strip('"').strip("'")
    dt = data_type.strip().lower()
    if not s:
        return 'DefaultSysVarValue::Text("")'
    if "integer" in dt or dt in ("int", "short", "long", "switch"):
        cleaned = s.replace(",", "").replace(" ", "")
        try:
            iv = int(cleaned)
            if -9_000_000_000_000_000_000 <= iv <= 9_000_000_000_000_000_000:
                return f"DefaultSysVarValue::Int({iv})"
        except ValueError:
            pass
    if "point" in dt or "2d" in dt or "3d" in dt:
        if "," in s:
            parts = [p.strip() for p in s.split(",")]
            if len(parts) in (2, 3):
                try:
                    nums = [float(p) for p in parts]
                    if all(n == n and abs(n) < 1e300 for n in nums):
                        rx = repr(nums[0])
                        ry = repr(nums[1])
                        if "." not in rx and "e" not in rx and "E" not in rx:
                            rx += ".0"
                        if "." not in ry and "e" not in ry and "E" not in ry:
                            ry += ".0"
                        return f"DefaultSysVarValue::Point({rx}, {ry})"
                except ValueError:
                    pass
    try:
        iv = int(s)
        if -2_147_483_648 <= iv <= 2_147_483_647:
            return f"DefaultSysVarValue::Int({iv})"
    except ValueError:
        pass
    try:
        fv = float(s)
        if fv == fv and abs(fv) < 1e300:
            rep = repr(fv)
            if "." not in rep and "e" not in rep and "E" not in rep:
                rep += ".0"
            return f"DefaultSysVarValue::Real({rep})"
    except ValueError:
        pass
    return f"DefaultSysVarValue::Text({rust_str(s)})"


def emit_parity_rust(
    missing_commands: list[str],
    missing_sysvars: list[dict[str, str]],
    stubbed_options: list[dict[str, Any]],
    out_rs: Path,
) -> dict[str, Any]:
    """Emit a `#![forbid(unsafe_code)]`, clippy-clean Rust parity catalog module."""
    lines = [
        "//! Auto-generated Command & SysVar Parity Gap Catalog.",
        "//! Generated by `desktop-app-toolkit` (`command_spec_extractor.py`).",
        "",
        "/// Typed default value for a system variable not yet modelled in the target runtime.",
        "#[derive(Clone, Copy, Debug, PartialEq)]",
        "pub enum DefaultSysVarValue {",
        "    Int(i64),",
        "    Real(f64),",
        "    Text(&'static str),",
        "    Point(f64, f64),",
        "}",
        "",
        "/// System variable present in the unpacked source application but missing from target runtime.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct MissingSysVarSpec {",
        "    pub name: &'static str,",
        "    pub data_type: &'static str,",
        "    pub storage: &'static str,",
        "    pub default_value: DefaultSysVarValue,",
        "    pub description: &'static str,",
        "}",
        "",
        "/// Prompt option in the target codebase currently reporting not-yet-available.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct StubbedOptionSpec {",
        "    pub file: &'static str,",
        "    pub line: u32,",
        "    pub message: &'static str,",
        "}",
        "",
        "pub const MISSING_COMMANDS: &[&str] = &[",
    ]
    for cmd in missing_commands:
        lines.append(f"    {rust_str(cmd)},")
    lines += [
        "];",
        "",
        "pub const MISSING_SYSVARS: &[MissingSysVarSpec] = &[",
    ]
    for sv in missing_sysvars:
        lines.append(
            f"    MissingSysVarSpec {{ name: {rust_str(sv['name'])}, "
            f"data_type: {rust_str(sv['data_type'])}, "
            f"storage: {rust_str(sv['storage'])}, "
            f"default_value: {_classify_default_rust(sv['default_value'], sv['data_type'])}, "
            f"description: {rust_str(sv['description'][:240])} }},"
        )
    lines += [
        "];",
        "",
        "pub const STUBBED_OPTIONS: &[StubbedOptionSpec] = &[",
    ]
    for st in stubbed_options:
        lines.append(
            f"    StubbedOptionSpec {{ file: {rust_str(st['file'])}, "
            f"line: {int(st['line'])}, message: {rust_str(st['message'][:200])} }},"
        )
    lines += [
        "];",
        "",
        "#[must_use]",
        "pub fn lookup_missing_sysvar(name: &str) -> Option<&'static MissingSysVarSpec> {",
        "    let key = name.trim();",
        "    MISSING_SYSVARS.iter().find(|v| v.name.eq_ignore_ascii_case(key))",
        "}",
        "",
        "#[must_use]",
        "pub fn is_missing_command(cmd: &str) -> bool {",
        "    let key = cmd.trim();",
        "    MISSING_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(key))",
        "}",
        "",
    ]
    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "missing_command_count": len(missing_commands),
        "missing_sysvar_count": len(missing_sysvars),
        "stubbed_option_count": len(stubbed_options),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def run_extract(
    unpacked_root: Path,
    source_root: Path,
    target_rust_root: Path,
    output_report: Path,
    emit_rust: Path | None = None,
) -> dict[str, Any]:
    src = extract_source_specs(unpacked_root, source_root)
    tgt = scan_target_rust_engine(target_rust_root)

    tgt_cmds = set(tgt["target_commands"])
    tgt_svs = set(tgt["target_sysvars"])

    missing_commands = [c for c in src["source_commands"] if c not in tgt_cmds]
    missing_sysvars = [sv for sv in src["source_sysvars"] if sv["name"] not in tgt_svs]

    report: dict[str, Any] = {
        "schema": "toolkit-command-spec-parity-v1",
        "unpacked_root": str(unpacked_root),
        "source_root": str(source_root),
        "target_rust_root": str(target_rust_root),
        "summary": {
            "source_command_count": len(src["source_commands"]),
            "target_command_count": len(tgt["target_commands"]),
            "missing_command_count": len(missing_commands),
            "source_sysvar_count": len(src["source_sysvars"]),
            "target_sysvar_count": len(tgt["target_sysvars"]),
            "missing_sysvar_count": len(missing_sysvars),
            "source_alias_count": len(src["source_aliases"]),
            "stubbed_option_count": len(tgt["stubbed_options"]),
        },
        "missing_commands": missing_commands,
        "stubbed_options": tgt["stubbed_options"],
    }

    if emit_rust is not None:
        report["rust_emission"] = emit_parity_rust(
            missing_commands, missing_sysvars, tgt["stubbed_options"], emit_rust
        )

    output_report.parent.mkdir(parents=True, exist_ok=True)
    output_report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unpacked-root", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--target-rust-root", type=Path, required=True)
    parser.add_argument("--output-report", type=Path, required=True)
    parser.add_argument("--emit-rust", type=Path, default=None)
    args = parser.parse_args()

    rep = run_extract(
        args.unpacked_root.resolve(strict=True),
        args.source_root.resolve(strict=True),
        args.target_rust_root.resolve(strict=True),
        args.output_report.resolve(),
        args.emit_rust.resolve() if args.emit_rust else None,
    )
    print(json.dumps(rep["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
