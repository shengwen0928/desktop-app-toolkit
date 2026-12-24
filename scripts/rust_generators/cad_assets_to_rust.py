#!/usr/bin/env python3
"""Generic CAD Asset & Geospatial Data to Safe Rust Code Generators.

Transforms unpacked CAD/GIS assets into clean, `#![forbid(unsafe_code)]`,
clippy-clean Rust modules suitable for both standalone workspaces and direct
embedding into pure-Rust CAD engines (e.g. AIWCAD):
  - `.pat` Hatch Pattern definitions -> typed `HatchPatternDef` / `PatternLineDef`
  - `.lin` Linetype definitions -> typed `LinetypeDef` / `LinetypeDashDef`
  - `.acb` / `.acb.json` Color Books -> typed `ColorBookDef` / `ColorSwatchDef`
  - `sysvdlg.dat.json` + `defaults.svf.json` + `.pgp` -> `SysVarDocEntry` & `CommandAliasDef`
  - OSGeo CS-Map `.csd.json` -> `EllipsoidDef`, `DatumDef`, `CoordSysDef`, `CategoryDef`
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_PRUNE_DIR_TOKENS = (
    "ghidra",
    "native_decompile",
    "native_pcode",
    "raw_pcode",
    "decompiled_dotnet",
    "managed_ilspy",
    "managed_decompile",
    "ilspy",
    "baml_decompiled",
    "odis_",
    "container_members",
    "target",
    ".git",
    "node_modules",
)


def walk_files_pruned(
    root: Path,
    *,
    exact_name: str | None = None,
    suffix: str | None = None,
    max_depth: int = 4,
) -> Iterator[Path]:
    """Walk `root` up to `max_depth` skipping giant decompilation/build subtrees."""
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        depth = len(cur.parts) - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(
                d for d in dirnames
                if not any(tok in d.lower() for tok in _PRUNE_DIR_TOKENS)
            )
        for fn in sorted(filenames):
            if exact_name is not None and fn != exact_name:
                continue
            if suffix is not None and not fn.lower().endswith(suffix.lower()):
                continue
            yield cur / fn


_BIDI_CODEPOINTS = frozenset({
    0x061C,
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
})


def rust_str(value: str) -> str:
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\r":
            continue
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F or code in _BIDI_CODEPOINTS:
            out.append(f"\\u{{{code:04x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


_APPROX_CONSTANTS: tuple[tuple[float, str], ...] = (
    (0.7071067811865476, "std::f64::consts::FRAC_1_SQRT_2"),
    (1.4142135623730951, "std::f64::consts::SQRT_2"),
    (3.141592653589793, "std::f64::consts::PI"),
    (1.5707963267948966, "std::f64::consts::FRAC_PI_2"),
    (0.7853981633974483, "std::f64::consts::FRAC_PI_4"),
)


def rust_f64(val: float) -> str:
    fval = float(val)
    if fval == 0.0:
        return "0.0"
    aval = abs(fval)
    for const_val, const_name in _APPROX_CONSTANTS:
        if abs(aval - const_val) < 1e-6:
            return f"-{const_name}" if fval < 0.0 else const_name
    s = repr(fval)
    if "." not in s and "e" not in s and "E" not in s:
        s += ".0"
    return s


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_pat_files(pat_paths: list[Path]) -> list[dict[str, Any]]:
    """Parse standard CAD `.pat` hatch pattern files into structured records."""
    patterns: dict[str, dict[str, Any]] = {}
    for path in pat_paths:
        if not path.is_file():
            continue
        raw = path.read_bytes()
        text = raw.decode("utf-8-sig", errors="replace")
        cur_name: str | None = None
        cur_desc = ""
        cur_lines: list[dict[str, Any]] = []

        def flush() -> None:
            nonlocal cur_name, cur_desc, cur_lines
            if cur_name and cur_lines:
                key = cur_name.upper()
                if key not in patterns:
                    patterns[key] = {
                        "name": key,
                        "description": cur_desc.strip(),
                        "lines": list(cur_lines),
                        "source": path.name,
                    }
            cur_name = None
            cur_desc = ""
            cur_lines = []

        for line in text.splitlines():
            s = line.split(";", 1)[0].strip()
            if not s:
                continue
            if s.startswith("*"):
                flush()
                body = s[1:]
                if "," in body:
                    nm, desc = body.split(",", 1)
                else:
                    nm, desc = body, ""
                cur_name = nm.strip()
                cur_desc = desc.strip()
            elif cur_name is not None:
                parts = [p.strip() for p in s.split(",") if p.strip() != ""]
                if len(parts) < 5:
                    continue
                try:
                    nums = [float(p) for p in parts]
                except ValueError:
                    continue
                cur_lines.append({
                    "angle": nums[0],
                    "ox": nums[1],
                    "oy": nums[2],
                    "dx": nums[3],
                    "dy": nums[4],
                    "dashes": nums[5:],
                })
        flush()
    return sorted(patterns.values(), key=lambda x: x["name"])


def parse_lin_files(lin_paths: list[Path]) -> list[dict[str, Any]]:
    """Parse standard CAD `.lin` linetype files into structured records."""
    linetypes: dict[str, dict[str, Any]] = {}
    for path in lin_paths:
        if not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8-sig", errors="replace")
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            s = lines[i].split(";", 1)[0].strip()
            i += 1
            if not s.startswith("*"):
                continue
            body = s[1:]
            if "," in body:
                nm, desc = body.split(",", 1)
            else:
                nm, desc = body, ""
            key = nm.strip().upper()
            # Find next non-empty definition line starting with A,
            def_line = ""
            while i < len(lines):
                cand = lines[i].split(";", 1)[0].strip()
                i += 1
                if cand:
                    def_line = cand
                    break
            if not def_line.upper().startswith("A,"):
                continue
            # Parse simple numeric dash elements (and preserve complex [...] elements as flags)
            rest = def_line[2:]
            dashes: list[float] = []
            has_complex = False
            # Split commas outside [...]
            tokens: list[str] = []
            cur = []
            depth = 0
            for ch in rest:
                if ch == "[":
                    depth += 1
                    cur.append(ch)
                elif ch == "]":
                    depth = max(0, depth - 1)
                    cur.append(ch)
                elif ch == "," and depth == 0:
                    tokens.append("".join(cur).strip())
                    cur = []
                else:
                    cur.append(ch)
            if cur:
                tokens.append("".join(cur).strip())
            for tok in tokens:
                if not tok:
                    continue
                if tok.startswith("["):
                    has_complex = True
                    continue
                try:
                    dashes.append(float(tok))
                except ValueError:
                    has_complex = True
            if key and key not in linetypes and dashes:
                linetypes[key] = {
                    "name": key,
                    "description": desc.strip(),
                    "dashes": dashes,
                    "has_complex": has_complex,
                    "source": path.name,
                }
    return sorted(linetypes.values(), key=lambda x: x["name"])


def generate_patterns_rs(pat_paths: list[Path], out_rs: Path, aiwcad_mode: bool = False) -> dict[str, Any]:
    """Emit a clean `#![forbid(unsafe_code)]` Rust hatch patterns catalog."""
    pats = parse_pat_files(pat_paths)
    lines = [
        "//! Auto-generated hatch pattern definitions from unpacked CAD `.pat` files.",
        "//! Generated by `desktop-app-toolkit` (`cad_assets_to_rust.py`).",
        "",
    ]
    if not aiwcad_mode:
        lines += [
            "#[derive(Clone, Copy, Debug)]",
            "pub struct PatternLineSpec {",
            "    pub angle: f64,",
            "    pub origin: (f64, f64),",
            "    pub delta: (f64, f64),",
            "    pub dashes: &'static [f64],",
            "}",
            "",
            "#[derive(Clone, Copy, Debug)]",
            "pub struct HatchPatternSpec {",
            "    pub name: &'static str,",
            "    pub description: &'static str,",
            "    pub lines: &'static [PatternLineSpec],",
            "}",
            "",
        ]
    else:
        lines += [
            "/// Static hatch pattern line specification (angle, origin, delta, dashes).",
            "#[derive(Clone, Copy, Debug)]",
            "pub struct PatternLineSpec {",
            "    pub angle: f64,",
            "    pub origin: (f64, f64),",
            "    pub delta: (f64, f64),",
            "    pub dashes: &'static [f64],",
            "}",
            "",
            "/// Static hatch pattern specification.",
            "#[derive(Clone, Copy, Debug)]",
            "pub struct HatchPatternSpec {",
            "    pub name: &'static str,",
            "    pub description: &'static str,",
            "    pub lines: &'static [PatternLineSpec],",
            "}",
            "",
        ]

    lines.append("pub const EXTENDED_HATCH_PATTERNS: &[HatchPatternSpec] = &[")
    for p in pats:
        lines.append("    HatchPatternSpec {")
        lines.append(f"        name: {rust_str(p['name'])},")
        lines.append(f"        description: {rust_str(p['description'])},")
        lines.append("        lines: &[")
        for pl in p["lines"]:
            ds = ", ".join(rust_f64(d) for d in pl["dashes"])
            lines.append(
                f"            PatternLineSpec {{ angle: {rust_f64(pl['angle'])}, "
                f"origin: ({rust_f64(pl['ox'])}, {rust_f64(pl['oy'])}), "
                f"delta: ({rust_f64(pl['dx'])}, {rust_f64(pl['dy'])}), "
                f"dashes: &[{ds}] }},"
            )
        lines.append("        ],")
        lines.append("    },")
    lines.append("];")
    lines.append("")

    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {"pattern_count": len(pats), "output": str(out_rs), "sha256": sha256_bytes(content)}


def generate_linetypes_rs(lin_paths: list[Path], out_rs: Path) -> dict[str, Any]:
    """Emit a clean `#![forbid(unsafe_code)]` Rust linetype catalog."""
    lts = parse_lin_files(lin_paths)
    lines = [
        "//! Auto-generated linetype definitions from unpacked CAD `.lin` files.",
        "//! Generated by `desktop-app-toolkit` (`cad_assets_to_rust.py`).",
        "",
        "/// Static linetype definition (imperial inch units).",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct LinetypeSpec {",
        "    pub name: &'static str,",
        "    pub description: &'static str,",
        "    pub dashes: &'static [f64],",
        "    pub has_complex_elements: bool,",
        "}",
        "",
        "pub const EXTENDED_LINETYPES: &[LinetypeSpec] = &[",
    ]
    for lt in lts:
        ds = ", ".join(rust_f64(d) for d in lt["dashes"])
        cx = "true" if lt["has_complex"] else "false"
        lines.append(
            f"    LinetypeSpec {{ name: {rust_str(lt['name'])}, "
            f"description: {rust_str(lt['description'])}, "
            f"dashes: &[{ds}], has_complex_elements: {cx} }},"
        )
    lines.append("];")
    lines.append("")
    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {"linetype_count": len(lts), "output": str(out_rs), "sha256": sha256_bytes(content)}


def generate_colorbooks_rs(acb_json_dir: Path, out_rs: Path) -> dict[str, Any]:
    """Emit a clean Rust catalog of all unpacked `.acb.json` color books and color names."""
    books = []
    for p in sorted(acb_json_dir.rglob("*.acb.json")):
        d = json.loads(p.read_text(encoding="utf-8-sig"))
        bname = str(d.get("book_name") or p.stem).strip()
        entries: list[tuple[str, tuple[int, int, int] | None]] = []
        for pg in d.get("pages", []):
            for e in pg.get("entries", []):
                cname = str(e.get("color_name") or "").strip()
                if not cname:
                    continue
                rgb = e.get("rgb8")
                if isinstance(rgb, list) and len(rgb) == 3:
                    entries.append((cname, (int(rgb[0]), int(rgb[1]), int(rgb[2]))))
                else:
                    entries.append((cname, None))
        if bname and entries:
            books.append((bname, entries))

    lines = [
        "//! Auto-generated CAD Color Book catalog from unpacked `.acb.json` files.",
        "//! Generated by `desktop-app-toolkit` (`cad_assets_to_rust.py`).",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct ColorBookCatalogEntry {",
        "    pub name: &'static str,",
        "    pub rgb: Option<(u8, u8, u8)>,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct ColorBookCatalog {",
        "    pub book_name: &'static str,",
        "    pub entries: &'static [ColorBookCatalogEntry],",
        "}",
        "",
    ]
    for idx, (bname, entries) in enumerate(books):
        lines.append(f"const BOOK_{idx}: &[ColorBookCatalogEntry] = &[")
        for cname, rgb in entries:
            rgb_s = f"Some(({rgb[0]}, {rgb[1]}, {rgb[2]}))" if rgb is not None else "None"
            lines.append(f"    ColorBookCatalogEntry {{ name: {rust_str(cname)}, rgb: {rgb_s} }},")
        lines.append("];")
        lines.append("")

    lines.append("pub const COLOR_BOOK_CATALOGS: &[ColorBookCatalog] = &[")
    for idx, (bname, _) in enumerate(books):
        lines.append(f"    ColorBookCatalog {{ book_name: {rust_str(bname)}, entries: BOOK_{idx} }},")
    lines.append("];")
    lines.append("")
    lines += [
        "#[must_use]",
        "pub fn catalog_book_names() -> Vec<&'static str> {",
        "    COLOR_BOOK_CATALOGS.iter().map(|b| b.book_name).collect()",
        "}",
        "",
        "#[must_use]",
        "pub fn find_catalog_book(book_name: &str) -> Option<&'static ColorBookCatalog> {",
        "    let target = book_name.trim();",
        "    COLOR_BOOK_CATALOGS.iter().find(|b| b.book_name.eq_ignore_ascii_case(target))",
        "}",
        "",
    ]
    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "book_count": len(books),
        "total_entries": sum(len(e) for _, e in books),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def generate_sysvars_and_aliases_rs(
    sysvdlg_json: Path,
    svf_json: Path | None,
    pgp_paths: list[Path],
    out_rs: Path,
) -> dict[str, Any]:
    """Emit typed Rust catalogs for system variable docs/defaults and PGP command aliases."""
    sv_data = json.loads(sysvdlg_json.read_text(encoding="utf-8-sig"))
    svf_map: dict[str, str] = {}
    if svf_json and svf_json.is_file():
        svf_d = json.loads(svf_json.read_text(encoding="utf-8-sig"))
        for r in svf_d.get("records", []):
            tok = str(r.get("variable_token") or "").strip().upper().lstrip("_")
            val = str(r.get("raw_value") or "").strip()
            if tok:
                svf_map[tok] = val

    sysvars: dict[str, dict[str, str]] = {}
    for rec in sv_data.get("records", []):
        name = str(rec.get("name") or "").strip().upper()
        if not name:
            continue
        sysvars[name] = {
            "name": name,
            "data_type": str(rec.get("data_type") or "").strip(),
            "storage": str(rec.get("storage") or "").strip(),
            "default_value": str(rec.get("default_value") or svf_map.get(name, "")).strip(),
            "description": str(rec.get("description") or "").replace("\\n", " ").strip(),
        }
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
    alias_re = re.compile(r"^([A-Za-z0-9_?-]+)\s*,\s*\*([A-Za-z0-9_.-]+)")
    for pgp in pgp_paths:
        if not pgp.is_file():
            continue
        text = pgp.read_bytes().decode("utf-8-sig", errors="replace")
        for line in text.splitlines():
            s = line.split(";", 1)[0].strip()
            m = alias_re.match(s)
            if m:
                al = m.group(1).upper()
                cmd = m.group(2).upper()
                if al not in aliases:
                    aliases[al] = cmd

    sorted_sv = sorted(sysvars.values(), key=lambda x: x["name"])
    sorted_al = sorted(aliases.items(), key=lambda x: x[0])

    lines = [
        "//! Auto-generated system variable metadata and command alias catalog.",
        "//! Generated by `desktop-app-toolkit` (`cad_assets_to_rust.py`).",
        "",
        "/// Metadata for a known CAD system variable (name, type, storage, default, description).",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct SysVarCatalogEntry {",
        "    pub name: &'static str,",
        "    pub data_type: &'static str,",
        "    pub storage: &'static str,",
        "    pub default_value: &'static str,",
        "    pub description: &'static str,",
        "}",
        "",
        "/// Command alias mapping (short alias -> canonical command name).",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct CommandAliasEntry {",
        "    pub alias: &'static str,",
        "    pub command: &'static str,",
        "}",
        "",
        "pub const SYSVAR_CATALOG: &[SysVarCatalogEntry] = &[",
    ]
    for sv in sorted_sv:
        lines.append(
            f"    SysVarCatalogEntry {{ name: {rust_str(sv['name'])}, "
            f"data_type: {rust_str(sv['data_type'])}, "
            f"storage: {rust_str(sv['storage'])}, "
            f"default_value: {rust_str(sv['default_value'])}, "
            f"description: {rust_str(sv['description'])} }},"
        )
    lines.append("];")
    lines.append("")
    lines.append("pub const COMMAND_ALIAS_CATALOG: &[CommandAliasEntry] = &[")
    for al, cmd in sorted_al:
        lines.append(f"    CommandAliasEntry {{ alias: {rust_str(al)}, command: {rust_str(cmd)} }},")
    lines.append("];")
    lines.append("")
    lines += [
        "/// Look up system variable metadata by case-insensitive name.",
        "#[must_use]",
        "pub fn lookup_sysvar_catalog(name: &str) -> Option<&'static SysVarCatalogEntry> {",
        "    let key = name.trim();",
        "    SYSVAR_CATALOG.iter().find(|e| e.name.eq_ignore_ascii_case(key))",
        "}",
        "",
        "/// Look up canonical command name for a short PGP alias.",
        "#[must_use]",
        "pub fn lookup_command_alias(alias: &str) -> Option<&'static str> {",
        "    let key = alias.trim();",
        "    COMMAND_ALIAS_CATALOG.iter().find(|e| e.alias.eq_ignore_ascii_case(key)).map(|e| e.command)",
        "}",
        "",
    ]
    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "sysvar_count": len(sorted_sv),
        "alias_count": len(sorted_al),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }


def generate_geospatial_csmap_rs(csd_json_dir: Path, out_rs: Path, max_coordsys: int = 0) -> dict[str, Any]:
    """Emit pure-Rust OSGeo CS-Map Ellipsoid, Datum, and Coordinate System tables."""
    ellipsoids = json.loads((csd_json_dir / "Elipsoid.csd.json").read_text(encoding="utf-8-sig"))["records"]
    datums = json.loads((csd_json_dir / "Datums.csd.json").read_text(encoding="utf-8-sig"))["records"]
    coordsys = json.loads((csd_json_dir / "Coordsys.csd.json").read_text(encoding="utf-8-sig"))["records"]
    if max_coordsys > 0:
        coordsys = coordsys[:max_coordsys]

    lines = [
        "//! Auto-generated OSGeo CS-Map Geospatial Coordinate Systems catalog.",
        "//! Generated by `desktop-app-toolkit` (`cad_assets_to_rust.py`).",
        "",
        "/// Reference ellipsoid definition (semi-major axis, polar radius, flattening, EPSG).",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct EllipsoidDef {",
        "    pub key: &'static str,",
        "    pub e_rad: f64,",
        "    pub p_rad: f64,",
        "    pub flat: f64,",
        "    pub name: &'static str,",
        "    pub epsg: u16,",
        "}",
        "",
        "/// Geodetic datum definition.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct DatumDef {",
        "    pub key: &'static str,",
        "    pub ellipsoid: &'static str,",
        "    pub name: &'static str,",
        "    pub epsg: u16,",
        "}",
        "",
        "/// Projected or geographic coordinate system definition.",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct CoordSysDef {",
        "    pub key: &'static str,",
        "    pub datum: &'static str,",
        "    pub ellipsoid: &'static str,",
        "    pub projection: &'static str,",
        "    pub unit: &'static str,",
        "    pub description: &'static str,",
        "}",
        "",
        "pub const ELLIPSOIDS: &[EllipsoidDef] = &[",
    ]
    for e in ellipsoids:
        lines.append(
            f"    EllipsoidDef {{ key: {rust_str(e['key_nm'])}, e_rad: {rust_f64(float(e['e_rad']))}, "
            f"p_rad: {rust_f64(float(e['p_rad']))}, flat: {rust_f64(float(e['flat']))}, "
            f"name: {rust_str(e['name'])}, epsg: {int(e['epsg_nbr'])} }},"
        )
    lines.append("];")
    lines.append("")
    lines.append("pub const DATUMS: &[DatumDef] = &[")
    for d in datums:
        lines.append(
            f"    DatumDef {{ key: {rust_str(d['key_nm'])}, ellipsoid: {rust_str(d['ell_knm'])}, "
            f"name: {rust_str(d['name'])}, epsg: {int(d['epsg_nbr'])} }},"
        )
    lines.append("];")
    lines.append("")
    lines.append("pub const COORDINATE_SYSTEMS: &[CoordSysDef] = &[")
    for cs in coordsys:
        lines.append(
            f"    CoordSysDef {{ key: {rust_str(cs['key_nm'])}, datum: {rust_str(cs['dat_knm'])}, "
            f"ellipsoid: {rust_str(cs['elp_knm'])}, projection: {rust_str(cs['prj_knm'])}, "
            f"unit: {rust_str(cs['unit'])}, description: {rust_str(cs['desc_nm'])} }},"
        )
    lines.append("];")
    lines.append("")
    lines += [
        "#[must_use]",
        "pub fn find_ellipsoid(key: &str) -> Option<&'static EllipsoidDef> {",
        "    ELLIPSOIDS.iter().find(|e| e.key.eq_ignore_ascii_case(key.trim()))",
        "}",
        "",
        "#[must_use]",
        "pub fn find_datum(key: &str) -> Option<&'static DatumDef> {",
        "    DATUMS.iter().find(|d| d.key.eq_ignore_ascii_case(key.trim()))",
        "}",
        "",
        "#[must_use]",
        "pub fn find_coord_sys(key: &str) -> Option<&'static CoordSysDef> {",
        "    COORDINATE_SYSTEMS.iter().find(|c| c.key.eq_ignore_ascii_case(key.trim()))",
        "}",
        "",
    ]
    content = ("\n".join(lines) + "\n").encode("utf-8")
    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_bytes(content)
    return {
        "ellipsoids": len(ellipsoids),
        "datums": len(datums),
        "coordsys": len(coordsys),
        "output": str(out_rs),
        "sha256": sha256_bytes(content),
    }
