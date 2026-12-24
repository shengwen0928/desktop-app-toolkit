#!/usr/bin/env python3
"""Generic Unpacked Desktop Application -> Compilable Safe Rust Workspace Compiler.

Orchestrates modular Rust generators under `scripts/rust_generators/` to compile
an entire unpacked application tree into a standalone, `#![forbid(unsafe_code)]`,
`cargo check`-verified Rust workspace with full SHA-256 provenance:
  - `unpacked-cad-assets`: hatch patterns (.pat), linetypes (.lin), color books (.acb),
    system variables & PGP command aliases, and OSGeo CS-Map geospatial catalog
  - `unpacked-ui-i18n`: CUIX UI archives, PE DIALOGEX & DCL dialogs, PAK locales,
    and shader/container registries
  - `unpacked-code-ir`: Managed `.NET` C# structural IR (all decompiled `.cs` files)
    and Native Ghidra binary IR (all decompiled native PEs across main + external)

Optionally runs `cargo check --workspace` to prove every generated Rust crate
compiles cleanly with zero unsafe code.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

from rust_generators.cad_assets_to_rust import (
    generate_colorbooks_rs,
    generate_geospatial_csmap_rs,
    generate_linetypes_rs,
    generate_patterns_rs,
    generate_sysvars_and_aliases_rs,
)
from rust_generators.code_corpus_to_rust import (
    generate_managed_ir_crate,
    generate_native_ir_crate,
)
from rust_generators.ui_and_i18n_to_rust import (
    generate_cuix_ui_rs,
    generate_dialogs_rs,
    generate_i18n_rs,
    generate_shaders_and_containers_rs,
)


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_crate_cargo_toml(crate_dir: Path, name: str, description: str) -> None:
    toml = f"""[package]
name = "{name}"
version = "0.1.0"
edition = "2024"
description = "{description}"

[lints.rust]
unsafe_code = "forbid"
"""
    (crate_dir / "Cargo.toml").write_text(toml, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unpacked-root", type=Path, required=True, help="Root directory containing unpacked application outputs")
    parser.add_argument("--source-root", type=Path, required=True, help="Original application root (for .pat/.lin/.pgp/.dcl sources)")
    parser.add_argument("--output-workspace", type=Path, required=True, help="Destination Rust workspace directory")
    parser.add_argument("--manifest", type=Path, required=True, help="Output provenance JSON manifest")
    parser.add_argument("--cargo-check", action="store_true", help="Run `cargo check --workspace` after generation")
    args = parser.parse_args()

    unpacked = args.unpacked_root.resolve(strict=True)
    source = args.source_root.resolve(strict=True)
    ws = args.output_workspace.resolve()
    ws.mkdir(parents=True, exist_ok=True)

    # Create workspace Cargo.toml
    (ws / "Cargo.toml").write_text(
        '[workspace]\nresolver = "3"\nmembers = ["crates/*"]\n',
        encoding="utf-8",
    )

    stats: dict[str, Any] = {}

    # 1. Crate: unpacked-cad-assets
    c1 = ws / "crates" / "unpacked-cad-assets"
    (c1 / "src").mkdir(parents=True, exist_ok=True)
    write_crate_cargo_toml(c1, "unpacked-cad-assets", "Auto-transpiled CAD patterns, linetypes, colorbooks, sysvars, aliases, and geospatial CS-Map")

    pat_files = sorted(source.rglob("*.pat"))
    lin_files = sorted(source.rglob("*.lin"))
    pgp_files = sorted(source.rglob("*.pgp"))
    stats["patterns"] = generate_patterns_rs(pat_files, c1 / "src" / "patterns.rs")
    stats["linetypes"] = generate_linetypes_rs(lin_files, c1 / "src" / "linetypes.rs")
    stats["colorbooks"] = generate_colorbooks_rs(unpacked / "source_acb_colorbooks_20261222", c1 / "src" / "colorbooks.rs")
    stats["sysvars_aliases"] = generate_sysvars_and_aliases_rs(
        unpacked / "source_sysvar_json_v57_20261221" / "sysvdlg.dat.json",
        unpacked / "source_sysvar_json_v57_20261221" / "defaults.svf.json",
        pgp_files,
        c1 / "src" / "sysvars_aliases.rs",
    )
    stats["geospatial"] = generate_geospatial_csmap_rs(
        unpacked / "source_external_geospatial_20261222" / "csmap_csd_decoded",
        c1 / "src" / "geospatial.rs",
    )
    (c1 / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\n"
        "pub mod colorbooks;\n"
        "pub mod geospatial;\n"
        "pub mod linetypes;\n"
        "pub mod patterns;\n"
        "pub mod sysvars_aliases;\n",
        encoding="utf-8",
    )

    # 2. Crate: unpacked-ui-i18n
    c2 = ws / "crates" / "unpacked-ui-i18n"
    (c2 / "src").mkdir(parents=True, exist_ok=True)
    write_crate_cargo_toml(c2, "unpacked-ui-i18n", "Auto-transpiled CUIX UI, PE/DCL dialogs, localization strings, shaders, and container provenance")

    stats["cuix"] = generate_cuix_ui_rs(
        [unpacked / "source_cuix_ui_definitions_20261222", unpacked / "source_external_components_full_20261222" / "cuix_ui"],
        c2 / "src" / "cuix.rs",
    )
    stats["dialogs"] = generate_dialogs_rs(
        [
            unpacked / "source_external_components_full_20261222" / "pe_resources",
            unpacked / "source_external_companions_20261222" / "pe_resources",
            unpacked / "source_external_shared2027_20261222" / "pe_resources",
            unpacked / "source_external_cer_odis_20261223" / "pe_resources",
        ],
        [source],
        c2 / "src" / "dialogs.rs",
    )
    stats["i18n"] = generate_i18n_rs(
        [unpacked / "source_chromium_pak_full_20261222", unpacked / "source_external_cer_odis_20261223" / "pak_unpacked"],
        c2 / "src" / "i18n.rs",
    )
    stats["shaders_containers"] = generate_shaders_and_containers_rs(
        [
            unpacked / "source_dx_shaders_20261222",
            unpacked / "source_external_shared2027_20261222" / "structured_text_assets",
        ],
        sorted(unpacked.glob("route_run_*.json")) + sorted(unpacked.glob("manifest_*.json")),
        c2 / "src" / "shaders_containers.rs",
    )
    (c2 / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\n"
        "pub mod cuix;\n"
        "pub mod dialogs;\n"
        "pub mod i18n;\n"
        "pub mod shaders_containers;\n",
        encoding="utf-8",
    )

    # 3. Crate: unpacked-code-ir
    c3 = ws / "crates" / "unpacked-code-ir"
    (c3 / "src").mkdir(parents=True, exist_ok=True)
    write_crate_cargo_toml(c3, "unpacked-code-ir", "Auto-transpiled Managed .NET C# structural IR and Native Ghidra binary IR")

    stats["managed_ir"] = generate_managed_ir_crate(
        [
            unpacked / "decompiled_dotnet",
            unpacked / "source_external_components_full_20261222" / "managed_decompiled",
            unpacked / "source_external_companions_20261222" / "managed_decompiled",
            unpacked / "source_external_shared2027_20261222" / "managed_decompiled",
        ],
        c3 / "src" / "managed_ir.rs",
    )
    native_manifests = [
        unpacked / "route_run_native_ghidra_ssdproj_w01_verified_20261222.json",
        unpacked / "route_run_native_ghidra_ssdproj_w02_verified_20261222.json",
        unpacked / "route_run_native_ghidra_tier1_w01_verified_20261222.json",
        unpacked / "route_run_native_ghidra_tier1_w02_verified_20261222.json",
        unpacked / "route_run_native_ghidra_tier1_w03_verified_20261222.json",
        unpacked / "source_native_ghidra_AdMigrator_verified_20261222.manifest.json",
        unpacked / "source_native_ghidra_atlst26_verified_20261222.manifest.json",
        unpacked / "source_native_ghidra_Migrator_UPI_verified_20261222.manifest.json",
        unpacked / "route_run_native_ghidra_Qt6WebEngineCore_20261222.json",
        unpacked / "route_run_external_native_ghidra_94core_20261222.json",
        unpacked / "route_run_external_native_ghidra_552tierA_20261223.json",
        unpacked / "route_run_external_native_ghidra_10tierB_20261223.json",
    ]
    stats["native_ir"] = generate_native_ir_crate(native_manifests, c3 / "src" / "native_ir.rs")
    (c3 / "src" / "lib.rs").write_text(
        "#![forbid(unsafe_code)]\n"
        "pub mod managed_ir;\n"
        "pub mod native_ir;\n",
        encoding="utf-8",
    )

    cargo_ok = None
    cargo_stderr = ""
    if args.cargo_check:
        proc = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        cargo_ok = proc.returncode == 0
        cargo_stderr = proc.stderr[-2000:] if proc.returncode != 0 else ""

    result = {
        "schema": "toolkit-unpacked-to-rust-v1",
        "generated_utc": now_utc(),
        "unpacked_root": str(unpacked),
        "source_root": str(source),
        "output_workspace": str(ws),
        "cargo_check_passed": cargo_ok,
        "cargo_check_error": cargo_stderr,
        "stats": stats,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if (cargo_ok is None or cargo_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
