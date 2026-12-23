#!/usr/bin/env python3
"""Preserve selected real source assets byte-for-byte and emit Rust include_bytes bindings."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rust_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path, required=True)
    ap.add_argument("--files", nargs="+", required=True, help="Exact relative source paths")
    ap.add_argument("--output-root", type=Path, required=True, help="New Rust asset package directory")
    ap.add_argument("--out", type=Path, required=True, help="New JSON provenance report outside output-root")
    a = ap.parse_args()
    source = a.source_root.resolve(strict=True)
    output = a.output_root.resolve(strict=False)
    report_path = a.out.resolve(strict=False)
    if not source.is_dir():
        ap.error("source-root must be a directory")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        ap.error("output-root must be new or empty")
    if output.is_relative_to(source) or source.is_relative_to(output):
        ap.error("source and output trees must be disjoint")
    if report_path.exists() or report_path.is_relative_to(source) or report_path.is_relative_to(output):
        ap.error("report must be new and outside source/output trees")
    paths = [Path(value) for value in a.files]
    if len({p.as_posix().casefold() for p in paths}) != len(paths):
        ap.error("duplicate selected relative path")
    records, errors = [], []
    (output / "assets").mkdir(parents=True, exist_ok=True)
    for rel in paths:
        try:
            if rel.is_absolute() or any(part in ("..", "") for part in rel.parts):
                raise ValueError("selected path must be a safe relative path")
            candidate = source
            for part in rel.parts:
                candidate = candidate / part
                if candidate.is_symlink():
                    raise ValueError("source path traverses a symlink")
            src = candidate.resolve(strict=True)
            if not src.is_relative_to(source) or not src.is_file():
                raise ValueError("source is absent, not a regular file, a symlink, or escapes source root")
            raw = src.read_bytes()
            digest = sha256(raw)
            dest_rel = Path("assets") / rel
            dest = output / dest_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                raise FileExistsError(f"refusing to overwrite {dest_rel.as_posix()}")
            shutil.copyfile(src, dest)
            copied = dest.read_bytes()
            if len(copied) != len(raw) or sha256(copied) != digest or copied != raw:
                raise OSError("copied asset failed byte-for-byte readback")
            records.append({"source_relative_path": rel.as_posix(), "payload_file": dest_rel.as_posix(),
                            "size_bytes": len(raw), "sha256": digest, "byte_for_byte_verified": True,
                            "semantic_decode": "not-performed"})
        except Exception as exc:
            errors.append({"source_relative_path": rel.as_posix(), "error": f"{type(exc).__name__}: {exc}"})
    rust = ["//! Exact source asset bytes; this module does not decode their formats.",
            "#[derive(Clone, Copy, Debug)]", "pub struct SourceAsset { pub source_path: &'static str, pub size_bytes: usize, pub sha256: &'static str, pub bytes: &'static [u8] }",
            "pub static SOURCE_ASSETS: &[SourceAsset] = &[" ]
    for r in records:
        rust.append("    SourceAsset { source_path: %s, size_bytes: %d, sha256: %s, bytes: include_bytes!(%s) }," % (
            rust_string(r["source_relative_path"]), r["size_bytes"], rust_string(r["sha256"]), rust_string(r["payload_file"])))
    rust.extend(["];"])
    rust_path = output / "source_assets.rs"
    rust_path.write_text("\n".join(rust) + "\n", encoding="utf-8", newline="\n")
    report = {"schema": "desktop-app-toolkit.asset-bytes-rust.v1", "source_root": str(source),
              "output_root": str(output), "selected_file_count": len(paths), "preserved_file_count": len(records),
              "source_error_count": len(errors), "source_errors": errors, "assets": records,
              "rust_source": str(rust_path.resolve()), "rust_source_sha256": sha256(rust_path.read_bytes()),
              "scope": "Exact source-byte preservation and Rust static binding only; format decoding, runtime use and application behavior are not established."}
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"selected_file_count": len(paths), "preserved_file_count": len(records),
                      "source_error_count": len(errors), "rust_source_sha256": report["rust_source_sha256"]}))
    return 1 if errors or len(records) != len(paths) else 0


if __name__ == "__main__":
    raise SystemExit(main())
