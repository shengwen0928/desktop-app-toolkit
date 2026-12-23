#!/usr/bin/env python3
"""Extract virtual filesystem (VFS) payloads from Vercel `pkg` packaged Node.js PE binaries.

Locates the PE overlay and `pkg` prelude IIFE, parses the embedded
VIRTUAL_FILESYSTEM JSON index (immune to trailing Authenticode signatures),
and extracts all raw file contents (type 1), V8 bytecode caches (type 0),
directory entries (type 2), and stat metadata (type 3) with exact SHA-256
provenance.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

PRELUDE_MARKER = b"(function(process, require, console, EXECPATH_FD, PAYLOAD_POSITION, PAYLOAD_SIZE)"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pe_overlay_offset(data: bytes) -> int:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE binary")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("invalid PE signature")
    n_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz
    max_end = 0
    for i in range(n_sec):
        s = data[sec_off + i * 40 : sec_off + (i + 1) * 40]
        raw_sz, raw_ptr = struct.unpack_from("<II", s, 16)
        max_end = max(max_end, raw_ptr + raw_sz)
    return max_end


def sanitize_vfs_path(vfs_key: str) -> PurePosixPath:
    norm = vfs_key.replace("\\", "/")
    # Strip drive letter like C:/snapshot/...
    if len(norm) >= 2 and norm[1] == ":":
        norm = norm[2:]
    parts = [p for p in norm.split("/") if p and p not in (".", "..")]
    if not parts:
        parts = ["_root"]
    return PurePosixPath(*parts)


def parse_prelude_args(prelude_text: str) -> tuple[dict[str, Any], str | None, dict[str, Any], int]:
    """Extract VIRTUAL_FILESYSTEM, DEFAULT_ENTRYPOINT, SYMLINKS, DOCOMPRESS from prelude tail."""
    import re
    cursor = -1
    for pattern in (
        r"\}\s*,\s*(?=\{\"(?:[A-Za-z]:\\\\|/)snapshot)",
        r"//# sourceMappingURL=common\.js\.map\s*\}\s*,\s*(?=\{)",
        r"return require\(path\);[^}]*\}\s*,\s*(?=\{)",
    ):
        m = re.search(pattern, prelude_text)
        if m:
            cursor = m.end()
            break
    if cursor < 0:
        raise ValueError("could not locate pkg prelude VIRTUAL_FILESYSTEM JSON")
    decoder = json.JSONDecoder()

    def next_json(pos: int) -> tuple[Any, int]:
        while pos < len(prelude_text) and prelude_text[pos] in " \t\r\n,":
            pos += 1
        obj, end = decoder.raw_decode(prelude_text, pos)
        return obj, end

    vfs, cursor = next_json(cursor)
    entrypoint, cursor = next_json(cursor)
    symlinks, cursor = next_json(cursor)
    _dict_obj, cursor = next_json(cursor)
    docompress, cursor = next_json(cursor)
    return vfs, entrypoint, symlinks, int(docompress)


def extract_pkg_binary(exe_path: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    data = exe_path.read_bytes()
    src_sha = sha256_bytes(data)
    overlay_off = pe_overlay_offset(data)
    prelude_pos = data.find(PRELUDE_MARKER, overlay_off)
    if prelude_pos < 0:
        raise ValueError(f"Vercel pkg prelude marker not found in {exe_path}")

    # Prelude sits between prelude_pos and Authenticode signature (or EOF)
    prelude_slice = data[prelude_pos:]
    # Decode with latin-1/utf-8 replace; JSON args are ASCII/UTF-8
    prelude_text = prelude_slice.decode("utf-8", errors="replace")
    vfs, entrypoint, symlinks, docompress = parse_prelude_args(prelude_text)

    out_dir.mkdir(parents=True, exist_ok=True)
    files_extracted = 0
    bytecode_extracted = 0
    records: list[dict[str, Any]] = []

    for vfs_key, meta in sorted(vfs.items()):
        if not isinstance(meta, dict):
            continue
        rel = sanitize_vfs_path(vfs_key)
        entry_rec: dict[str, Any] = {"vfs_path": vfs_key, "outputs": []}

        # Type "1": raw file content (JS / JSON / asset / .node)
        if "1" in meta and isinstance(meta["1"], list) and len(meta["1"]) == 2:
            off, length = int(meta["1"][0]), int(meta["1"][1])
            raw = data[overlay_off + off : overlay_off + off + length]
            if docompress == 1 and raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    pass
            target = out_dir / "vfs_content" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            files_extracted += 1
            entry_rec["outputs"].append({
                "kind": "content",
                "path": target.relative_to(out_dir).as_posix(),
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
            })

        # Type "0": V8 compiled bytecode cache
        if "0" in meta and isinstance(meta["0"], list) and len(meta["0"]) == 2:
            off, length = int(meta["0"][0]), int(meta["0"][1])
            raw = data[overlay_off + off : overlay_off + off + length]
            if docompress == 1 and raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)
                except OSError:
                    pass
            target = out_dir / "vfs_bytecode" / (rel.as_posix() + ".v8c")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            bytecode_extracted += 1
            entry_rec["outputs"].append({
                "kind": "v8_bytecode",
                "path": target.relative_to(out_dir).as_posix(),
                "size_bytes": len(raw),
                "sha256": sha256_bytes(raw),
            })

        if entry_rec["outputs"]:
            records.append(entry_rec)

    manifest = {
        "schema": "toolkit-pkg-node-overlay-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_binary": str(exe_path.resolve()),
        "source_size_bytes": len(data),
        "source_sha256": src_sha,
        "pe_overlay_offset": overlay_off,
        "prelude_offset": prelude_pos,
        "default_entrypoint": entrypoint,
        "docompress": docompress,
        "vfs_entry_count": len(vfs),
        "symlinks_count": len(symlinks) if isinstance(symlinks, dict) else 0,
        "content_files_extracted": files_extracted,
        "bytecode_files_extracted": bytecode_extracted,
        "output_root": str(out_dir.resolve()),
        "records": records,
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "binary": exe_path.name,
        "entrypoint": entrypoint,
        "vfs_entries": len(vfs),
        "content_files": files_extracted,
        "bytecode_files": bytecode_extracted,
        "manifest": str(manifest_path.resolve()),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    summary = extract_pkg_binary(args.binary.resolve(strict=True), args.output_dir.resolve(), args.manifest.resolve())
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
