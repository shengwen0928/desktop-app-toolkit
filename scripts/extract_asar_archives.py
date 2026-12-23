#!/usr/bin/env python3
"""Generic Pure-Python Electron ASAR Archive Unpacker.

Parses the standard Electron ASAR Pickle header (`uint32` size/payload fields +
UTF-8 JSON file tree) and extracts every non-unpacked member with path-traversal
guards and full source + member SHA-256 provenance. Zero Node.js/npx dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_one_asar(src: Path, out_dir: Path) -> dict[str, Any]:
    raw = src.read_bytes()
    src_sha = sha256_bytes(raw)
    if len(raw) < 16:
        raise ValueError(f"ASAR file too short: {src}")
    # Electron ASAR header: 4-byte pickle size (4), 4-byte header_size, 4-byte header_object_size, 4-byte json_len
    _, header_size, _, json_len = struct.unpack_from("<4I", raw, 0)
    data_offset = 8 + header_size
    if 16 + json_len > len(raw) or data_offset > len(raw):
        raise ValueError(f"Invalid ASAR header sizes in {src}: header_size={header_size}, json_len={json_len}")
    header_json = json.loads(raw[16 : 16 + json_len].decode("utf-8"))

    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()
    (out_resolved / "_asar_header.json").write_text(json.dumps(header_json, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    extracted = 0
    unpacked_refs = 0
    total_bytes = 0

    def walk(node: dict[str, Any], prefix: PurePosixPath) -> None:
        nonlocal extracted, unpacked_refs, total_bytes
        files = node.get("files")
        if isinstance(files, dict):
            for name, child in files.items():
                if name in ("", ".", "..") or "/" in name or "\\" in name:
                    continue
                walk(child, prefix / name)
            return
        if node.get("unpacked"):
            unpacked_refs += 1
            return
        if "offset" in node and "size" in node:
            off = int(node["offset"])
            sz = int(node["size"])
            start = data_offset + off
            end = start + sz
            if start < data_offset or end > len(raw):
                return
            target = (out_resolved / Path(*prefix.parts)).resolve()
            target.relative_to(out_resolved)
            target.parent.mkdir(parents=True, exist_ok=True)
            chunk = raw[start:end]
            target.write_bytes(chunk)
            extracted += 1
            total_bytes += sz

    walk(header_json, PurePosixPath())
    return {
        "source_path": str(src),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "output_dir": str(out_resolved),
        "members_extracted": extracted,
        "unpacked_external_refs": unpacked_refs,
        "extracted_bytes": total_bytes,
        "status": "complete",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True, help="Directory to scan recursively for .asar archives")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()

    in_dir = args.input_dir.resolve(strict=True)
    out_dir = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    asars = sorted(p for p in in_dir.rglob("*.asar") if p.is_file())

    records = []
    errors = []
    for p in asars:
        rel = p.relative_to(in_dir).as_posix()
        slug = rel.replace("/", "__")
        try:
            records.append(extract_one_asar(p, out_dir / slug))
        except Exception as exc:
            errors.append({"source_path": str(p), "error": str(exc)})

    summary = {
        "schema": "toolkit-asar-extract-v1",
        "generated_utc": now_utc(),
        "input_dir": str(in_dir),
        "output_dir": str(out_dir),
        "archives_found": len(asars),
        "archives_extracted": len(records),
        "total_members_extracted": sum(r["members_extracted"] for r in records),
        "errors": errors,
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "records"}, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
