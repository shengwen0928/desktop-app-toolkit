#!/usr/bin/env python3
"""Generic Pure-Python Read-Only LMDB (`data.mdb`, magic `0xBEEFC0DE`) Extractor.

Statically parses LMDB 64-bit little-endian B+tree pages (meta pages, branch
pages, leaf pages, overflow pages, and named sub-databases) without requiring
native `lmdb` C bindings or taking any OS file locks.

Exports every database and key-value entry to structured JSON with full source
and output SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LMDB_MAGIC = 0xBEEFC0DE
P_BRANCH = 0x01
P_LEAF = 0x02
P_OVERFLOW = 0x04
P_META = 0x08
P_LEAF2 = 0x20

F_BIGDATA = 0x01
F_SUBDATA = 0x04


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_blob(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
        if all((ord(ch) >= 32 or ch in "\r\n\t") for ch in text):
            return {"encoding": "utf-8", "text": text, "size_bytes": len(raw)}
    except UnicodeDecodeError:
        pass
    return {"encoding": "hex", "hex": raw.hex(), "size_bytes": len(raw)}


def parse_meta(page: bytes) -> dict[str, Any] | None:
    if len(page) < 160:
        return None
    _, _, flags, _, _ = struct.unpack_from("<QHHHH", page, 0)
    if not (flags & P_META):
        return None
    magic, ver, _, mapsize = struct.unpack_from("<IIQQ", page, 16)
    if magic != LMDB_MAGIC:
        return None
    main_off = 16 + 24 + 48
    _, md_flags, md_depth, md_bpages, md_lpages, md_opages, md_entries, md_root = struct.unpack_from("<IHHQQQQQ", page, main_off)
    last_pg, txnid = struct.unpack_from("<QQ", page, main_off + 48)
    return {
        "version": ver,
        "mapsize": mapsize,
        "txnid": txnid,
        "last_pg": last_pg,
        "main_db": {
            "flags": md_flags,
            "depth": md_depth,
            "bpages": md_bpages,
            "lpages": md_lpages,
            "opages": md_opages,
            "entries": md_entries,
            "root": md_root,
        },
    }


def detect_page_size(data: bytes) -> tuple[int, dict[str, Any]]:
    for psize in (4096, 8192, 16384, 65536):
        if len(data) < psize * 2:
            continue
        m0 = parse_meta(data[0:psize])
        m1 = parse_meta(data[psize : psize * 2])
        valid = [m for m in (m0, m1) if m is not None]
        if valid:
            best = max(valid, key=lambda m: m["txnid"])
            return psize, best
    raise ValueError("Not a recognized 64-bit little-endian LMDB database")


def walk_tree(data: bytes, psize: int, root_pgno: int) -> list[tuple[bytes, bytes, int]]:
    if root_pgno == 0xFFFFFFFFFFFFFFFF:
        return []
    results: list[tuple[bytes, bytes, int]] = []
    visited: set[int] = set()

    def visit(pgno: int) -> None:
        if pgno in visited or pgno * psize + psize > len(data):
            return
        visited.add(pgno)
        pg = data[pgno * psize : (pgno + 1) * psize]
        _, _, flags, lower, _ = struct.unpack_from("<QHHHH", pg, 0)
        num_keys = max(0, (lower - 16) // 2)
        if flags & P_BRANCH:
            for i in range(num_keys):
                off = struct.unpack_from("<H", pg, 16 + i * 2)[0]
                if off + 8 > psize:
                    continue
                child_pgno = struct.unpack_from("<I", pg, off)[0] | (struct.unpack_from("<H", pg, off + 4)[0] << 32)
                visit(child_pgno)
        elif flags & P_LEAF:
            for i in range(num_keys):
                off = struct.unpack_from("<H", pg, 16 + i * 2)[0]
                if off + 8 > psize:
                    continue
                lo_sz, hi_sz, nflags, ksize = struct.unpack_from("<HHHH", pg, off)
                val_size = lo_sz | (hi_sz << 16)
                kstart = off + 8
                kend = kstart + ksize
                if kend > psize:
                    continue
                key = pg[kstart:kend]
                if nflags & F_BIGDATA:
                    if kend + 8 <= psize:
                        ov_pgno = struct.unpack_from("<Q", pg, kend)[0]
                        ov_start = ov_pgno * psize + 16
                        val = data[ov_start : ov_start + val_size]
                    else:
                        val = b""
                else:
                    val = pg[kend : kend + val_size]
                results.append((key, val, nflags))

    visit(root_pgno)
    return results


def extract_lmdb(src: Path, out_json: Path) -> dict[str, Any]:
    data = src.read_bytes()
    src_sha = sha256_bytes(data)
    psize, meta = detect_page_size(data)
    main_entries = walk_tree(data, psize, meta["main_db"]["root"])

    databases: dict[str, Any] = {}
    unnamed_entries: list[dict[str, Any]] = []
    total_records = 0

    for key, val, nflags in main_entries:
        if (nflags & F_SUBDATA) and len(val) >= 48:
            db_name = key.decode("utf-8", errors="replace")
            _, sub_flags, sub_depth, _, _, _, sub_entries, sub_root = struct.unpack_from("<IHHQQQQQ", val, 0)
            rows = []
            for sk, sv, sf in walk_tree(data, psize, sub_root):
                rows.append({
                    "key": format_blob(sk),
                    "value": format_blob(sv),
                    "node_flags": sf,
                })
            total_records += len(rows)
            databases[db_name] = {
                "flags": sub_flags,
                "depth": sub_depth,
                "declared_entries": sub_entries,
                "extracted_entries": len(rows),
                "rows": rows,
            }
        else:
            unnamed_entries.append({
                "key": format_blob(key),
                "value": format_blob(val),
                "node_flags": nflags,
            })
            total_records += 1

    payload = {
        "schema": "toolkit-lmdb-extract-v1",
        "generated_utc": now_utc(),
        "source_path": str(src),
        "source_size_bytes": len(data),
        "source_sha256": src_sha,
        "page_size": psize,
        "txnid": meta["txnid"],
        "last_pg": meta["last_pg"],
        "named_databases_count": len(databases),
        "unnamed_entries_count": len(unnamed_entries),
        "total_records_extracted": total_records,
        "databases": databases,
        "unnamed_entries": unnamed_entries,
    }
    raw_out = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_bytes(raw_out)
    return {
        "source_path": str(src),
        "source_sha256": src_sha,
        "output_path": str(out_json),
        "output_sha256": sha256_bytes(raw_out),
        "page_size": psize,
        "txnid": meta["txnid"],
        "named_databases": list(databases.keys()),
        "total_records_extracted": total_records,
        "status": "complete",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Path to LMDB data.mdb file")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON path")
    args = parser.parse_args()
    res = extract_lmdb(args.input.resolve(strict=True), args.output.resolve())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
