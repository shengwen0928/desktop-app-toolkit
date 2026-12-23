#!/usr/bin/env python3
"""Generic Pure-Python OLE2 Excel BIFF8 (`.xls`) Workbook Extractor.

Reads the `Workbook` / `Book` stream inside any CFBF/OLE2 `.xls` file without
requiring Microsoft Excel or xlrd, parses BOUNDSHEET directory, Shared String
Table (SST + CONTINUE records), and worksheet cells (LABELSST, LABEL, NUMBER,
RK, MULRK, BOOLERR, FORMULA cached values), and exports structured JSON + CSV
per sheet alongside a standard `toolkit-extraction-run-v1` manifest.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import olefile

RUN_SCHEMA = "toolkit-extraction-run-v1"
DEFAULT_ROUTE_ID = "ole2-excel-biff8-extractor"

# BIFF8 record IDs
REC_BOF = 0x0809
REC_EOF = 0x000A
REC_CONTINUE = 0x003C
REC_BOUNDSHEET = 0x0085
REC_SST = 0x00FC
REC_LABELSST = 0x00FD
REC_LABEL = 0x0204
REC_NUMBER = 0x0203
REC_RK = 0x027E
REC_MULRK = 0x00BD
REC_BOOLERR = 0x0205
REC_FORMULA = 0x0006
REC_STRING = 0x0207


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_rel(name: str) -> PurePosixPath:
    rel = PurePosixPath(name.replace("\\", "/").lstrip("/"))
    if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
        raise ValueError(f"unsafe relative path: {name!r}")
    return rel


def decode_rk(rk: int) -> float | int:
    is_div100 = bool(rk & 1)
    is_int = bool(rk & 2)
    if is_int:
        val: float | int = (rk >> 2) if (rk < 0x80000000) else (((rk - 0x100000000) >> 2))
    else:
        raw_hi = rk & 0xFFFFFFFC
        val = struct.unpack("<d", struct.pack("<II", 0, raw_hi))[0]
    if is_div100:
        return val / 100.0
    return val


def read_biff_records(stream: bytes) -> list[tuple[int, int, bytes]]:
    records: list[tuple[int, int, bytes]] = []
    pos = 0
    n = len(stream)
    while pos + 4 <= n:
        rid, rlen = struct.unpack_from("<HH", stream, pos)
        payload = stream[pos + 4 : pos + 4 + rlen]
        records.append((pos, rid, payload))
        pos += 4 + rlen
    return records


def parse_sst(records: list[tuple[int, int, bytes]], start_idx: int) -> list[str]:
    """Parse BIFF8 SST record plus any trailing CONTINUE records."""
    _, _, first_payload = records[start_idx]
    chunks: list[bytes] = [first_payload]
    idx = start_idx + 1
    while idx < len(records) and records[idx][1] == REC_CONTINUE:
        chunks.append(records[idx][2])
        idx += 1

    if len(first_payload) < 8:
        return []
    _, unique_count = struct.unpack_from("<II", first_payload, 0)
    ci = 0
    pos = 8

    def ensure_bytes(need: int) -> bytes:
        nonlocal ci, pos
        buf = bytearray()
        while len(buf) < need and ci < len(chunks):
            avail = len(chunks[ci]) - pos
            take = min(need - len(buf), avail)
            buf.extend(chunks[ci][pos : pos + take])
            pos += take
            if pos >= len(chunks[ci]):
                ci += 1
                pos = 0
        return bytes(buf)

    strings: list[str] = []
    for _ in range(unique_count):
        hdr = ensure_bytes(3)
        if len(hdr) < 3:
            break
        char_count, flags = struct.unpack("<HB", hdr)
        is_utf16 = bool(flags & 0x01)
        has_ext = bool(flags & 0x04)
        has_rich = bool(flags & 0x08)
        rich_runs = struct.unpack("<H", ensure_bytes(2))[0] if has_rich else 0
        ext_size = struct.unpack("<I", ensure_bytes(4))[0] if has_ext else 0

        chars: list[str] = []
        remaining = char_count
        while remaining > 0 and ci < len(chunks):
            if pos >= len(chunks[ci]):
                ci += 1
                pos = 0
                if ci >= len(chunks):
                    break
                # At CONTINUE boundary inside a string, first byte is new encoding flag
                is_utf16 = bool(chunks[ci][0] & 0x01)
                pos = 1
            bpc = 2 if is_utf16 else 1
            avail_chars = (len(chunks[ci]) - pos) // bpc
            take = min(remaining, avail_chars)
            raw = chunks[ci][pos : pos + take * bpc]
            pos += take * bpc
            remaining -= take
            chars.append(raw.decode("utf-16-le" if is_utf16 else "latin1", errors="replace"))
        if rich_runs:
            ensure_bytes(rich_runs * 4)
        if ext_size:
            ensure_bytes(ext_size)
        strings.append("".join(chars))
    return strings


def parse_biff8_workbook(workbook_bytes: bytes) -> dict[str, Any]:
    records = read_biff_records(workbook_bytes)
    sst: list[str] = []
    sheets_meta: list[dict[str, Any]] = []
    for idx, (off, rid, payload) in enumerate(records):
        if rid == REC_SST:
            sst = parse_sst(records, idx)
        elif rid == REC_BOUNDSHEET and len(payload) >= 8:
            sheet_off, vis, stype, name_len, flags = struct.unpack_from("<IBBBB", payload, 0)
            is_utf16 = bool(flags & 0x01)
            raw_name = payload[8 : 8 + name_len * (2 if is_utf16 else 1)]
            name = raw_name.decode("utf-16-le" if is_utf16 else "latin1", errors="replace")
            sheets_meta.append({"name": name, "bof_offset": sheet_off, "visibility": vis, "sheet_type": stype})

    offset_to_idx = {off: i for i, (off, _, _) in enumerate(records)}
    sheets_out: list[dict[str, Any]] = []
    for sm in sheets_meta:
        start_i = offset_to_idx.get(sm["bof_offset"])
        cells: dict[tuple[int, int], Any] = {}
        formula_cells = 0
        if start_i is not None:
            i = start_i + 1
            last_formula_pos: tuple[int, int] | None = None
            while i < len(records):
                _, rid, payload = records[i]
                i += 1
                if rid == REC_EOF:
                    break
                if rid == REC_LABELSST and len(payload) >= 10:
                    r, c, _, sst_idx = struct.unpack_from("<HHHI", payload, 0)
                    cells[(r, c)] = sst[sst_idx] if 0 <= sst_idx < len(sst) else f"<SST#{sst_idx}>"
                    last_formula_pos = None
                elif rid == REC_NUMBER and len(payload) >= 14:
                    r, c, _ = struct.unpack_from("<HHH", payload, 0)
                    cells[(r, c)] = struct.unpack_from("<d", payload, 6)[0]
                    last_formula_pos = None
                elif rid == REC_RK and len(payload) >= 10:
                    r, c, _, rk = struct.unpack_from("<HHHI", payload, 0)
                    cells[(r, c)] = decode_rk(rk)
                    last_formula_pos = None
                elif rid == REC_MULRK and len(payload) >= 10:
                    r, c_first = struct.unpack_from("<HH", payload, 0)
                    c_last = struct.unpack_from("<H", payload, len(payload) - 2)[0]
                    pos_rk = 4
                    for c in range(c_first, c_last + 1):
                        if pos_rk + 6 > len(payload) - 2:
                            break
                        _, rk = struct.unpack_from("<HI", payload, pos_rk)
                        cells[(r, c)] = decode_rk(rk)
                        pos_rk += 6
                    last_formula_pos = None
                elif rid == REC_BOOLERR and len(payload) >= 8:
                    r, c, _, val, is_err = struct.unpack_from("<HHHBB", payload, 0)
                    cells[(r, c)] = f"#ERR({val})" if is_err else bool(val)
                    last_formula_pos = None
                elif rid == REC_LABEL and len(payload) >= 9:
                    r, c, _, slen, flags = struct.unpack_from("<HHHHB", payload, 0)
                    is_u16 = bool(flags & 0x01)
                    raw_s = payload[9 : 9 + slen * (2 if is_u16 else 1)]
                    cells[(r, c)] = raw_s.decode("utf-16-le" if is_u16 else "latin1", errors="replace")
                    last_formula_pos = None
                elif rid == REC_FORMULA and len(payload) >= 20:
                    r, c, _ = struct.unpack_from("<HHH", payload, 0)
                    res_bytes = payload[6:14]
                    formula_cells += 1
                    if res_bytes[6:8] == b"\xff\xff":
                        kind = res_bytes[0]
                        if kind == 0:
                            last_formula_pos = (r, c)
                            cells[(r, c)] = ""
                        elif kind == 1:
                            cells[(r, c)] = bool(res_bytes[2])
                            last_formula_pos = None
                        elif kind == 2:
                            cells[(r, c)] = f"#ERR({res_bytes[2]})"
                            last_formula_pos = None
                        else:
                            cells[(r, c)] = None
                            last_formula_pos = None
                    else:
                        cells[(r, c)] = struct.unpack("<d", res_bytes)[0]
                        last_formula_pos = None
                elif rid == REC_STRING and last_formula_pos is not None and len(payload) >= 3:
                    slen, flags = struct.unpack_from("<HB", payload, 0)
                    is_u16 = bool(flags & 0x01)
                    raw_s = payload[3 : 3 + slen * (2 if is_u16 else 1)]
                    cells[last_formula_pos] = raw_s.decode("utf-16-le" if is_u16 else "latin1", errors="replace")
                    last_formula_pos = None

        max_r = max((r for r, _ in cells), default=-1)
        max_c = max((c for _, c in cells), default=-1)
        grid = []
        for r in range(max_r + 1):
            row = [cells.get((r, c), "") for c in range(max_c + 1)]
            grid.append(row)
        sheets_out.append({
            "name": sm["name"],
            "row_count": max_r + 1,
            "col_count": max_c + 1,
            "populated_cell_count": len(cells),
            "formula_cell_count": formula_cells,
            "rows": grid,
        })

    return {
        "sst_string_count": len(sst),
        "sheet_count": len(sheets_out),
        "sheets": sheets_out,
    }


def extract_one_xls(source_root: Path, rel_posix: str, output_root: Path) -> dict[str, Any]:
    rel = safe_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    src_sha = sha256_file(src_path)
    src_size = src_path.stat().st_size

    slug = "__".join(rel.parts)
    item_dir = output_root / slug
    item_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[dict[str, Any]] = []

    with olefile.OleFileIO(str(src_path)) as ole:
        streams = ["/".join(p) for p in ole.listdir()]
        wb_name = "Workbook" if ole.exists("Workbook") else ("Book" if ole.exists("Book") else None)
        if wb_name is None:
            raise ValueError(f"no Workbook/Book stream in OLE2 file: {rel_posix}")
        wb_bytes = ole.openstream(wb_name).read()
        has_vba = any("vba" in s.lower() for s in streams)

    parsed = parse_biff8_workbook(wb_bytes)
    for idx, sh in enumerate(parsed["sheets"]):
        buf = io.StringIO()
        writer = csv.writer(buf)
        for row in sh["rows"]:
            writer.writerow(row)
        csv_bytes = buf.getvalue().encode("utf-8-sig")
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in sh["name"]) or f"sheet_{idx}"
        csv_path = item_dir / f"sheet_{idx:02d}_{safe_name}.csv"
        csv_path.write_bytes(csv_bytes)
        outputs.append({
            "path": csv_path.resolve().relative_to(output_root.resolve()).as_posix(),
            "size_bytes": len(csv_bytes),
            "sha256": sha256_bytes(csv_bytes),
        })

    index_obj = {
        "schema": "toolkit-ole2-excel-biff8-v1",
        "generated_utc": now_utc(),
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": src_size,
        "source_sha256": src_sha,
        "ole2_streams": streams,
        "has_vba_storage": has_vba,
        **parsed,
    }
    idx_path = item_dir / "workbook_biff8.json"
    idx_bytes = (json.dumps(index_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    idx_path.write_bytes(idx_bytes)
    outputs.append({
        "path": idx_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(idx_bytes),
        "sha256": sha256_bytes(idx_bytes),
    })

    total_cells = sum(s["populated_cell_count"] for s in parsed["sheets"])
    return {
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": src_size,
        "source_sha256": src_sha,
        "status": "complete",
        "scope": (
            f"Parsed OLE2 Excel BIFF8 workbook ({parsed['sheet_count']} sheets, "
            f"{total_cells} populated cells, {parsed['sst_string_count']} shared strings, has_vba={has_vba})."
        ),
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--coverage-report", type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--route-id", default=DEFAULT_ROUTE_ID)
    parser.add_argument("--run-id", default="xls-biff8-extract-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    targets: list[str] = []
    if args.coverage_report:
        cov = json.loads(args.coverage_report.resolve(strict=True).read_text(encoding="utf-8-sig"))
        source_root = Path(cov["source_root"]).resolve(strict=True)
        for row in cov.get("files", []):
            if str(row.get("extension", "")).lower() == ".xls":
                targets.append(str(row["relative_path"]))
    elif args.source_root:
        source_root = args.source_root.resolve(strict=True)
        for p in sorted(source_root.rglob("*.xls")):
            if p.is_file():
                targets.append(p.relative_to(source_root).as_posix())
    else:
        parser.error("Provide --coverage-report or --source-root")

    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    records = [extract_one_xls(source_root, rel, output_root) for rel in sorted(targets)]

    script_path = Path(__file__).resolve()
    manifest = {
        "schema": RUN_SCHEMA,
        "run_id": args.run_id,
        "route_id": args.route_id,
        "source_root": str(source_root),
        "output_root": str(output_root),
        "generated_utc": now_utc(),
        "tools": [{"path": str(script_path), "sha256": sha256_file(script_path)}],
        "records": records,
    }
    out_m = args.manifest.resolve()
    out_m.parent.mkdir(parents=True, exist_ok=True)
    out_m.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": args.run_id, "xls_files_extracted": len(records), "manifest": str(out_m)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
