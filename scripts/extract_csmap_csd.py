#!/usr/bin/env python3
"""Generic OSGeo CS-Map Compiled Dictionary (`.CSD`) Extractor.

Decodes CS-Map compiled binary coordinate-system dictionaries used across GIS and
CAD applications (AutoCAD, Civil 3D, Map 3D, InfraWorks, MapGuide, FME):
  - `0x800d0010` Ellipsoids (`Elipsoid.CSD`, 208-byte `cs_Eldef_` records)
  - `0x800d0011` Datums (`Datums.CSD`, 352-byte `cs_Dtdef_` records)
  - `0x800d0012` Coordinate Systems (`Coordsys.CSD`, 728-byte `cs_Csdef_` records)
  - `0x800d0013` Geodetic Transformations (`GeodeticTransform.CSD`, 12,720-byte `cs_GeodeticXform_` records)
  - `0x800d0014` Geodetic Paths (`GeodeticPath.CSD`, 1,024-byte `cs_GeodeticPath_` records)
  - `0x800d0021` Vertical Coordinate Systems (`VCoordsys.CSD`, 274-byte records)
  - `0x800d0022` Vertical Datums (`VDatums.CSD`, 190-byte records)
  - `0x800d0023` Vertical Transformations (`VerticalTransform.CSD`, 12,728-byte records)
  - `0x3372ed6c` Category Catalog (`Category.CSD`, CS-Map category/item index)

Exports structured JSON tables with full source and output SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CSMAP_MAGIC_TABLE: dict[int, tuple[str, int]] = {
    0x800D0010: ("ellipsoid", 208),
    0x800D0011: ("datum", 352),
    0x800D0012: ("coordsys", 728),
    0x800D0013: ("geodetic_transform", 12720),
    0x800D0014: ("geodetic_path", 1024),
    0x800D0021: ("vertical_coordsys", 274),
    0x800D0022: ("vertical_datum", 190),
    0x800D0023: ("vertical_transform", 12728),
    0x3372ED6C: ("category", 0),
}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cstr(buf: bytes) -> str:
    z = buf.find(0)
    raw = buf[:z] if z >= 0 else buf
    return raw.decode("utf-8", errors="replace").strip()


def decode_ellipsoid(rec: bytes) -> dict[str, Any]:
    key = cstr(rec[0:24])
    group = cstr(rec[24:30])
    e_rad, p_rad, flat, ecent = struct.unpack_from("<4d", rec, 32)
    name = cstr(rec[64:128])
    source = cstr(rec[128:192])
    epsg = struct.unpack_from("<H", rec, 194)[0]
    return {
        "key_nm": key,
        "group": group,
        "e_rad": e_rad,
        "p_rad": p_rad,
        "flat": flat,
        "ecent": ecent,
        "name": name,
        "source": source,
        "epsg_nbr": epsg,
    }


def decode_datum(rec: bytes) -> dict[str, Any]:
    key = cstr(rec[0:24])
    ell_knm = cstr(rec[24:48])
    group = cstr(rec[48:54])
    locatn = cstr(rec[54:78])
    cntry_st = cstr(rec[78:128])
    delta_x, delta_y, delta_z, rot_x, rot_y, rot_z, bwscale = struct.unpack_from("<7d", rec, 128)
    name = cstr(rec[184:248])
    source = cstr(rec[248:312])
    to84_via = struct.unpack_from("<h", rec, 312)[0]
    epsg = struct.unpack_from("<H", rec, 316)[0]
    return {
        "key_nm": key,
        "ell_knm": ell_knm,
        "group": group,
        "locatn": locatn,
        "cntry_st": cntry_st,
        "delta": [delta_x, delta_y, delta_z],
        "rot": [rot_x, rot_y, rot_z],
        "bwscale": bwscale,
        "name": name,
        "source": source,
        "to84_via": to84_via,
        "epsg_nbr": epsg,
    }


def decode_coordsys(rec: bytes) -> dict[str, Any]:
    key = cstr(rec[0:24])
    dat_knm = cstr(rec[24:48])
    elp_knm = cstr(rec[48:72])
    prj_knm = cstr(rec[72:96])
    group = cstr(rec[96:120])
    locatn = cstr(rec[120:144])
    cntry_st = cstr(rec[144:192])
    unit = cstr(rec[192:208])
    desc_nm = cstr(rec[584:648])
    source = cstr(rec[648:712])
    org_lng, org_lat, scl_red, x_off, y_off = struct.unpack_from("<5d", rec, 392)
    return {
        "key_nm": key,
        "dat_knm": dat_knm,
        "elp_knm": elp_knm,
        "prj_knm": prj_knm,
        "group": group,
        "locatn": locatn,
        "cntry_st": cntry_st,
        "unit": unit,
        "org_lng": org_lng,
        "org_lat": org_lat,
        "scl_red": scl_red,
        "x_off": x_off,
        "y_off": y_off,
        "desc_nm": desc_nm,
        "source": source,
    }


def decode_generic_fixed(rec: bytes, kind: str) -> dict[str, Any]:
    key = cstr(rec[0:64])
    # Extract distinct printable ASCII strings (>= 3 chars) within the record
    strings: list[str] = []
    cur = bytearray()
    for b in rec:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= 3:
                s = cur.decode("ascii")
                if s not in strings:
                    strings.append(s)
            cur.clear()
    if len(cur) >= 3:
        s = cur.decode("ascii")
        if s not in strings:
            strings.append(s)
    return {
        "kind": kind,
        "key_nm": key,
        "record_size": len(rec),
        "strings": strings[:24],
    }


def decode_category_csd(data: bytes) -> dict[str, Any]:
    # Category.CSD: 4-byte magic (0x3372ED6C), followed by categories:
    # each category has 128-byte name + uint32 active_count + uint32 capacity
    # + capacity * 24-byte key entries (active_count populated + unused tail slots).
    pos = 4
    categories: list[dict[str, Any]] = []
    n = len(data)
    while pos + 136 <= n:
        cat_name = cstr(data[pos : pos + 128])
        cnt, cap = struct.unpack_from("<II", data, pos + 128)
        pos += 136
        if cap > 50000 or cnt > cap or pos + cap * 24 > n:
            break
        items = [cstr(data[pos + i * 24 : pos + (i + 1) * 24]) for i in range(cnt)]
        pos += cap * 24
        categories.append({"category": cat_name, "count": cnt, "capacity": cap, "items": items})
    return {
        "kind": "category",
        "category_count": len(categories),
        "total_items": sum(c["count"] for c in categories),
        "bytes_parsed": pos,
        "bytes_total": n,
        "categories": categories,
    }


def extract_one_csd(src: Path, out_dir: Path) -> dict[str, Any]:
    data = src.read_bytes()
    src_sha = sha256_bytes(data)
    if len(data) < 4:
        raise ValueError(f"CSD too short: {src}")
    magic = struct.unpack_from("<I", data, 0)[0]
    info = CSMAP_MAGIC_TABLE.get(magic)
    if info is None:
        raise ValueError(f"Unrecognized CS-Map CSD magic 0x{magic:08x} in {src}")
    kind, stride = info
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / f"{src.stem}.csd.json"

    if kind == "category":
        decoded = decode_category_csd(data)
        record_count = decoded["total_items"]
    else:
        body = data[4:]
        if len(body) % stride != 0:
            raise ValueError(f"{src.name}: body length {len(body)} not divisible by stride {stride}")
        record_count = len(body) // stride
        records = []
        for i in range(record_count):
            rec = body[i * stride : (i + 1) * stride]
            if kind == "ellipsoid":
                records.append(decode_ellipsoid(rec))
            elif kind == "datum":
                records.append(decode_datum(rec))
            elif kind == "coordsys":
                records.append(decode_coordsys(rec))
            else:
                records.append(decode_generic_fixed(rec, kind))
        decoded = {
            "kind": kind,
            "magic": f"0x{magic:08x}",
            "record_stride": stride,
            "record_count": record_count,
            "records": records,
        }

    payload = {
        "schema": "toolkit-csmap-csd-v1",
        "source_path": str(src),
        "source_size_bytes": len(data),
        "source_sha256": src_sha,
        **decoded,
    }
    raw_out = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    out_json.write_bytes(raw_out)
    return {
        "source_path": str(src),
        "source_sha256": src_sha,
        "source_size_bytes": len(data),
        "kind": kind,
        "magic": f"0x{magic:08x}",
        "record_count": record_count,
        "output_path": str(out_json),
        "output_sha256": sha256_bytes(raw_out),
        "output_size_bytes": len(raw_out),
        "status": "complete",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True, help="Directory containing .CSD files")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()

    in_dir = args.input_dir.resolve(strict=True)
    out_dir = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    csd_files = sorted(p for p in in_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".csd")

    records = []
    errors = []
    for p in csd_files:
        try:
            records.append(extract_one_csd(p, out_dir))
        except Exception as exc:
            errors.append({"source_path": str(p), "error": str(exc)})

    summary = {
        "schema": "toolkit-csmap-csd-batch-v1",
        "generated_utc": now_utc(),
        "input_dir": str(in_dir),
        "output_dir": str(out_dir),
        "files_found": len(csd_files),
        "files_decoded": len(records),
        "errors": errors,
        "total_records_decoded": sum(r["record_count"] for r in records),
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "records"}, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
