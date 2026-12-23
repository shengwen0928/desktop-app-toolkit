"""Full PE Resource & Embedded Media Dumper (`pe_full_asset_dumper.py`).
Extracts EVERY embedded asset from any Windows PE (.exe/.dll/.arx):
  - RT_BITMAP (2): Prepends 14-byte BITMAPFILEHEADER and saves valid `.bmp` files
  - RT_ICON / RT_GROUP_ICON (3/14): Reconstructs valid `.ico` files
  - RT_RCDATA (10) / Embedded PNGs: Detects `\\x89PNG` magic and exports `.png` files
  - RT_MANIFEST (24): Exports XML application manifests
Produces a SHA-256 asset provenance manifest (`assets_manifest.json`).
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

RT_BITMAP = 2
RT_ICON = 3
RT_RCDATA = 10
RT_GROUP_ICON = 14
RT_MANIFEST = 24


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def dump_all_pe_assets(pe_path: Path, out_dir: Path) -> dict:
    data = pe_path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"Not a PE file: {pe_path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz

    sections = []
    rsrc_raw = None
    for i in range(num_sec):
        s = sec_off + i * 40
        name = data[s:s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", data, s + 8)
        sections.append((va, vs, rp, rs))
        if name == ".rsrc":
            rsrc_raw = rp

    if rsrc_raw is None:
        return {"file": str(pe_path), "exported_count": 0, "assets": []}

    def rva_to_raw(rva: int) -> int | None:
        for va, vs, rp, rs in sections:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    out_dir.mkdir(parents=True, exist_ok=True)
    exported = []
    raw_icons: dict[int, bytes] = {}
    group_icons: list[tuple[str, bytes]] = []

    def walk(dir_off: int, level: int, path_ids: list[str], root_type: int | None = None, block_id: int = 0):
        if rsrc_raw + dir_off + 16 > len(data):
            return
        n_named, n_id = struct.unpack_from("<HH", data, rsrc_raw + dir_off + 12)
        for i in range(n_named + n_id):
            ent = rsrc_raw + dir_off + 16 + i * 8
            if ent + 8 > len(data):
                break
            nid, otd = struct.unpack_from("<II", data, ent)
            if nid & 0x80000000:
                soff = rsrc_raw + (nid & 0x7FFFFFFF)
                slen = struct.unpack_from("<H", data, soff)[0]
                lbl = data[soff + 2:soff + 2 + slen * 2].decode("utf-16-le", errors="replace")
            else:
                lbl = f"id_{nid}"
            cur_type = nid if level == 0 else root_type
            cur_blk = nid if (level == 1 and cur_type == RT_ICON) else block_id
            if otd & 0x80000000:
                walk(otd & 0x7FFFFFFF, level + 1, path_ids + [lbl], cur_type, cur_blk)
            else:
                rva, sz = struct.unpack_from("<II", data, rsrc_raw + otd)
                raw = rva_to_raw(rva)
                if raw is None or raw + sz > len(data):
                    continue
                blob = data[raw:raw + sz]
                safe_base = "_".join(path_ids[1:] + [lbl]).replace("/", "_").replace("\\", "_")
                if cur_type == RT_BITMAP and len(blob) >= 40:
                    # Prepend 14-byte BITMAPFILEHEADER
                    hdr_sz = struct.unpack_from("<I", blob, 0)[0]
                    bpp = struct.unpack_from("<H", blob, 14)[0]
                    clr_used = struct.unpack_from("<I", blob, 32)[0]
                    pal_sz = (clr_used * 4) if clr_used else ((1 << bpp) * 4 if bpp <= 8 else 0)
                    bf_off = 14 + hdr_sz + pal_sz
                    bmp = struct.pack("<2sIHHI", b"BM", 14 + len(blob), 0, 0, bf_off) + blob
                    fp = out_dir / f"bmp_{safe_base}.bmp"
                    fp.write_bytes(bmp)
                    exported.append({"kind": "BMP", "file": fp.name, "bytes": len(bmp), "sha256": sha256_bytes(bmp)})
                elif cur_type == RT_ICON:
                    raw_icons[cur_blk] = blob
                elif cur_type == RT_GROUP_ICON:
                    group_icons.append((safe_base, blob))
                elif cur_type == RT_MANIFEST:
                    fp = out_dir / f"manifest_{safe_base}.xml"
                    fp.write_bytes(blob)
                    exported.append({"kind": "MANIFEST", "file": fp.name, "bytes": len(blob), "sha256": sha256_bytes(blob)})
                elif blob.startswith(b"\x89PNG"):
                    fp = out_dir / f"png_{safe_base}.png"
                    fp.write_bytes(blob)
                    exported.append({"kind": "PNG", "file": fp.name, "bytes": len(blob), "sha256": sha256_bytes(blob)})

    walk(0, 0, [])

    # Assemble .ico files
    for idx, (gname, gblob) in enumerate(group_icons):
        if len(gblob) < 6:
            continue
        _, _, cnt = struct.unpack_from("<HHH", gblob, 0)
        ico_items = []
        off = 6 + cnt * 16
        for e in range(cnt):
            e_off = 6 + e * 14
            if e_off + 14 > len(gblob):
                break
            wb, hb, cols, res, pl, bpp, sz, iid = struct.unpack_from("<BBBBHHIH", gblob, e_off)
            ib = raw_icons.get(iid)
            if not ib:
                continue
            ico_items.append((struct.pack("<BBBBHHII", wb, hb, cols, res, pl, bpp, len(ib), off), ib))
            off += len(ib)
        if ico_items:
            fp = out_dir / f"ico_{gname}_{idx}.ico"
            ico_data = struct.pack("<HHH", 0, 1, len(ico_items)) + b"".join(h for h, _ in ico_items) + b"".join(b for _, b in ico_items)
            fp.write_bytes(ico_data)
            exported.append({"kind": "ICO", "file": fp.name, "bytes": len(ico_data), "sha256": sha256_bytes(ico_data)})

    manifest = {"pe_file": str(pe_path), "exported_count": len(exported), "assets": exported}
    (out_dir / "assets_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest


def main():
    p = argparse.ArgumentParser(description="Full PE Resource & Embedded Media Dumper (BMP/PNG/ICO/Manifest)")
    p.add_argument("--pe", required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args()
    res = dump_all_pe_assets(Path(args.pe), Path(args.out))
    print(json.dumps({"pe_file": res["pe_file"], "exported_count": res["exported_count"], "sample": res["assets"][:15]}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
