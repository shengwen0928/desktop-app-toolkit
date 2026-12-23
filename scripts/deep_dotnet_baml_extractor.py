"""Deep WPF / .NET Managed Metadata & .resources / BAML Stream Decoder (Pure Python).
Parses .NET PE CLI Header -> BSJB Metadata Root -> Stream Headers (#~, #Strings, #US, #GUID, #Blob)
and locates embedded .NET `.resources` streams (Magic 0xBEEFCACE) and `MSBAML` records.
"""
import argparse
import json
import re
import struct
from pathlib import Path

BAML_RE = re.compile(rb"[A-Za-z0-9_./-]{3,80}\.baml")
COLOR_RE = re.compile(rb"#[0-9A-Fa-f]{6,8}\b")
XAML_TYPE_RE = re.compile(rb"\b(?:Grid|StackPanel|DockPanel|Border|Button|TextBlock|TextBox|ComboBox|ListView|TreeView|Ribbon|TabControl|Window|UserControl|MenuItem)\b")

RES_MAGIC = 0xBEEFCACE


def read_7bit_int(data: bytes, off: int) -> tuple[int, int]:
    val, shift = 0, 0
    while off < len(data):
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, off


def parse_dotnet_resources_streams(data: bytes) -> list[dict]:
    """Scan for .NET ResourceManager magic 0xBEEFCACE and decode resource keys & types."""
    found = []
    pos = 0
    while True:
        idx = data.find(struct.pack("<I", RES_MAGIC), pos)
        if idx < 0:
            break
        pos = idx + 4
        if idx + 16 > len(data):
            continue
        res_mgr_ver, hdr_sz = struct.unpack_from("<II", data, idx + 4)
        # Skip reader class string + set class string
        cur = idx + 12 + hdr_sz
        if cur + 16 > len(data):
            continue
        try:
            ver, num_res, num_types = struct.unpack_from("<III", data, cur)
            if not (1 <= num_res <= 20000 and num_types <= 500):
                continue
            cur += 12
            types = []
            for _ in range(num_types):
                slen, cur = read_7bit_int(data, cur)
                if cur + slen > len(data) or slen > 512:
                    break
                types.append(data[cur:cur + slen].decode("utf-8", errors="replace"))
                cur += slen
            # Align to 8 bytes relative to resource start `idx`
            rel = cur - idx
            cur = idx + ((rel + 7) & ~7)
            # Name hashes (num_res * 4) + name positions (num_res * 4) + dataSectionOffset (4)
            names_start = cur + num_res * 8 + 4
            if names_start >= len(data):
                continue
            # Read first few resource names (UTF-16LE length-prefixed)
            sample_names = []
            np = names_start
            for _ in range(min(num_res, 40)):
                nlen, np = read_7bit_int(data, np)
                if nlen <= 0 or np + nlen > len(data) or nlen > 512:
                    break
                sample_names.append(data[np:np + nlen].decode("utf-16-le", errors="replace"))
                np += nlen + 4  # skip 4-byte data offset
            found.append({
                "offset": hex(idx),
                "num_resources": num_res,
                "types": types[:10],
                "resource_names_sample": sample_names[:25],
            })
        except (struct.error, IndexError):
            continue
    return found


def parse_bsjb_metadata(data: bytes, pe_off: int) -> dict | None:
    magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    is_pe64 = (magic == 0x20B)
    dd_off = pe_off + 24 + (112 if is_pe64 else 96)
    cli_rva, cli_sz = struct.unpack_from("<II", data, dd_off + 14 * 8)
    if cli_rva == 0 or cli_sz == 0:
        return None

    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz
    sections = []
    for i in range(num_sec):
        s = sec_off + i * 40
        vs, va, rs, rp = struct.unpack_from("<IIII", data, s + 8)
        sections.append((va, vs, rp, rs))

    def rva_to_raw(rva: int) -> int | None:
        for va, vs, rp, rs in sections:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    cli_raw = rva_to_raw(cli_rva)
    if cli_raw is None or cli_raw + 24 > len(data):
        return None
    meta_rva, meta_sz = struct.unpack_from("<II", data, cli_raw + 8)
    meta_raw = rva_to_raw(meta_rva)
    if meta_raw is None or meta_raw + 16 > len(data):
        return None
    if data[meta_raw:meta_raw + 4] != b"BSJB":
        return {"cli_rva": hex(cli_rva), "bsjb": False}
    ver_len = struct.unpack_from("<I", data, meta_raw + 12)[0]
    runtime_ver = data[meta_raw + 16:meta_raw + 16 + ver_len].rstrip(b"\x00").decode("utf-8", errors="replace")
    off = meta_raw + 16 + ((ver_len + 3) & ~3) + 2
    streams_cnt = struct.unpack_from("<H", data, off)[0]
    off += 2
    streams = []
    for _ in range(min(streams_cnt, 16)):
        s_off, s_sz = struct.unpack_from("<II", data, off)
        off += 8
        end = data.find(b"\x00", off, off + 32)
        sname = data[off:end].decode("ascii", errors="replace") if end > off else ""
        off = ((end + 1 + 3) & ~3) if end > off else off + 4
        streams.append({"name": sname, "size": s_sz})
    return {"cli_rva": hex(cli_rva), "bsjb": True, "runtime_version": runtime_ver, "streams": streams}


def inspect_dotnet_baml(pe_path: Path) -> dict:
    data = pe_path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"Not a PE file: {pe_path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    bsjb = parse_bsjb_metadata(data, pe_off)
    res_containers = parse_dotnet_resources_streams(data)
    baml_pages = sorted({m.decode("ascii", errors="ignore") for m in BAML_RE.findall(data)})
    colors = sorted({m.decode("ascii", errors="ignore") for m in COLOR_RE.findall(data)})
    xaml_controls = sorted({m.decode("ascii", errors="ignore") for m in XAML_TYPE_RE.findall(data)})

    return {
        "file": str(pe_path),
        "is_dotnet_cli": bsjb is not None,
        "dotnet_metadata": bsjb,
        "resource_containers_count": len(res_containers),
        "resource_containers": res_containers[:5],
        "baml_page_count": len(baml_pages),
        "baml_pages_sample": baml_pages[:40],
        "xaml_controls_detected": xaml_controls,
        "hex_colors_sample": colors[:40],
    }


def main():
    p = argparse.ArgumentParser(description="Deep .NET BSJB Metadata & .resources / BAML Decoder")
    p.add_argument("--pe", required=True, help="Target .NET .dll or .exe")
    args = p.parse_args()
    print(json.dumps(inspect_dotnet_baml(Path(args.pe)), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
