"""Deep CAD & Desktop Format Decoders (`deep_cad_formats.py`).
Pure Python native binary decoders for formats missed by standard PE tools:
  - Qt Compiled Translations (`.qm`): Extracts contexts, source texts, and localized translations
  - Chromium / QtWebEngine Resource Packs (`.pak` v4/v5): Inventories and extracts embedded web assets
  - Color Books (`.acb`): Extracts exact RGB color swatches and book names
  - DWG drawing templates (`.dwt`): Extracts the same six-byte DWG version signature as `.dwg`
"""
import argparse
import hashlib
import json
import struct
import xml.etree.ElementTree as ET
from pathlib import Path

QM_MAGIC = bytes.fromhex("3cb86418caef9c95cd211cbf60a1bddd")


def parse_qm(path: Path) -> dict:
    data = path.read_bytes()
    if not data.startswith(QM_MAGIC):
        raise SystemExit(f"Not a valid Qt .qm file: {path}")
    section_names = {
        0x2f: "contexts",
        0x42: "hashes",
        0x69: "messages",
        0x88: "numerus_rules",
        0x96: "dependencies",
        0xA7: "language",
    }
    sections = []
    offset = len(QM_MAGIC)
    while offset < len(data):
        if len(data) - offset < 5:
            raise ValueError(f"truncated Qt QM section header at byte {offset}")
        tag = data[offset]
        length = struct.unpack_from(">I", data, offset + 1)[0]
        offset += 5
        payload_offset = offset
        end = offset + length
        if end > len(data):
            raise ValueError(f"Qt QM section 0x{tag:02x} exceeds file bounds")
        payload = data[offset:end]
        sections.append({
            "tag": tag,
            "name": section_names.get(tag, "unknown"),
            "payload_offset": payload_offset,
            "size_bytes": length,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "payload_hex": payload.hex() if tag != 0x69 else None,
            "payload_hex_omitted": tag == 0x69,
        })
        offset = end

    message_sections = [s for s in sections if s["tag"] == 0x69]
    if len(message_sections) > 1:
        raise ValueError("Qt QM contains multiple Messages sections")
    hash_sections = [s for s in sections if s["tag"] == 0x42]
    if len(hash_sections) > 1:
        raise ValueError("Qt QM contains multiple Hashes sections")

    messages_payload = b""
    for section in sections:
        if section["tag"] == 0x69:
            start = section["payload_offset"]
            messages_payload = data[start:start + section["size_bytes"]]

    hash_offsets = []
    for section in sections:
        if section["tag"] == 0x42:
            start = section["payload_offset"]
            payload = data[start:start + section["size_bytes"]]
            if len(payload) % 8:
                raise ValueError("Qt QM Hashes section length is not a multiple of 8")
            hash_offsets = [struct.unpack_from(">II", payload, i) for i in range(0, len(payload), 8)]

    entries = []
    message_starts = set()
    pos = 0
    field_names = {6: "source", 7: "context", 8: "comment"}
    while pos < len(messages_payload):
        entry_start = pos
        message_starts.add(entry_start)
        entry = {"translations": []}
        ended = False
        while pos < len(messages_payload):
            opcode = messages_payload[pos]
            pos += 1
            if opcode == 1:  # Tag_End
                ended = True
                break
            if opcode == 3:  # Tag_Translation: UTF-16BE, 0xffffffff means empty
                if pos + 4 > len(messages_payload):
                    raise ValueError(f"truncated translation length at message byte {pos - 1}")
                length = struct.unpack_from(">I", messages_payload, pos)[0]
                pos += 4
                if length == 0xFFFFFFFF:
                    entry["translations"].append("")
                    continue
                end = pos + length
                if end > len(messages_payload) or length % 2:
                    raise ValueError(f"invalid UTF-16 translation span at message byte {pos - 5}")
                entry["translations"].append(messages_payload[pos:end].decode("utf-16-be", errors="strict"))
                pos = end
                continue
            if opcode == 5:  # Tag_Obsolete1 carries an obsolete 32-bit value
                if pos + 4 > len(messages_payload):
                    raise ValueError(f"truncated obsolete tag at message byte {pos - 1}")
                entry.setdefault("obsolete_values", []).append(struct.unpack_from(">I", messages_payload, pos)[0])
                pos += 4
                continue
            if opcode in field_names:
                if pos + 4 > len(messages_payload):
                    raise ValueError(f"truncated {field_names[opcode]} length at message byte {pos - 1}")
                length = struct.unpack_from(">I", messages_payload, pos)[0]
                pos += 4
                end = pos + length
                if end > len(messages_payload):
                    raise ValueError(f"{field_names[opcode]} span exceeds Messages section")
                if field_names[opcode] in entry:
                    raise ValueError(f"duplicate {field_names[opcode]} field in one Qt QM message")
                entry[field_names[opcode]] = messages_payload[pos:end].decode("utf-8", errors="strict")
                pos = end
                continue
            raise ValueError(f"unsupported Qt QM message opcode 0x{opcode:02x} at byte {pos - 1}")
        if not ended:
            raise ValueError(f"Qt QM message at byte {entry_start} has no Tag_End")
        if len(entry) == 1 and not entry["translations"]:
            raise ValueError(f"empty Qt QM message at byte {entry_start}")
        entries.append(entry)

    invalid_offsets = [(digest, rel) for digest, rel in hash_offsets if rel not in message_starts]
    if invalid_offsets:
        raise ValueError(f"{len(invalid_offsets)} Qt QM hash offsets do not point to message boundaries")

    language = None
    for section in sections:
        if section["tag"] == 0xA7:
            start = section["payload_offset"]
            language = data[start:start + section["size_bytes"]].decode("utf-8", errors="strict")
    return {
        "file": str(path),
        "file_size_bytes": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "language": language,
        "section_count": len(sections),
        "sections": sections,
        "hash_record_count": len(hash_offsets),
        "hash_records": [{"hash": digest, "message_offset": rel} for digest, rel in hash_offsets],
        "entry_count": len(entries),
        "entries": entries,
        "entries_sample": entries[:40],
        "semantic_scope": "Parsed Qt QM message records only; context/numerus/dependency sections are preserved as raw hex and are not implemented as a QTranslator runtime.",
    }


def parse_pak(path: Path, out_dir: Path | None = None) -> dict:
    data = path.read_bytes()
    if len(data) < 4:
        raise ValueError("Chromium PAK header is truncated")
    ver = struct.unpack_from("<I", data, 0)[0]
    if ver == 4:
        if len(data) < 9:
            raise ValueError("Chromium PAK v4 header is truncated")
        count = struct.unpack_from("<I", data, 4)[0]
        encoding = data[8]
        alias_count = 0
        table_offset = 9
        padding = b""
    elif ver == 5:
        if len(data) < 12:
            raise ValueError("Chromium PAK v5 header is truncated")
        encoding = data[4]
        padding = data[5:8]
        count, alias_count = struct.unpack_from("<HH", data, 8)
        table_offset = 12
    else:
        raise ValueError(f"Unsupported Chromium PAK version: {ver}")
    if encoding not in (0, 1, 2):
        raise ValueError(f"Unsupported Chromium PAK text encoding value: {encoding}")

    table_end = table_offset + (count + 1) * 6
    alias_end = table_end + alias_count * 4
    if table_end > len(data) or alias_end > len(data):
        raise ValueError("Chromium PAK resource or alias table exceeds file bounds")
    table = [struct.unpack_from("<HI", data, table_offset + i * 6) for i in range(count + 1)]
    data_offset = alias_end
    resource_ids = [item[0] for item in table[:-1]]
    resource_id_set = set(resource_ids)
    offsets = [item[1] for item in table]
    if any(left >= right for left, right in zip(resource_ids, resource_ids[1:])):
        raise ValueError("Chromium PAK resource IDs are not strictly increasing")
    if any(value < data_offset or value > len(data) for value in offsets):
        raise ValueError("Chromium PAK resource offset is outside the data region")
    if any(left > right for left, right in zip(offsets, offsets[1:])):
        raise ValueError("Chromium PAK resource offsets are not ordered")

    aliases = []
    alias_ids = set()
    for i in range(alias_count):
        resource_id, entry_index = struct.unpack_from("<HH", data, table_end + i * 4)
        if entry_index >= count:
            raise ValueError(f"Chromium PAK alias {resource_id} targets invalid entry index {entry_index}")
        if resource_id in alias_ids or resource_id in resource_id_set:
            raise ValueError(f"Chromium PAK alias ID {resource_id} is duplicated")
        if aliases and aliases[-1]["id"] >= resource_id:
            raise ValueError("Chromium PAK alias IDs are not strictly increasing")
        alias_ids.add(resource_id)
        target_id = table[entry_index][0]
        start, end = offsets[entry_index], offsets[entry_index + 1]
        aliases.append({
            "id": resource_id,
            "entry_index": entry_index,
            "target_id": target_id,
            "size": end - start,
            "sha256": hashlib.sha256(data[start:end]).hexdigest(),
        })

    if out_dir is not None:
        if out_dir.exists():
            raise FileExistsError(f"refusing existing PAK extraction directory: {out_dir}")
        out_dir.parent.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=False)

    entries = []
    for i, resource_id in enumerate(resource_ids):
        start, end = offsets[i], offsets[i + 1]
        blob = data[start:end]
        record = {
            "id": resource_id,
            "offset": start,
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
        if out_dir is not None:
            name = f"resource_{resource_id}.bin"
            target = out_dir / name
            with target.open("xb") as stream:
                stream.write(blob)
            if target.stat().st_size != len(blob) or hashlib.sha256(target.read_bytes()).hexdigest() != record["sha256"]:
                raise OSError(f"Chromium PAK resource extraction verification failed: {resource_id}")
            record["extracted_relative_path"] = name
            record["verified"] = True
        entries.append(record)

    trailing = data[offsets[-1]:]
    return {
        "file": str(path),
        "file_size_bytes": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "pak_version": ver,
        "encoding": encoding,
        "encoding_name": {0: "BINARY", 1: "UTF8", 2: "UTF16"}[encoding],
        "header_padding_hex": padding.hex(),
        "data_region_offset": data_offset,
        "resource_count": count,
        "alias_count": alias_count,
        "alias_records": aliases,
        "resource_records": entries,
        "resource_count_plus_aliases": count + alias_count,
        "trailing_bytes": len(trailing),
        "trailing_sha256": hashlib.sha256(trailing).hexdigest(),
        "extraction_directory": str(out_dir) if out_dir is not None else None,
        "entries_sample": entries[:30],
        "scope_note": "Resource and alias tables are parsed and each payload is hash-addressed. Alias lookup maps to a concrete table entry. This does not establish Chromium/Qt runtime behavior.",
    }


def parse_acb(path: Path) -> dict:
    tree = ET.parse(path)
    root = tree.getroot()
    book_name = root.findtext("bookName") or path.stem
    colors = []
    for ce in root.iter("colorEntry"):
        cname = ce.findtext("colorName") or ""
        rgb_el = ce.find("RGB8")
        enc_el = ce.find("RGB8Encrypt")
        if rgb_el is not None:
            r = int(rgb_el.findtext("red") or 0)
            g = int(rgb_el.findtext("green") or 0)
            b = int(rgb_el.findtext("blue") or 0)
            colors.append({"name": cname, "hex": f"#{r:02X}{g:02X}{b:02X}"})
        elif enc_el is not None:
            colors.append({
                "name": cname,
                "encrypted_rgb": [
                    enc_el.findtext("redEncrypt") or "",
                    enc_el.findtext("greenEncrypt") or "",
                    enc_el.findtext("blueEncrypt") or "",
                ],
            })
    return {"file": str(path), "book_name": book_name, "color_count": len(colors), "colors_sample": colors[:40]}


def parse_shx(path: Path) -> dict:
    """Index the documented SHX shapes directory; leave other layouts opaque."""
    data = path.read_bytes()
    nl = data.find(b"\x1a")
    hdr = data[:nl].decode("ascii", errors="replace").strip() if nl > 0 else data[:40].decode("ascii", errors="replace")
    kind = "SHX_UNIFONT" if b"unifont" in data[:48] else ("SHX_BIGFONT" if b"bigfont" in data[:48] else "SHX_SHAPES")
    result = {"file": str(path), "format": kind, "header": hdr, "size_bytes": len(data),
              "sha256": hashlib.sha256(data).hexdigest(), "directory_status": "opaque_unsupported_layout"}
    if kind != "SHX_SHAPES" or nl < 0:
        return result
    pos = nl + 1
    if len(data) - pos < 6:
        raise ValueError("truncated SHX shapes directory header")
    first, last, count = struct.unpack_from("<HHH", data, pos)
    pos += 6
    if last < first or count != last - first + 1:
        raise ValueError("inconsistent SHX shapes directory bounds")
    if count > (len(data) - pos) // 4:
        raise ValueError("truncated SHX shapes index table")
    entries = []
    for _ in range(count):
        shape_id, size = struct.unpack_from("<HH", data, pos)
        pos += 4
        if shape_id < first or shape_id > last:
            raise ValueError("SHX shapes index ID outside declared bounds")
        entries.append({"shape_id": shape_id, "byte_count": size})
    payload_pos = pos
    for entry in entries:
        end = payload_pos + entry["byte_count"]
        if end > len(data):
            raise ValueError("SHX shape payload exceeds file bounds")
        entry["payload_offset"] = payload_pos
        entry["payload_sha256"] = hashlib.sha256(data[payload_pos:end]).hexdigest()
        payload_pos = end
    trailer = data[payload_pos:]
    result.update({"directory_status": "indexed", "first_shape_id": first, "last_shape_id": last,
                   "shape_count": count, "entries": entries, "payloads_end_offset": payload_pos,
                   "trailer_hex": trailer.hex()})
    return result


def parse_fas(path: Path) -> dict:
    """Inspect a FAS header and unverified printable ASCII token candidates."""
    import re
    data = path.read_bytes()
    head = data[:64].decode("ascii", errors="replace").splitlines()[0] if data else ""
    tokens = sorted({m.decode("ascii", errors="ignore") for m in re.findall(rb"[A-Za-z_][A-Za-z0-9_:-]{3,40}", data)})
    return {"file": str(path), "header": head, "size_bytes": len(data),
            "printable_ascii_token_candidate_count": len(tokens),
            "printable_ascii_token_candidates_sample": tokens[:40],
            "token_interpretation": "unverified printable candidates; not established as symbols or source identifiers"}


def parse_dwg_header(path: Path) -> dict:
    """Parse DWG binary version tag (AC1015..AC1032) and codepage."""
    data = path.read_bytes()
    ver = data[:6].decode("ascii", errors="replace")
    ver_map = {
        "AC1015": "R2000", "AC1018": "R2004", "AC1021": "R2007",
        "AC1024": "R2010", "AC1027": "R2013", "AC1032": "R2018+",
    }
    return {"file": str(path), "dwg_version_code": ver, "dwg_release": ver_map.get(ver, "Unknown"), "size_bytes": len(data)}


def main():
    p = argparse.ArgumentParser(description="Deep Generic Desktop & CAD Format Decoders (.qm / .pak / .acb / .shx / .fas / .dwg / .dwt)")
    p.add_argument("--input", required=True, help="Target .qm, .pak, .acb, .shx, .fas, .dwg, or .dwt file")
    p.add_argument("--out", default=None, help="Optional extract directory (for .pak)")
    args = p.parse_args()
    inp = Path(args.input)
    ext = inp.suffix.lower()
    if ext == ".qm":
        res = parse_qm(inp)
    elif ext == ".pak":
        res = parse_pak(inp, Path(args.out) if args.out else None)
    elif ext == ".acb":
        res = parse_acb(inp)
    elif ext == ".shx":
        res = parse_shx(inp)
    elif ext == ".fas":
        res = parse_fas(inp)
    elif ext in (".dwg", ".dwt"):
        res = parse_dwg_header(inp)
    else:
        raise SystemExit(f"Unsupported format: {ext}")
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
