"""Inflate and structurally walk DGN V8 streams from real CFBF containers.

The decoder intentionally preserves unknown streams as opaque references. It
does not assign undocumented application semantics to element type words.
"""
import argparse
import hashlib
import json
import re
import struct
import zlib
from pathlib import Path

from extract_cfbf_streams import CFBF, MAGIC, safe_component

PAGE_PATH = re.compile(r"(?:^|/)(?:Dgn\^C|Dgn\^G|Dgn\^GA|Dgn\^CA|Dgn\^Nm|Dgn\^NmA)/\$[0-9]+$")
V8_NO_DISPLAY_HEADER_TYPES = {1, 5, 8, 9, 10, 39, 57, 63, 66, 90, 91, 92, 93, 95, 96, 97, 98, 99}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def inflate_exact(data: bytes, context: str, allow_trailing: bool = False) -> tuple[bytes, bytes]:
    dec = zlib.decompressobj()
    out = dec.decompress(data) + dec.flush()
    if not dec.eof or (dec.unused_data and not allow_trailing) or dec.unconsumed_tail:
        raise ValueError(f"zlib stream did not end exactly at its boundary: {context}")
    return out, dec.unused_data


def safe_path(root: Path, rel: str) -> Path:
    return root.joinpath(*(safe_component(part) for part in rel.split("/")))


def decode_v8_common_prefix(element: bytes) -> dict:
    """Expose bounded V8 element prefix fields while retaining raw semantics."""
    if len(element) < 40:
        return {"available": False, "reason": "element shorter than observed 40-byte common prefix"}
    type_word, length_words, attribute_offset, level_or_table = struct.unpack_from("<IIII", element, 0)
    element_id, timestamp_bits = struct.unpack_from("<QQ", element, 16)
    if length_words * 2 != len(element):
        raise ValueError(f"V8 element prefix length {length_words * 2} disagrees with record size {len(element)}")
    fields = {"available": True, "type_word_u32_le": type_word,
              "element_type_u16_le": type_word & 0xFFFF,
              "type_flags_u16_le": type_word >> 16,
              "declared_length_words_u32_le": length_words,
              "attribute_offset_words_u32_le": attribute_offset,
              "level_or_table_u32_le": level_or_table,
              "element_id_u64_le": element_id,
              "timestamp_raw_u64_bits_le": timestamp_bits}
    element_type = type_word & 0xFFFF
    if element_type not in V8_NO_DISPLAY_HEADER_TYPES:
        if len(element) >= 40:
            fields["graphic_group_u32_at_0x20_le"] = struct.unpack_from("<I", element, 32)[0]
            fields["unknown_u32_at_0x24_le"] = struct.unpack_from("<I", element, 36)[0]
        if len(element) >= 44:
            fields["property_flags_u32_at_0x28_le"] = struct.unpack_from("<I", element, 40)[0]
    return fields


def decode_v8_linkages(element: bytes) -> list[dict]:
    """Walk the observed bounded V8 attribute-linkage area; preserve every record."""
    if len(element) < 12:
        return []
    attribute_offset = struct.unpack_from("<I", element, 8)[0] * 2
    if attribute_offset == 0 or attribute_offset == len(element):
        return []
    if attribute_offset < 40 or attribute_offset > len(element):
        raise ValueError(f"V8 attribute offset is outside the element: {attribute_offset}/{len(element)}")
    linkages, cursor = [], attribute_offset
    while cursor < len(element):
        if all(value == 0 for value in element[cursor:]):
            break
        if cursor + 4 > len(element):
            raise ValueError(f"truncated V8 linkage header at element offset {cursor}")
        size = 2 * (element[cursor] + 1)
        if size < 4 or cursor + size > len(element):
            raise ValueError(f"invalid V8 linkage size {size} at element offset {cursor}")
        linkage_id = int.from_bytes(element[cursor + 2:cursor + 4], "little")
        entry = {"offset_bytes": cursor, "size_bytes": size,
                 "flags_u8": element[cursor + 1], "linkage_id_u16_le": linkage_id,
                 "raw_hex": element[cursor:cursor + size].hex()}
        if linkage_id == 0x56D2:
            if size < 12:
                raise ValueError(f"V8 string linkage shorter than its fixed header at {cursor}")
            string_id, string_size = struct.unpack_from("<II", element, cursor + 4)
            if 12 + string_size > size:
                raise ValueError(f"V8 string linkage payload exceeds its record at {cursor}")
            raw_text = element[cursor + 12:cursor + 12 + string_size]
            entry.update({"string_id_u32_le": string_id, "string_byte_length_u32_le": string_size,
                          "string_raw_hex": raw_text.hex(),
                          "string_ascii": raw_text.decode("ascii") if all(byte < 0x80 for byte in raw_text) else None,
                          "string_trailing_hex": element[cursor + 12 + string_size:cursor + size].hex()})
        linkages.append(entry)
        cursor += size
    return linkages


def decode_v8_type_fields(element: bytes, common: dict, linkages: list[dict]) -> dict | None:
    if not common.get("available"):
        return None
    element_type = common["element_type_u16_le"]
    if element_type == 96 and len(element) >= 36:
        return {"schema": "V8 table header fields", "table_number_u32_le": common["level_or_table_u32_le"],
                "entry_count_u32_at_0x20_le": struct.unpack_from("<I", element, 32)[0]}
    if element_type == 95 and common["level_or_table_u32_le"] == 1:
        if len(element) < 48:
            raise ValueError("V8 level table entry is shorter than its fixed 48-byte prefix")
        result = {"schema": "V8 level table entry", "level_id_u32_at_0x20_le": struct.unpack_from("<I", element, 0x20)[0],
                  "parent_level_id_u32_at_0x24_le": struct.unpack_from("<I", element, 0x24)[0],
                  "level_flags_u32_at_0x28_le": struct.unpack_from("<I", element, 0x28)[0]}
        attribute_offset = struct.unpack_from("<I", element, 8)[0] * 2
        if len(element) >= 0x60 and (attribute_offset == 0 or attribute_offset >= 0x60):
            result["level_code_u32_at_0x5c_le"] = struct.unpack_from("<I", element, 0x5C)[0]
        strings = {item.get("string_id_u32_le"): item.get("string_ascii") for item in linkages
                   if item.get("linkage_id_u16_le") == 0x56D2}
        result["name_ascii"] = strings.get(1)
        result["description_ascii"] = strings.get(2)
        return result
    if element_type == 95 and common["level_or_table_u32_le"] == 2:
        if len(element) < 0x2E:
            raise ValueError("V8 font table entry is shorter than its fixed prefix")
        font_number = struct.unpack_from("<I", element, 0x28)[0]
        name_size = struct.unpack_from("<H", element, 0x2C)[0]
        attribute_offset = struct.unpack_from("<I", element, 8)[0] * 2
        name_end = 0x2E + name_size
        if name_end > len(element) or (attribute_offset and name_end > attribute_offset):
            raise ValueError("V8 font table name exceeds the fixed entry bounds")
        name_raw = element[0x2E:name_end]
        if name_size % 2:
            raise ValueError("V8 font table UTF-16 name has an odd byte length")
        return {"schema": "V8 font table entry", "font_number_u32_at_0x28_le": font_number,
                "name_byte_length_u16_at_0x2c_le": name_size,
                "name_raw_hex": name_raw.hex(), "name_utf16le": name_raw.decode("utf-16-le", errors="strict")}
    return None


def decode_file(path: Path, output: Path) -> dict:
    data = path.read_bytes()
    cfb = CFBF(data)
    streams = cfb.stream_entries()
    names = {s["path"] for s in streams}
    if "Dgn~H" not in names:
        raise ValueError("CFBF container has no Dgn~H stream; refusing to label it DGN V8")
    dest = output / path.stem
    dest.mkdir(parents=True)
    inflated_dir = dest / "inflated"
    records_dir = dest / "records"
    inflated_dir.mkdir()
    records_dir.mkdir()
    decoded, opaque = [], []

    for stream in streams:
        name, raw = stream["path"], stream["data"]
        offset = None
        page = bool(PAGE_PATH.search(name))
        record_page = any(f"/{family}/" in f"/{name}" for family in ("Dgn^C", "Dgn^G", "Dgn^Nm"))
        if name == "Dgn~H":
            offset = 20
        elif name in ("Dgn~Mf", "Dgn^Ix/Dgn~Mix") or name.endswith("/Dgn~Mh"):
            offset = 0
        elif page:
            if len(raw) < 16:
                raise ValueError(f"DGN page header truncated: {name}")
            count, version, page_number, population = struct.unpack_from("<IIII", raw)
            if version not in (2, 3):
                raise ValueError(f"unsupported DGN page format version {version}: {name}")
            entry = {"stream": name, "record_count": count, "page_version": version,
                     "page_number": page_number, "population": population,
                     "source_size_bytes": len(raw), "source_sha256": digest(raw), "records": []}
            if count == 0:
                if len(raw) != 16:
                    raise ValueError(f"empty DGN page has unexpected payload: {name}")
                entry["inflated_size_bytes"] = 0
                entry["inflated_sha256"] = digest(b"")
                decoded.append(entry)
                continue
            offset = 16
        if offset is None:
            opaque.append({"stream": name, "size_bytes": len(raw), "sha256": digest(raw)})
            continue
        if offset > len(raw):
            raise ValueError(f"compression offset exceeds stream size: {name}")
        plain, trailing = inflate_exact(raw[offset:], name, allow_trailing=name == "Dgn~H")
        inflated_path = safe_path(inflated_dir, name)
        inflated_path = inflated_path.with_name(inflated_path.name + ".inflated.bin")
        inflated_path.parent.mkdir(parents=True, exist_ok=True)
        inflated_path.write_bytes(plain)
        result = {"stream": name, "compressed_offset": offset, "source_size_bytes": len(raw),
                  "source_sha256": digest(raw), "inflated_size_bytes": len(plain),
                  "inflated_sha256": digest(plain), "inflated_output": str(inflated_path),
                  "compressed_trailing_bytes": len(trailing), "compressed_trailing_hex": trailing.hex(),
                  "compressed_trailing_sha256": digest(trailing)}
        if record_page:
            count, version, page_number, population = struct.unpack_from("<IIII", raw)
            record_offset = 0
            for index in range(count):
                if record_offset + 12 > len(plain):
                    raise ValueError(f"record header truncated at index {index}: {name}")
                prefix, type_word, length_words = struct.unpack_from("<III", plain, record_offset)
                if prefix != 0:
                    raise ValueError(f"unknown DGN page record prefix 0x{prefix:08x}: {name} record {index}")
                length = length_words * 2
                if length < 4 or record_offset + 4 + length > len(plain):
                    raise ValueError(f"invalid DGN element length {length} at {name} record {index}")
                element_start = record_offset + 4
                element = plain[element_start:element_start + length]
                common_prefix = decode_v8_common_prefix(element)
                linkages = decode_v8_linkages(element)
                rel = f"{name}/{index:06d}-{type_word:08x}.bin"
                record_path = safe_path(records_dir, rel)
                record_path.parent.mkdir(parents=True, exist_ok=True)
                record_path.write_bytes(element)
                result.setdefault("records", []).append({"index": index, "record_prefix": prefix,
                    "type_word": type_word, "declared_length_words": length_words,
                    "size_bytes": len(element), "sha256": digest(element), "output": str(record_path),
                    "v8_common_prefix": common_prefix, "attribute_linkages": linkages,
                    "v8_type_fields": decode_v8_type_fields(element, common_prefix, linkages)})
                record_offset += 4 + length
            if record_offset != len(plain):
                raise ValueError(f"DGN page has {len(plain)-record_offset} unconsumed inflated bytes: {name}")
            if len(result["records"]) != count:
                raise ValueError(f"DGN page record count mismatch: {name}")
            result.update({"record_count": count, "page_version": version,
                           "page_number": page_number, "population": population,
                           "walked_payload_bytes": record_offset})
        elif page:
            count, version, page_number, population = struct.unpack_from("<IIII", raw)
            result.update({"page_record_count": count, "page_version": version,
                           "page_number": page_number, "population": population,
                           "payload_semantics": "auxiliary-page payload retained without interpreting record framing"})
        elif name.endswith("/Dgn~Mh"):
            if len(plain) < 4:
                raise ValueError(f"model header prefix truncated: {name}")
            result["model_header_prefix_count"] = struct.unpack_from("<I", plain)[0]
        decoded.append(result)

    manifest = {"format": "DGN V8 stream/page structural extraction", "source": str(path),
        "source_size_bytes": len(data), "source_sha256": digest(data), "cfbf_major_version": cfb.major,
        "stream_count": len(streams), "decoded_stream_count": len(decoded), "opaque_stream_count": len(opaque),
        "decoded_streams": decoded, "opaque_streams": opaque,
        "scope": "Inflates recognized DGN V8 streams and walks page record boundaries. Exposes bounded common-prefix fields, applies display-header fields only to identified element types that have that header, walks length-bounded attribute linkage records while preserving raw values, and decodes identified type-95 level/font table fields and type-96 table-header counts. Non-ASCII string linkages remain raw when their code page is not established. Opaque streams and undocumented semantics, display behavior and application equivalence are not inferred."}
    (dest / "dgn-v8-manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="One DGN V8 CFBF file or source directory")
    parser.add_argument("--output", required=True, help="New output directory; must not exist")
    args = parser.parse_args()
    source, output = Path(args.input), Path(args.output)
    if output.exists():
        raise SystemExit(f"Output directory already exists; refusing to overwrite: {output}")
    files = [source] if source.is_file() else sorted(source.rglob("*.dgn"))
    files = [f for f in files if f.is_file() and f.read_bytes()[:8] == MAGIC]
    if not files:
        raise SystemExit("No CFBF DGN candidates found")
    output.mkdir(parents=True)
    summaries = []
    for f in files:
        m = decode_file(f, output)
        pages = [x for x in m["decoded_streams"] if "record_count" in x]
        total_records = sum(x["record_count"] for x in pages)
        summaries.append({"source": str(f), "source_sha256": m["source_sha256"],
                          "streams": m["stream_count"], "pages": len(pages), "records": total_records,
                          "opaque_streams": m["opaque_stream_count"]})
        print(f"{f.name}: {len(pages)} pages, {total_records} records, {m['opaque_stream_count']} opaque streams")
    print(json.dumps({"file_count": len(summaries), "results": summaries}, ensure_ascii=False))


if __name__ == "__main__":
    main()
