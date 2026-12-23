"""Extract and index Intergraph DGN V7 (ISFF) element records byte-for-byte."""
import argparse
import hashlib
import json
import math
import struct
from pathlib import Path

MAGIC_2D = bytes.fromhex("0809fe02")
MAGIC_3D = bytes.fromhex("c809fe02")
NO_DISPLAY_HEADER_TYPES = {0, 1, 9, 10, 32, 44, 48, 49, 50, 51, 57, 60, 61, 62, 63}
ELEMENT_TYPE_NAMES = {1: "cell library", 2: "cell header", 3: "line", 4: "line string",
                      5: "group data", 6: "shape", 7: "text node", 8: "digitizer setup",
                      9: "TCB", 10: "level symbology", 11: "curve", 12: "complex chain header",
                      14: "complex shape header", 15: "ellipse", 16: "arc", 17: "text",
                      18: "3D surface header", 19: "3D solid header", 21: "B-spline pole",
                      22: "point string", 23: "cone", 24: "B-spline surface header",
                      25: "B-spline surface boundary", 26: "B-spline knot", 27: "B-spline curve header",
                      28: "B-spline weight factor", 34: "shared cell definition",
                      35: "shared cell element", 37: "tag value", 66: "application element"}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dgn_i32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"DGN 32-bit field outside element at offset {offset}")
    value = (int.from_bytes(data[offset:offset + 2], "little") << 16) | int.from_bytes(data[offset + 2:offset + 4], "little")
    return value - 0x100000000 if value & 0x80000000 else value


def vax_d_to_ieee64(raw: bytes) -> float:
    if len(raw) != 8:
        raise ValueError("VAX D-floating value must be exactly eight bytes")
    # CFB/GDAL's documented DGN byte shuffle puts the two 16-bit half-word
    # pairs into the logical high/low IEEE conversion words.
    data = bytes((raw[2], raw[3], raw[0], raw[1], raw[6], raw[7], raw[4], raw[5]))
    hi = int.from_bytes(data[:4], "little")
    lo = int.from_bytes(data[4:], "little")
    sign = hi & 0x80000000
    exponent = (hi >> 23) & 0xFF
    if exponent == 0:
        if raw == b"\x00" * 8:
            return 0.0
        raise ValueError(f"nonzero VAX D-floating reserved operand: {raw.hex()}")
    exponent = exponent - 129 + 1023
    discarded = lo & 0x7
    lo >>= 3
    lo = ((lo & 0x1FFFFFFF) | ((hi << 29) & 0xFFFFFFFF)) & 0xFFFFFFFF
    if discarded:
        lo |= 1
    hi = ((hi >> 3) & 0x000FFFFF) | (exponent << 20) | sign
    ieee = struct.unpack("<d", lo.to_bytes(4, "little") + hi.to_bytes(4, "little"))[0]
    if not math.isfinite(ieee):
        raise ValueError(f"VAX D-floating value maps to non-finite IEEE-754: {raw.hex()}")
    return ieee


def decode_known_fields(raw: bytes, element_type: int, level: int) -> dict | None:
    if element_type == 9 and level == 8:
        if len(raw) < 1264:
            raise ValueError("V7 TCB is too short for the observed header fields")
        dimension_flag = bool(raw[1214] & 0x40)
        subunits_per_master = dgn_i32(raw, 1112)
        uor_per_subunit = dgn_i32(raw, 1116)
        master_raw, sub_raw = raw[1120:1122], raw[1122:1124]
        master_units = master_raw.decode("ascii", errors="strict").rstrip("\x00 ")
        sub_units = sub_raw.decode("ascii", errors="strict").rstrip("\x00 ")
        views = []
        for index in range(8):
            off = 46 + index * 118
            if off + 118 > len(raw):
                raise ValueError(f"V7 TCB view {index} is outside element bounds")
            views.append({"index": index, "flags": int.from_bytes(raw[off:off + 2], "little"),
                          "level_mask_hex": raw[off + 2:off + 10].hex(),
                          "origin_uor_word_swapped_i32": [dgn_i32(raw, off + 10 + j * 4) for j in range(3)],
                          "delta_uor_word_swapped_i32": [dgn_i32(raw, off + 22 + j * 4) for j in range(3)],
                          "rotation_matrix_vax_d_raw_hex": raw[off + 34:off + 106].hex(),
                          "rotation_matrix_ieee64": [vax_d_to_ieee64(raw[off + 34 + j * 8:off + 42 + j * 8])
                                                      for j in range(9)],
                          "conversion_vax_d_raw_hex": raw[off + 106:off + 114].hex(),
                          "conversion_ieee64": vax_d_to_ieee64(raw[off + 106:off + 114]),
                          "remaining_view_bytes_hex": raw[off + 114:off + 118].hex()})
        origin_raw = [raw[o:o + 8] for o in (1240, 1248, 1256)]
        origin_values = [vax_d_to_ieee64(v) for v in origin_raw]
        return {"schema": "V7 TCB fields observed in GDAL DGN reader",
                "dimension_flag_3d_at_1214_bit_0x40": dimension_flag,
                "subunits_per_master_word_swapped_i32": subunits_per_master,
                "uor_per_subunit_word_swapped_i32": uor_per_subunit,
                "uor_per_master_product": subunits_per_master * uor_per_subunit,
                "master_units_raw_hex": master_raw.hex(), "master_units_ascii": master_units,
                "sub_units_raw_hex": sub_raw.hex(), "sub_units_ascii": sub_units,
                "global_origin_vax_d_raw_hex": [v.hex() for v in origin_raw],
                "global_origin_vax_d_ieee64": origin_values,
                "views": views}
    if element_type == 10:
        # Public V7 readers describe a 78-word level-symbology record. Keep
        # these word positions raw: the AutoCAD seeds contain zeroed entries,
        # so their effective rendering semantics cannot be inferred here.
        if len(raw) < 156:
            raise ValueError(f"V7 level-symbology record is shorter than 78 words: {len(raw)} bytes")
        words = [int.from_bytes(raw[offset:offset + 2], "little") for offset in range(0, 156, 2)]
        return {"schema": "V7 type-10 level-symbology word positions (raw; rendering semantics unverified)",
                "word_12_raw_u16_le": words[12],
                "level_words_14_to_76_raw_u16_le": words[14:77],
                "word_77_raw_u16_le": words[77],
                "unclassified_trailing_bytes_hex": raw[156:].hex()}
    if element_type == 5 and level == 2:
        if len(raw) < 37:
            raise ValueError("V7 font library reference is shorter than its fixed prefix")
        field = raw[36:]
        nul = field.find(b"\x00")
        if nul < 0:
            raise ValueError("V7 font library reference has no bounded NUL terminator")
        name = field[:nul].decode("ascii", errors="strict")
        return {"schema": "V7 type-5 level-2 font library reference",
                "name_ascii": name, "name_raw_hex": field[:nul].hex(),
                "remaining_payload_hex": field[nul + 1:].hex()}
    if element_type == 5 and level == 1:
        if len(raw) < 806:
            raise ValueError(f"V7 color table is truncated: expected at least 806 bytes, got {len(raw)}")
        palette_raw = raw[38:806]
        if len(palette_raw) != 256 * 3:
            raise ValueError("V7 color table does not contain 256 RGB triples")
        # The first RGB triple maps to color 255; following 255 triples map to 0..254.
        colors = [{"index": index, "rgb": list(palette_raw[(index + 1) * 3:(index + 2) * 3])}
                  for index in range(255)]
        colors.append({"index": 255, "rgb": list(palette_raw[:3])})
        trailing = raw[806:]
        description = None
        declared_name_len = None
        if len(trailing) >= 2:
            declared_name_len = int.from_bytes(trailing[:2], "little")
            if 2 + declared_name_len > len(trailing):
                raise ValueError("V7 color table description length exceeds element bounds")
            description = trailing[2:2 + declared_name_len].decode("ascii", errors="strict")
        return {"schema": "V7 type-5 level-1 color table",
                "screen_flag_u16_le": int.from_bytes(raw[36:38], "little"),
                "color_order": "first RGB triple is index 255; next 255 triples are indices 0 through 254",
                "colors": colors, "description_length_u16_le": declared_name_len,
                "description_ascii": description, "trailing_padding_hex": trailing[2 + declared_name_len:].hex()
                if declared_name_len is not None else trailing.hex()}
    return None


def decode_core_fields(raw: bytes, element_type: int) -> dict:
    has_display = element_type not in NO_DISPLAY_HEADER_TYPES and len(raw) >= 36
    result = {"display_header_present": has_display}
    if not has_display:
        return result
    properties = int.from_bytes(raw[32:34], "little")
    symbology = raw[34]
    result.update({"graphic_group_u16_le": int.from_bytes(raw[28:30], "little"),
                   "attribute_index_u16_le": int.from_bytes(raw[30:32], "little"),
                   "properties_u16_le": properties,
                   "style_low_3_bits": symbology & 0x07,
                   "weight_bits_3_to_7": (symbology & 0xF8) >> 3,
                   "color_index_u8": raw[35],
                   "attributes_flag_0x0800": bool(properties & 0x0800)})
    if properties & 0x0800:
        attr_offset = 32 + 2 * int.from_bytes(raw[30:32], "little")
        if attr_offset > len(raw):
            raise ValueError(f"V7 attribute linkage index points outside element: offset={attr_offset}, size={len(raw)}")
        attr = raw[attr_offset:]
        result["attribute_data"] = {"offset": attr_offset, "size_bytes": len(attr),
                                    "sha256": sha(attr), "raw_hex": attr.hex()}
    return result


def parse(path: Path, output: Path) -> dict:
    data = path.read_bytes()
    if data[:4] not in (MAGIC_2D, MAGIC_3D):
        raise ValueError("DGN V7 header signature not recognized")
    target = output / path.stem
    target.mkdir(parents=True)
    records_dir = target / "records"
    records_dir.mkdir()
    records, offset, terminator_offset = [], 0, None
    header_dimension_3d = data[:4] == MAGIC_3D
    while offset + 4 <= len(data):
        header = data[offset:offset + 4]
        if header[:2] == b"\xff\xff":
            terminator_offset = offset
            break
        word_count = struct.unpack_from("<H", header, 2)[0]
        size = 4 + 2 * word_count
        if offset + size > len(data):
            raise ValueError(f"element at {offset} declares {size} bytes past EOF")
        raw = data[offset:offset + size]
        index = len(records)
        level_byte, type_byte = raw[0], raw[1]
        level, element_type = level_byte & 0x3F, type_byte & 0x7F
        decoded_fields = decode_known_fields(raw, element_type, level)
        if decoded_fields and decoded_fields.get("schema", "").startswith("V7 TCB"):
            if decoded_fields["dimension_flag_3d_at_1214_bit_0x40"] != header_dimension_3d:
                raise ValueError(f"file signature dimension and first TCB dimension flag differ at record {index}")
        rel = f"{index:06d}-level-{level:02d}-type-{element_type:03d}.bin"
        dest = records_dir / rel
        dest.write_bytes(raw)
        records.append({"index": index, "offset": offset, "size_bytes": size,
                        "level_byte": level_byte, "level": level,
                        "complex_flag": bool(level_byte & 0x80),
                        "type_byte": type_byte, "element_type": element_type,
                        "element_type_name": ELEMENT_TYPE_NAMES.get(element_type, "unknown"),
                        "deleted_flag": bool(type_byte & 0x80),
                        "declared_words_after_header": word_count,
                        "sha256": sha(raw), "output": str(dest),
                        "core_fields": decode_core_fields(raw, element_type),
                        "decoded_fields": decoded_fields})
        offset += size
    if terminator_offset is None:
        raise ValueError("DGN V7 end marker (0xffff) was not found at an element boundary")
    if not records or records[0]["element_type"] != 9 or records[0]["level"] != 8:
        raise ValueError("first DGN V7 element is not the observed level-8 type-9 file header")
    trailer = data[terminator_offset:]
    trailer_path = target / "terminator-and-trailer.bin"
    trailer_path.write_bytes(trailer)
    manifest = {"format": "DGN V7 / ISFF sequential element records",
        "source": str(path), "source_size_bytes": len(data), "source_sha256": sha(data),
        "signature_hex": data[:4].hex(), "dimension_candidate": "3D" if data[:4] == MAGIC_3D else "2D",
        "record_count": len(records), "record_stream_end_offset": terminator_offset,
        "terminator_and_trailer_size_bytes": len(trailer), "terminator_and_trailer_sha256": sha(trailer),
        "terminator_and_trailer_output": str(trailer_path), "records": records,
        "scope": "Sequential record boundaries, common display-header fields, and raw attribute ranges are indexed. Type labels are from the open GDAL DGN header. Only V7 level-8 TCB fields (including VAX D-float view matrices, view conversions and global origins), raw word positions of type-10 level symbology, type-5 level-2 font-library names, and bounded full type-5 level-1 color tables receive type-specific decoding. VAX source bytes remain preserved alongside IEEE-754 values. Type-10 rendering semantics, other element payloads and semantics, complex-element grouping and application behavior are not decoded."}
    (target / "dgn-v7-manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", required=True, help="One DGN file or directory of DGN files")
    p.add_argument("--output", required=True, help="New output directory; must not exist")
    a = p.parse_args()
    source, output = Path(a.input), Path(a.output)
    if output.exists():
        raise SystemExit(f"Output directory already exists; refusing to overwrite: {output}")
    files = [source] if source.is_file() else sorted(source.rglob("*.dgn"))
    files = [f for f in files if f.is_file() and f.read_bytes()[:4] in (MAGIC_2D, MAGIC_3D)]
    if not files:
        raise SystemExit("No DGN V7 inputs found")
    output.mkdir(parents=True)
    rows = []
    for f in files:
        m = parse(f, output)
        rows.append({"file": f.name, "dimension_candidate": m["dimension_candidate"],
                     "records": m["record_count"], "trailer_bytes": m["terminator_and_trailer_size_bytes"],
                     "source_sha256": m["source_sha256"]})
        print(f"{f.name}: {m['record_count']} records, terminator at {m['record_stream_end_offset']}, {m['terminator_and_trailer_size_bytes']} terminator/trailer bytes")
    print(json.dumps({"file_count": len(rows), "results": rows}, ensure_ascii=False))


if __name__ == "__main__":
    main()
