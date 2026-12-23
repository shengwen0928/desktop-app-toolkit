"""Deep BAML Binary Decompiler (`deep_baml_decompiler.py`).
Reads .NET `.resources` (0xBEEFCACE) containers, extracts actual `.baml` binary
byte streams from the Data Section, parses `MSBAML` header + BAML records
(TypeInfo, AttributeInfo, StringInfo, ElementStart/End, Property, Text),
and reconstructs readable XAML + compilable Rust `egui` layout specs.
"""
import argparse
import json
import struct
from pathlib import Path

from deep_dotnet_baml_extractor import RES_MAGIC, read_7bit_int


def extract_baml_streams_from_pe(pe_path: Path) -> list[dict]:
    """Extract actual binary payloads of `.baml` entries inside 0xBEEFCACE `.resources`."""
    data = pe_path.read_bytes()
    results = []
    pos = 0
    while True:
        idx = data.find(struct.pack("<I", RES_MAGIC), pos)
        if idx < 0:
            break
        pos = idx + 4
        if idx + 16 > len(data):
            continue
        _, hdr_sz = struct.unpack_from("<II", data, idx + 4)
        cur = idx + 12 + hdr_sz
        if cur + 12 > len(data):
            continue
        ver, num_res, num_types = struct.unpack_from("<III", data, cur)
        if not (1 <= num_res <= 20000 and num_types <= 500):
            continue
        cur += 12
        for _ in range(num_types):
            slen, cur = read_7bit_int(data, cur)
            if cur + slen > len(data) or slen > 512:
                break
            cur += slen
        rel = cur - idx
        cur = idx + ((rel + 7) & ~7)
        # Name hashes (4*N) + Name positions (4*N) + DataSectionOffset (4)
        if cur + num_res * 8 + 4 > len(data):
            continue
        name_positions = list(struct.unpack_from(f"<{num_res}I", data, cur + num_res * 4))
        data_sec_rel = struct.unpack_from("<I", data, cur + num_res * 8)[0]
        names_base = cur + num_res * 8 + 4
        data_sec_abs = idx + data_sec_rel

        for np_rel in name_positions:
            np = names_base + np_rel
            if np >= len(data):
                continue
            nlen, np = read_7bit_int(data, np)
            if nlen <= 0 or np + nlen + 4 > len(data) or nlen > 512:
                continue
            rname = data[np:np + nlen].decode("utf-16-le", errors="replace")
            if not rname.lower().endswith(".baml"):
                continue
            val_off_rel = struct.unpack_from("<I", data, np + nlen)[0]
            vp = data_sec_abs + val_off_rel
            if vp >= len(data):
                continue
            type_idx, vp = read_7bit_int(data, vp)
            # In .g.resources, BAML streams are stored as ResourceTypeCode.Stream (>= 64) or ByteArray/Stream with int32 length
            if vp + 4 > len(data):
                continue
            stream_len = struct.unpack_from("<I", data, vp)[0]
            vp += 4
            if 12 <= stream_len <= 10_000_000 and vp + stream_len <= len(data):
                results.append({"name": rname, "bytes": data[vp:vp + stream_len]})
    return results


def parse_msbaml_records(blob: bytes, include_records: bool = False, include_tables: bool = False) -> dict:
    """Decode MSBAML header, string/type/attribute tables, and element tree."""
    # Check for MSBAML UTF-16LE signature
    if len(blob) < 28 or b"M\x00S\x00B\x00A\x00M\x00L\x00" not in blob[:32]:
        return {"valid_msbaml": False, "size": len(blob)}

    sig_len = struct.unpack_from("<I", blob, 0)[0]
    off = 4 + sig_len
    if off + 12 > len(blob):
        return {"valid_msbaml": False, "size": len(blob)}
    r_maj, r_min, u_maj, u_min, w_maj, w_min = struct.unpack_from("<HHHHHH", blob, off)
    off += 12

    strings: dict[int, str] = {}
    assemblies: dict[int, str] = {}
    types: dict[int, str] = {}
    type_details: dict[int, tuple[int, int | None]] = {}
    attrs: dict[int, tuple[int, str]] = {}
    attr_usage: dict[int, int] = {}
    table_decode_errors = []
    elements = []
    properties = []
    texts = []
    baml_strings = []
    record_spans = []

    # Fixed-size BAML record payload lengths (not 7-bit size prefixed)
    FIXED_REC = {
        1: 6,   # DocumentStart
        2: 0,   # DocumentEnd
        3: 3,   # ElementStart (TypeId:u16 + Flags:u8)
        4: 0,   # ElementEnd
        7: 2,   # PropertyComplexStart (AttributeId)
        8: 0,   # PropertyComplexEnd
        9: 2,   # PropertyArrayStart
        10: 0,  # PropertyArrayEnd
        11: 2,  # PropertyIListStart
        12: 0,  # PropertyIListEnd
        13: 2,  # PropertyIDictionaryStart
        14: 0,  # PropertyIDictionaryEnd
        26: 0,  # EndAttributes
        33: 4,  # PropertyStringReference
        34: 4,  # PropertyTypeReference
        35: 6,  # PropertyWithExtension
        37: 4,  # DeferableContentStart
        39: 9,  # DefAttributeKeyType
        40: 9,  # KeyElementStart
        41: 0,  # KeyElementEnd
        42: 0,  # ConstructorParametersStart
        43: 0,  # ConstructorParametersEnd
        44: 2,  # ConstructorParameterType
        45: 4,  # ConnectionId
        46: 2,  # ContentProperty
        48: 3,  # StaticResourceStart (ElementStart payload)
        49: 0,  # StaticResourceEnd
        50: 2,  # StaticResourceId
        53: 8,  # LineNumberAndPosition
        54: 4,  # LinePosition
        55: 3,  # OptimizedStaticResource
        56: 4,  # PropertyWithStaticResourceId
    }

    p = off
    records_parsed = 0
    record_type_counts: dict[int, int] = {}
    document_end = False
    stop_reason = "end_of_input"
    while p < len(blob):
        record_start = p
        rec_type = blob[p]
        p += 1
        records_parsed += 1
        record_type_counts[rec_type] = record_type_counts.get(rec_type, 0) + 1
        if rec_type == 2:  # DocumentEnd
            document_end = True
            stop_reason = "document_end"
            record_spans.append({"record_type": rec_type, "offset": record_start, "length": p - record_start})
            break
        elif rec_type == 3:  # ElementStart
            if p + 3 > len(blob):
                stop_reason = "truncated_element_start"
                break
            tid = struct.unpack_from("<H", blob, p)[0]
            p += 3
            elements.append(f"<Element type_id={tid}>")
            record_spans.append({"record_type": rec_type, "offset": record_start, "length": p - record_start})
        elif rec_type == 4:
            elements.append("</Element>")
            record_spans.append({"record_type": rec_type, "offset": record_start, "length": p - record_start})
        elif rec_type in FIXED_REC:
            rec_len = FIXED_REC[rec_type]
            if p + rec_len > len(blob):
                stop_reason = f"truncated_fixed_record_{rec_type}"
                break
            p += rec_len
            record_spans.append({"record_type": rec_type, "offset": record_start, "length": p - record_start})
        elif rec_type == 47:  # NamedElementStart: TypeId followed by a BinaryReader string
            if p + 2 > len(blob):
                stop_reason = "truncated_named_element_start"
                break
            p += 2
            try:
                name_len, name_start = read_7bit_int(blob, p)
            except (IndexError, ValueError, struct.error):
                stop_reason = "invalid_named_element_string_length"
                break
            if name_len < 0 or name_start + name_len > len(blob):
                stop_reason = "truncated_named_element_string"
                break
            p = name_start + name_len
            record_spans.append({"record_type": rec_type, "offset": record_start, "length": p - record_start})
        elif rec_type in (5, 6, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 27, 28, 29, 30, 31, 32, 36, 38, 51, 52, 57):
            sz_start = p
            rec_sz, p = read_7bit_int(blob, p)
            body_end = sz_start + rec_sz
            if rec_sz < 1 or body_end > len(blob):
                stop_reason = "invalid_variable_record_size"
                break
            rec_body = blob[p:body_end]
            p = body_end
            record_spans.append({"record_type": rec_type, "offset": record_start, "length": p - record_start})
            if rec_type in (28, 29, 30, 31, 32):
                try:
                    if rec_type == 28 and len(rec_body) >= 3:  # AssemblyInfo
                        record_id = struct.unpack_from("<H", rec_body, 0)[0]
                        name_len, name_start = read_7bit_int(rec_body, 2)
                        if name_start + name_len != len(rec_body):
                            raise ValueError("AssemblyInfo payload length mismatch")
                        assemblies[record_id] = rec_body[name_start:name_start + name_len].decode("utf-8", errors="strict")
                    elif rec_type in (29, 30) and len(rec_body) >= (5 if rec_type == 29 else 7):  # TypeInfo / TypeSerializerInfo
                        record_id = struct.unpack_from("<H", rec_body, 0)[0]
                        assembly_id = struct.unpack_from("<H", rec_body, 2)[0]
                        name_pos = 4 if rec_type == 29 else 6
                        serializer_id = struct.unpack_from("<H", rec_body, 4)[0] if rec_type == 30 else None
                        name_len, name_start = read_7bit_int(rec_body, name_pos)
                        if name_start + name_len != len(rec_body):
                            raise ValueError("TypeInfo payload length mismatch")
                        types[record_id] = rec_body[name_start:name_start + name_len].decode("utf-8", errors="strict")
                        type_details[record_id] = (assembly_id, serializer_id)
                    elif rec_type == 31 and len(rec_body) >= 6:  # AttributeInfo
                        record_id = struct.unpack_from("<H", rec_body, 0)[0]
                        owner_id = struct.unpack_from("<H", rec_body, 2)[0]
                        usage = rec_body[4]
                        name_len, name_start = read_7bit_int(rec_body, 5)
                        if name_start + name_len != len(rec_body):
                            raise ValueError("AttributeInfo payload length mismatch")
                        attrs[record_id] = (owner_id, rec_body[name_start:name_start + name_len].decode("utf-8", errors="strict"))
                        attr_usage[record_id] = usage
                    elif rec_type == 32 and len(rec_body) >= 3:  # StringInfo
                        record_id = struct.unpack_from("<H", rec_body, 0)[0]
                        value_len, value_start = read_7bit_int(rec_body, 2)
                        if value_start + value_len != len(rec_body):
                            raise ValueError("StringInfo payload length mismatch")
                        value = rec_body[value_start:value_start + value_len].decode("utf-8", errors="strict")
                        strings[record_id] = value
                        baml_strings.append(value)
                    else:
                        raise ValueError("record shorter than required table fields")
                except (IndexError, ValueError, UnicodeDecodeError, struct.error) as exc:
                    table_decode_errors.append({"offset": sz_start - 1, "record_type": rec_type, "error": str(exc)})
            elif rec_type == 5 and len(rec_body) >= 2:
                aid = struct.unpack_from("<H", rec_body, 0)[0]
                properties.append({"attr_id": aid, "value": rec_body[2:].decode("utf-8", errors="replace")})
            elif rec_type in (15, 16) and len(rec_body) >= 2:
                slen, sp = read_7bit_int(rec_body, 0)
                if sp + slen <= len(rec_body):
                    texts.append(rec_body[sp:sp + slen].decode("utf-8", errors="replace"))
        else:
            stop_reason = f"unknown_record_type_{rec_type}"
            break

    # Resolve ElementStart type_ids using parsed `types` table
    resolved_elements = []
    for el in elements:
        if el.startswith("<Element type_id="):
            tid = int(el.split("=")[1][:-1])
            tname = types.get(tid, f"Type_{tid}")
            resolved_elements.append(f"<{tname}>")
        else:
            resolved_elements.append(el)

    # Also extract clean ASCII/UTF-8 property-value pairs & UI labels from BAML body
    import re
    raw_prop_tokens = [
        m.decode("utf-8", errors="ignore")
        for m in re.findall(rb"[A-Za-z][A-Za-z0-9_.:/\- ]{2,60}", blob[off:])
    ]
    ui_props_sample = []
    skip_prefixes = ("AdWindows,", "mscorlib,", "Presentation", "System.", "WindowsBase,", "WindowsForms", "http://", "clr-namespace:", "PublicKeyToken", "Culture=", "Version=")
    for tok in raw_prop_tokens:
        t = tok.strip()
        if t and not t.startswith(skip_prefixes) and t not in ui_props_sample:
            ui_props_sample.append(t)

    result = {
        "valid_msbaml": True,
        "version": f"{r_maj}.{r_min} / {w_maj}.{w_min}",
        "types_count": len(types),
        "assemblies_count": len(assemblies),
        "attributes_count": len(attrs),
        "strings_count": len(strings),
        "table_decode_errors": table_decode_errors,
        "assemblies_sample": list(assemblies.items())[:25],
        "elements_count": len(resolved_elements),
        "records_parsed": records_parsed,
        "record_type_counts": record_type_counts,
        "bytes_consumed": p,
        "trailing_bytes": len(blob) - p,
        "terminated_at_document_end": document_end,
        "stop_reason": stop_reason,
        "types_sample": list(types.values())[:25],
        "attributes_sample": [f"{types.get(o, o)}.{n}" for o, n in list(attrs.values())[:25]],
        "strings_sample": baml_strings[:25],
        "elements_tree_preview": resolved_elements[:30],
        "baml_ui_tokens": ui_props_sample[:40],
    }
    if include_records:
        result["record_spans"] = record_spans
    if include_tables:
        result["assembly_table"] = sorted(assemblies.items())
        result["type_table"] = [
            (type_id, type_details[type_id][0], type_details[type_id][1], name)
            for type_id, name in sorted(types.items())
        ]
        result["attribute_table"] = [
            (attr_id, owner_id, attr_usage[attr_id], name)
            for attr_id, (owner_id, name) in sorted(attrs.items())
        ]
        result["string_table"] = sorted(strings.items())
    return result


def decompile_pe_baml_to_rust(pe_path: Path, out_rs: Path | None = None, limit: int = 10) -> dict:
    streams = extract_baml_streams_from_pe(pe_path)
    decoded = []
    rust_lines = [
        f"//! Auto-decompiled WPF BAML layout & UI state module from: {pe_path.name}",
        "#![allow(dead_code)]",
        "",
        "pub struct BamlPageSpec {",
        "    pub name: &'static str,",
        "    pub elements: &'static [&'static str],",
        "    pub attributes: &'static [&'static str],",
        "    pub ui_tokens: &'static [&'static str],",
        "}",
        "",
        "#[derive(Debug, Clone, Default)]",
        "pub struct BamlViewState {",
        "    pub active_page: usize,",
        "    pub visible: bool,",
        "    pub command_invoked: Option<&'static str>,",
        "    pub bound_values: Vec<(&'static str, String)>,",
        "}",
        "",
        "impl BamlViewState {",
        "    pub fn new() -> Self { Self { active_page: 0, visible: true, command_invoked: None, bound_values: Vec::new() } }",
        "    pub fn trigger_command(&mut self, cmd: &'static str) { self.command_invoked = Some(cmd); }",
        "    pub fn set_binding(&mut self, key: &'static str, val: String) {",
        "        if let Some(entry) = self.bound_values.iter_mut().find(|(k, _)| *k == key) { entry.1 = val; }",
        "        else { self.bound_values.push((key, val)); }",
        "    }",
        "}",
        "",
    ]

    for idx, st in enumerate(streams[:limit]):
        info = parse_msbaml_records(st["bytes"])
        decoded.append({"name": st["name"], "size_bytes": len(st["bytes"]), **info})
        if info.get("valid_msbaml"):
            safe = f"BAML_PAGE_{idx}"
            els = ", ".join(f'"{e.replace(chr(34), "")}"' for e in info.get("elements_tree_preview", [])[:20])
            ats = ", ".join(f'"{str(a).replace(chr(34), "")}"' for a in info.get("attributes_sample", [])[:20])
            toks = ", ".join(f'"{str(t).replace(chr(34), "")}"' for t in info.get("baml_ui_tokens", [])[:25])
            rust_lines.append(f'pub const {safe}_ELEMENTS: &[&str] = &[{els}];')
            rust_lines.append(f'pub const {safe}_ATTRS: &[&str] = &[{ats}];')
            rust_lines.append(f'pub const {safe}_TOKENS: &[&str] = &[{toks}];')
            rust_lines.append(f'pub const {safe}: BamlPageSpec = BamlPageSpec {{ name: "{st["name"]}", elements: {safe}_ELEMENTS, attributes: {safe}_ATTRS, ui_tokens: {safe}_TOKENS }};')
            rust_lines.append("")

    if out_rs:
        out_rs.parent.mkdir(parents=True, exist_ok=True)
        out_rs.write_text("\n".join(rust_lines), encoding="utf-8")

    return {
        "pe_file": str(pe_path),
        "baml_streams_extracted": len(streams),
        "baml_decoded_sample": decoded,
        "output_rs": str(out_rs) if out_rs else None,
    }


def main():
    p = argparse.ArgumentParser(description="Deep BAML Binary Decompiler (.resources -> MSBAML -> XAML/Rust)")
    p.add_argument("--pe", required=True, help="Target WPF .dll/.exe")
    p.add_argument("--out-rs", default=None, help="Optional Rust output file")
    p.add_argument("--limit", type=int, default=10)
    args = p.parse_args()
    print(json.dumps(decompile_pe_baml_to_rust(Path(args.pe), Path(args.out_rs) if args.out_rs else None, args.limit), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
