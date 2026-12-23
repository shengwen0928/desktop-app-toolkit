#!/usr/bin/env python3
"""Preserve the verified header and opaque LM4 payload of real morphology DCT files.

This is a bounded structural extractor, not an LM4 semantic decoder. It scans
real .dct files, accepts only the observed Morphology header + LM4 marker layout,
and preserves every source byte with hashes and exact reconstruction accounting.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

HEADER_SIZE = 84
MARKER = b"LM4"
LIBSPEL_HEADER_SIZE = 0x100
LIBSPEL_METADATA_SIZE = 0x80
LIBSPEL_STREAMS_OFFSET = LIBSPEL_HEADER_SIZE + LIBSPEL_METADATA_SIZE
LIBSPEL_PAGE_BYTES = 0x2000
LIBSPEL_PAGE_ENTRIES = LIBSPEL_PAGE_BYTES // 4


def inspect_libspel_reader_header(data: bytes) -> dict[str, object]:
    """Decode only fields checked by libspel.dll's actual LM4 reader."""
    if len(data) < LIBSPEL_HEADER_SIZE:
        raise ValueError("file is shorter than libspel's 256-byte fixed header")
    if data[0x54:0x56] != b"LM":
        raise ValueError("libspel reader signature at offset 84 is not LM")
    flags = int.from_bytes(data[0x56:0x58], "little")
    signature_value = int.from_bytes(data[0x58:0x5C], "little")
    checksum_a = sum(byte * (3 if index % 2 == 0 else 5) for index, byte in enumerate(data[:100])) & 0xFF
    checksum_b = (((signature_value + 7) * flags) & 0xFFFFFFFF) % 0x71
    if data[0x74] != checksum_a:
        raise ValueError("libspel reader checksum at offset 116 does not match")
    if data[0x75] != checksum_b:
        raise ValueError("libspel reader checksum at offset 117 does not match")
    expected_flag_byte = 0x34
    expected_signature_value = 0x3FD
    if flags & 0x100 and (flags & 0xFF) != expected_flag_byte:
        raise ValueError("libspel reader flag constraint at offset 86 does not match")
    if flags & 0x200 and (signature_value & 0xFFFF) != expected_signature_value:
        raise ValueError("libspel reader signature-value constraint at offset 88 does not match")
    if flags & 0x400 and (signature_value & expected_signature_value) == 0:
        raise ValueError("libspel reader masked-value constraint at offset 88 does not match")
    if flags & 0x800 and (signature_value & expected_signature_value & 0xFF0000) == 0:
        raise ValueError("libspel reader high-byte constraint at offset 88 does not match")
    return {
        "fixed_header_size": LIBSPEL_HEADER_SIZE,
        "signature_offset": 0x54,
        "signature_raw_hex": data[0x54:0x57].hex(),
        "signature_ascii": data[0x54:0x57].decode("ascii"),
        "flag_field_offset": 0x56,
        "flag_field_u16le": flags,
        "signature_value_offset": 0x58,
        "signature_value_u32le": signature_value,
        "checksum_a_offset": 0x74,
        "checksum_a_stored": data[0x74],
        "checksum_a_calculated": checksum_a,
        "checksum_b_offset": 0x75,
        "checksum_b_stored": data[0x75],
        "checksum_b_calculated": checksum_b,
        "reader_header_sha256": sha256(data[:LIBSPEL_HEADER_SIZE]),
        "validation": "MATCHES_STATIC_LIBSPEL_READER_CHECKS",
        "other_fixed_header_fields": "OPAQUE_NOT_INTERPRETED",
    }


def inspect_libspel_metadata_block(data: bytes) -> dict[str, object]:
    """Preserve the following 128-byte block read by the real dictionary loader."""
    start, end = LIBSPEL_HEADER_SIZE, LIBSPEL_HEADER_SIZE + 0x80
    if len(data) < end:
        raise ValueError("file is shorter than libspel's following 128-byte metadata block")
    block = data[start:end]
    return {
        "offset": start,
        "size": len(block),
        "raw_hex": block.hex(),
        "sha256": sha256(block),
        "u16le_words": [int.from_bytes(block[index:index + 2], "little") for index in range(0, len(block), 2)],
        "field_semantics": "OPAQUE_POSITIONAL_VALUES; reader uses multiple entries as counts and indexes",
    }


def decode_reader_regions(data: bytes) -> dict[str, object]:
    """Partition the actual reader streams and its paged u32 table by file offsets."""
    word = lambda offset: int.from_bytes(data[offset:offset + 2], "little")
    dword = lambda offset: int.from_bytes(data[offset:offset + 4], "little")
    streams = [
        {"index": 1, "element_width_bytes": 1, "count_offsets": [0x102, 0x104, 0x106, 0x108], "multiplier_offsets": []},
        {"index": 2, "element_width_bytes": 2, "count_offsets": [0x100, 0x10A, 0x10C, 0x112, 0x114], "multiplier_offsets": [0x110]},
        {"index": 3, "element_width_bytes": 2, "count_offsets": [0x114], "multiplier_offsets": []},
        {"index": 4, "element_width_bytes": 4, "count_offsets": [0x116], "multiplier_offsets": []},
        {"index": 5, "element_width_bytes": 4, "count_offsets": [0x10A, 0x10E], "multiplier_offsets": []},
        {"index": 6, "element_width_bytes": 1, "count_offsets": [0x118, 0x11A], "multiplier_offsets": []},
        {"index": 7, "element_width_bytes": 4, "count_offsets": [0x8C, 0x8E], "multiplier_offsets": []},
    ]
    cursor = LIBSPEL_STREAMS_OFFSET
    for stream in streams:
        terms = sum(word(offset) for offset in stream["count_offsets"])
        multipliers = sum(word(offset) for offset in stream["multiplier_offsets"])
        count = terms + multipliers * 2
        size = count * stream["element_width_bytes"]
        stream.update({"count": count, "byte_offset": cursor, "byte_length": size})
        cursor += size
    data_offset = dword(0x90)
    data_count = dword(0x94)
    if cursor != data_offset:
        raise ValueError(f"reader stream boundary {cursor} does not match u32 data offset {data_offset}")
    data_length = data_count * 4
    if data_offset + data_length != len(data):
        raise ValueError("reader u32 table does not end exactly at source EOF")
    pages = []
    page_count = (data_count + LIBSPEL_PAGE_ENTRIES - 1) // LIBSPEL_PAGE_ENTRIES
    for page_index in range(page_count):
        first_entry = page_index * LIBSPEL_PAGE_ENTRIES
        entry_count = min(LIBSPEL_PAGE_ENTRIES, data_count - first_entry)
        offset = data_offset + first_entry * 4
        pages.append({"page_index": page_index, "first_entry": first_entry, "entry_count": entry_count,
                      "byte_offset": offset, "byte_length": entry_count * 4})
    metadata = [word(LIBSPEL_HEADER_SIZE + offset) for offset in range(0, LIBSPEL_METADATA_SIZE, 2)]

    def typed_slices(stream_index: int, parts: list[tuple[str, int, int]]) -> list[dict[str, object]]:
        stream = streams[stream_index - 1]
        cursor = stream["byte_offset"]
        result = []
        for name, count, width in parts:
            length = count * width
            result.append({"reader_slot": name, "element_count": count, "element_width_bytes": width,
                           "byte_offset": cursor, "byte_length": length})
            cursor += length
        if cursor != stream["byte_offset"] + stream["byte_length"]:
            raise ValueError(f"reader allocation slices do not exactly partition stream {stream_index}")
        return result

    # The following slices mirror allocation and pointer arithmetic in
    # libspel.dll FUN_180006050. Slot names are local reader slots, not claims
    # about the morphology meaning of their contents.
    stream2_parts = [("allocation_prefix_before_slot_0x0b", metadata[0], 2),
                     ("slot_0x0b", metadata[5], 2), ("slot_0x0c", metadata[8], 2),
                     ("slot_0x0d", metadata[8], 2), ("slot_0x0e", metadata[9], 2),
                     ("slot_0x0f", metadata[6], 2), ("slot_0x10", metadata[10], 2)]
    stream2_slices = typed_slices(2, stream2_parts)
    stream5_slices = typed_slices(5, [("slot_0x13", metadata[5], 4), ("slot_0x14", metadata[7], 4)])
    stream6_slices = typed_slices(6, [("slot_0x15_prefix", metadata[12], 1), ("slot_0x16", metadata[13], 1)])
    header_words = [int.from_bytes(data[offset:offset + 2], "little") for offset in (0x8C, 0x8E)]
    stream7_slices = typed_slices(7, [("reader_first_dword_table", header_words[0], 4),
                                       ("reader_second_dword_table", header_words[1], 4)])
    stream1 = streams[0]
    byte_table_pointer_offsets = {"slot_0x06_base": 0, "slot_0x07": metadata[3],
                                  "slot_0x08": metadata[2], "slot_0x09": metadata[2] + metadata[1]}
    if any(offset > stream1["byte_length"] for offset in byte_table_pointer_offsets.values()):
        raise ValueError("reader byte-table pointer exceeds its allocated stream")
    reader_views = {
        "evidence": "libspel.dll FUN_180006050 allocation/pointer arithmetic; slot labels retain native offsets only",
        "stream_1_byte_table_pointer_offsets": byte_table_pointer_offsets,
        "stream_2_u16_tables": stream2_slices,
        "stream_3_optional_u16_table": {"reader_slot": "slot_0x11", "element_count": metadata[10], "element_width_bytes": 2,
                                         "byte_offset": streams[2]["byte_offset"], "byte_length": streams[2]["byte_length"]},
        "stream_4_optional_u32_table": {"reader_slot": "slot_0x12", "element_count": metadata[11], "element_width_bytes": 4,
                                         "byte_offset": streams[3]["byte_offset"], "byte_length": streams[3]["byte_length"]},
        "stream_5_optional_u32_tables": stream5_slices,
        "stream_6_optional_byte_tables": stream6_slices,
        "stream_7_u32_tables": {"header_count_words_offsets": [0x8C, 0x8E], "header_count_words": header_words,
                                 "tables": stream7_slices},
        "optional_streams_loaded_when_reader_mode_flag_0x02_is_set": [3, 4, 5, 6],
        "observed_accessors": {"u16_slots_0x0b_to_0x0e": ["FUN_180003e10", "FUN_180004080"],
                               "u16_slots_0x0f_and_0x10": ["FUN_180002b40"],
                               "optional_slots_0x11_to_0x16": ["FUN_180002b40"]},
    }
    return {
        "streams_offset": LIBSPEL_STREAMS_OFFSET,
        "streams_end_offset": cursor,
        "streams": streams,
        "paged_u32_table": {"byte_offset": data_offset, "entry_count": data_count, "element_width_bytes": 4,
                            "byte_length": data_length, "page_bytes": LIBSPEL_PAGE_BYTES,
                            "entries_per_page": LIBSPEL_PAGE_ENTRIES, "pages": pages},
        "reader_runtime_views": reader_views,
        "reconstruction": "FIXED_HEADER_PLUS_METADATA_PLUS_SEVEN_STREAMS_PLUS_PAGED_U32_TABLE_EXACT_TO_EOF",
    }


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_header(data: bytes) -> dict[str, object]:
    if len(data) <= HEADER_SIZE or not data.startswith(b"Morphology: "):
        raise ValueError("not a sufficiently long Morphology DCT")
    if data[HEADER_SIZE:HEADER_SIZE + 3] != MARKER:
        raise ValueError("LM4 marker not at observed byte offset 84")
    reader_header = inspect_libspel_reader_header(data)
    reader_metadata_block = inspect_libspel_metadata_block(data)
    first_end = data.find(b"\n", 0, 64)
    if first_end < 0 or any(byte < 0x20 or byte > 0x7e for byte in data[:first_end] if byte != 0x0d):
        raise ValueError("unsupported or non-printable morphology label line")
    second_start = first_end + 1
    second_end = data.find(b"\x00", second_start, 64)
    if second_end < 0:
        raise ValueError("author line is not NUL terminated inside the observed header")
    author_line = data[second_start:second_end]
    if not re.fullmatch(rb"\(c\) 20[0-9]{2} [ -~]+", author_line):
        raise ValueError("author line does not match observed copyright header")
    if any(data[second_end:64]):
        raise ValueError("unexpected nonzero bytes in observed header padding")
    locale = data[80:82]
    if not re.fullmatch(rb"[a-z]{2}", locale) or data[82:84] != b"\x00\x00":
        raise ValueError("unsupported locale/reserved-byte header shape")
    return {
        "header_size": HEADER_SIZE,
        "label_line_raw_hex": data[:first_end + 1].hex(),
        "author_line_raw_hex": author_line.hex(),
        "zero_padding_range": [second_end, 64],
        "opaque_u16le_words_8": [int.from_bytes(data[i:i + 2], "little") for i in range(64, 80, 2)],
        "opaque_u16le_bytes_hex": data[64:80].hex(),
        "locale_code_raw_ascii": locale.decode("ascii"),
        "reserved_bytes_hex": data[82:84].hex(),
        "payload_marker_offset": HEADER_SIZE,
        "payload_marker_ascii": MARKER.decode("ascii"),
        "libspel_reader_header": reader_header,
        "libspel_metadata_block": reader_metadata_block,
        "preserved_payload_includes_reader_header": True,
        "payload_length_bytes": len(data) - HEADER_SIZE,
        "payload_sha256": sha256(data[HEADER_SIZE:]),
        "payload_semantics": "OPAQUE_NOT_DECODED",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-dir", required=True, type=Path, help="Real application source directory to scan recursively")
    ap.add_argument("--out-dir", required=True, type=Path, help="New output directory; existing paths are never overwritten")
    ap.add_argument("--manifest", required=True, type=Path, help="New manifest JSON outside the output directory")
    ap.add_argument("--coverage", type=Path,
                    help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    ap.add_argument("--run-manifest", type=Path,
                    help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = ap.parse_args()
    source = args.source_dir.resolve(strict=True)
    out = args.out_dir.resolve()
    manifest_path = args.manifest.resolve()
    run_manifest_path = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if not source.is_dir():
        ap.error("--source-dir must be a directory")
    if out.exists() or manifest_path.exists() or (run_manifest_path is not None and run_manifest_path.exists()):
        ap.error("output directory and manifest must not already exist")
    if (manifest_path.is_relative_to(source) or out.is_relative_to(source)
            or (run_manifest_path is not None and run_manifest_path.is_relative_to(source))):
        ap.error("outputs must be outside the scanned source tree")
    if (run_manifest_path is not None
            and (run_manifest_path == manifest_path or run_manifest_path.is_relative_to(out))):
        ap.error("--run-manifest must be separate from --manifest and outside --out-dir")
    files = sorted((p for p in source.rglob("*.dct") if p.is_file()), key=lambda p: p.relative_to(source).as_posix().casefold())
    inventory: dict[str, dict] = {}
    if run_manifest_path is not None:
        if args.coverage is None:
            ap.error("--coverage is required with --run-manifest")
        coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1":
            ap.error("--coverage must use extraction-route-coverage-v1")
        if Path(coverage["source_root"]).resolve(strict=True) != source:
            ap.error("--source-dir must match coverage report source_root")
        inventory = {str(row["relative_path"]).casefold(): row for row in coverage.get("files", [])
                     if str(row.get("extension", "")).casefold() == ".dct"
                     and "lm4-morphology-header-preserver" in row.get("available_routes", [])}
        if not inventory:
            ap.error("coverage contains no LM4 morphology DCT sources")
        files = [path for path in files if path.relative_to(source).as_posix().casefold() in inventory]
        if {path.relative_to(source).as_posix().casefold() for path in files} != set(inventory):
            raise ValueError("LM4 DCT paths differ from coverage inventory")
        for path in files:
            row = inventory[path.relative_to(source).as_posix().casefold()]
            data = path.read_bytes()
            if len(data) != row["size_bytes"] or sha256(data).casefold() != str(row["source_sha256"]).casefold():
                raise ValueError(f"source changed since coverage inventory: {row['relative_path']}")
    records = []
    out.mkdir(parents=True)
    accepted = 0
    for path in files:
        relative = path.relative_to(source).as_posix()
        data = path.read_bytes()
        record: dict[str, object] = {"source_relative_path": relative, "source_size_bytes": len(data), "source_sha256": sha256(data)}
        try:
            header = parse_header(data)
        except ValueError as exc:
            record.update({"classification": "NOT_THIS_LM4_MORPHOLOGY_LAYOUT", "reason": str(exc)})
            records.append(record)
            continue
        accepted += 1
        safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(relative).name)[:48]
        stem = f"{safe_stem}_{hashlib.sha256(relative.encode('utf-8')).hexdigest()[:12]}"
        prefix = f"files/{stem}"
        header_bytes, payload = data[:HEADER_SIZE], data[HEADER_SIZE:]
        regions = decode_reader_regions(data)
        reader_outputs: dict[str, object] = {"streams": [], "paged_u32_pages": []}
        outputs: dict[str, str] = {}
        blobs: list[tuple[str, bytes]] = [("source.bin", data), ("header.bin", header_bytes), ("payload.bin", payload),
                                          ("reader_fixed_header.bin", data[:LIBSPEL_HEADER_SIZE]),
                                          ("reader_metadata.bin", data[LIBSPEL_HEADER_SIZE:LIBSPEL_STREAMS_OFFSET])]
        for stream in regions["streams"]:
            offset, length = stream["byte_offset"], stream["byte_length"]
            name = f"reader_stream_{stream['index']:02}.bin"
            blob = data[offset:offset + length]
            blobs.append((name, blob))
            reader_outputs["streams"].append({**stream, "output": f"{prefix}.{name}", "sha256": sha256(blob)})
        table = regions["paged_u32_table"]
        for page in table["pages"]:
            offset, length = page["byte_offset"], page["byte_length"]
            name = f"reader_table_page_{page['page_index']:04}.bin"
            blob = data[offset:offset + length]
            blobs.append((name, blob))
            reader_outputs["paged_u32_pages"].append({**page, "output": f"{prefix}.{name}", "sha256": sha256(blob)})
        for suffix, blob in blobs:
            target = out / f"{prefix}.{suffix}"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
            if suffix in {"source.bin", "header.bin", "payload.bin", "reader_fixed_header.bin", "reader_metadata.bin"}:
                outputs[suffix.removesuffix(".bin")] = f"{prefix}.{suffix}"
        table_bytes = data[table["byte_offset"]:table["byte_offset"] + table["byte_length"]]
        table_index_rel = f"{prefix}.reader_table_word_fields.tsv"
        table_index_path = out / table_index_rel
        with table_index_path.open("w", encoding="ascii", newline="\n") as stream:
            stream.write("entry_index\traw_u32_hex\tlow6_value\tsigned_negative_gate\tbits_6_25_index20\tbits_16_26_view11\n")
            for entry_index, (value,) in enumerate(struct.iter_unpack("<I", table_bytes)):
                stream.write(f"{entry_index}\t{value:08x}\t{value & 0x3f}\t{int(bool(value & 0x80000000))}\t{(value >> 6) & 0xfffff}\t{(value >> 16) & 0x7ff}\n")
        reader_outputs["paged_u32_word_fields"] = {
            "output": table_index_rel, "entry_count": table["entry_count"],
            "output_sha256": sha256(table_index_path.read_bytes()),
            "columns": ["entry_index", "raw_u32_hex", "low6_value", "signed_negative_gate", "bits_6_25_index20", "bits_16_26_view11"],
            "observed_accesses": {"low6_value": "FUN_180003c00 compares entry & 0x3f to the current symbol/list index",
                                  "signed_negative_gate": "FUN_180003c00 enters the edge-list loop only when the u32 interpreted as signed is negative",
                                  "bits_6_25_index20": "FUN_180003c00 uses (entry >> 6) & 0xfffff as a subsequent paged-table index",
                                  "bits_16_26_view11": "FUN_180003c00 emits (entry >> 16) & 0x7ff in the 16-byte candidate record"},
            "bit_views_overlap": True,
            "semantic_labels": "LIMITED_TO_OBSERVED_BIT_OPERATIONS; MORPHOLOGY_MEANING_UNRESOLVED",
        }
        if header_bytes + payload != data:
            raise RuntimeError(f"internal byte reconstruction failed for {relative}")
        reconstructed = data[:LIBSPEL_STREAMS_OFFSET] + b"".join(data[s["byte_offset"]:s["byte_offset"] + s["byte_length"]] for s in regions["streams"])
        reconstructed += b"".join(data[p["byte_offset"]:p["byte_offset"] + p["byte_length"]] for p in regions["paged_u32_table"]["pages"])
        if reconstructed != data:
            raise RuntimeError(f"reader region reconstruction failed for {relative}")
        record.update({"classification": "AUTOCAD_DCT_MORPHOLOGY_LM4", "header": header, "reader_regions": regions,
                       "reader_region_outputs": reader_outputs, "outputs": outputs,
                       "header_sha256": sha256(header_bytes), "reader_region_reconstruction": "EXACT_TO_EOF",
                       "source_reconstruction": "EXACT_BY_HEADER_PLUS_OPAQUE_PAYLOAD"})
        records.append(record)
    manifest = {"schema": "aiwcad.autocad-morphology-lm4-preservation.v6", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out), "candidate_dct_files": len(files), "recognized_layout_files": accepted,
                "unmatched_files_not_interpreted": len(files) - accepted, "records": records,
                "scope_limitations": ["The 256-byte libspel reader header is checked only for the signature, two checksums, and constraints observed in the real reader; all other fields remain opaque.", "Seven reader streams and the paged u32 table are split by statically recovered offsets/counts; selected u32 bit operations are indexed, but full morphology record semantics remain uninterpreted.", "The 16-byte pre-marker table values are preserved as opaque little-endian words with no semantic labels.", "Static reader/caller paths do not prove successful runtime loading or use, and the acspl26_dll shared-object resolver mapping remains unresolved."]}
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if run_manifest_path is not None:
        tool_path = Path(__file__).resolve(strict=True)
        route_records = []
        for record in records:
            relative = str(record["source_relative_path"])
            row = inventory[relative.casefold()]
            output_paths: set[str] = set()
            if record.get("classification") == "AUTOCAD_DCT_MORPHOLOGY_LM4":
                output_paths.update(str(value) for value in record.get("outputs", {}).values())
                reader = record.get("reader_region_outputs", {})
                output_paths.update(str(item["output"]) for item in reader.get("streams", []))
                output_paths.update(str(item["output"]) for item in reader.get("paged_u32_pages", []))
                word_fields = reader.get("paged_u32_word_fields", {})
                if word_fields.get("output"):
                    output_paths.add(str(word_fields["output"]))
            outputs = []
            for output_relative in sorted(output_paths):
                output_file = out.joinpath(*Path(output_relative).parts).resolve(strict=True)
                output_file.relative_to(out)
                output_bytes = output_file.read_bytes()
                outputs.append({"path": output_relative, "size_bytes": len(output_bytes),
                                "sha256": sha256(output_bytes)})
            complete = (record.get("classification") == "AUTOCAD_DCT_MORPHOLOGY_LM4"
                        and record.get("reader_region_reconstruction") == "EXACT_TO_EOF"
                        and bool(outputs))
            route_records.append({
                "source_relative_path": relative,
                "source_size_bytes": record["source_size_bytes"],
                "source_sha256": record["source_sha256"],
                "status": "complete" if complete else "failed",
                "scope": "Preserves verified LM4 header, opaque payload, statically observed reader regions and selected packed-u32 bit views. Full dictionary/morphology semantics, runtime loading, and AutoCAD behavior remain unverified.",
                "outputs": outputs,
            })
        completed = datetime.now(timezone.utc)
        route_manifest = {
            "schema": "toolkit-extraction-run-v1",
            "run_id": "autocad-lm4-dct-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
            "route_id": "lm4-morphology-header-preserver",
            "source_root": str(source),
            "output_root": str(out.resolve(strict=True)),
            "tools": [{"path": str(tool_path), "sha256": sha256(tool_path.read_bytes())}],
            "records": route_records,
            "completed_utc": completed.isoformat(),
        }
        run_manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest_path.open("xb") as stream:
            stream.write((json.dumps(route_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if json.loads(run_manifest_path.read_text(encoding="utf-8")) != route_manifest:
            raise ValueError("route run manifest readback mismatch")
    print(json.dumps({"candidate_dct_files": len(files), "recognized_layout_files": accepted, "unmatched_files_not_interpreted": len(files)-accepted,
                      "manifest": str(manifest_path)}, ensure_ascii=False, indent=2))
    if run_manifest_path is not None:
        print(json.dumps({"run_manifest": str(run_manifest_path)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
