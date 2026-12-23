#!/usr/bin/env python3
"""Preserve/index Adobe FontList, Type 1 INF, and observed opaque MMM assets."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MMM_SIGNATURE = bytes.fromhex("ff 00 75 00 00 00 00 00 00 00 11 00 76 00 00 00 e8 03 e8 03")


class AdobeFontAssetError(ValueError):
    pass


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def line_records(raw: bytes) -> list[tuple[int, bytes, bytes]]:
    rows, start = [], 0
    for match in re.finditer(rb"\r\n|\r|\n", raw):
        end = match.start()
        rows.append((start, raw[start:end], raw[start:match.end()]))
        start = match.end()
    if start < len(raw):
        rows.append((start, raw[start:], raw[start:]))
    return rows


def text_value(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def parse_font_list(raw: bytes) -> dict[str, Any]:
    lines = line_records(raw)
    if not lines or not lines[0][1].startswith(b"%!Adobe-FontList "):
        raise AdobeFontAssetError("Adobe FontList signature is absent")
    header = []
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for number, (offset, content, physical) in enumerate(lines, 1):
        stripped = content.strip(b" \t")
        if stripped == b"%BeginFont":
            if current is not None:
                raise AdobeFontAssetError(f"nested font entry at line {number}")
            current = {"index": len(entries), "start_line": number, "start_offset": offset, "fields": []}
            continue
        if stripped == b"%EndFont":
            if current is None:
                raise AdobeFontAssetError(f"font terminator without entry at line {number}")
            current["end_line"] = number
            current["end_offset"] = offset
            field_counts = Counter(item["key_ascii"] for item in current["fields"])
            current["duplicate_keys"] = sorted(key for key, count in field_counts.items() if key and count > 1)
            entries.append(current)
            current = None
            continue
        if current is None:
            if stripped:
                header.append({"line": number, "offset": offset, "raw_base64": b64(physical),
                               "text_utf8": text_value(content)})
            continue
        if not stripped or stripped.startswith(b"%"):
            current["fields"].append({"line": number, "offset": offset, "kind": "comment_or_blank",
                                      "raw_base64": b64(physical), "text_utf8": text_value(content)})
        else:
            key, separator, value = stripped.partition(b":")
            if not separator or not re.fullmatch(rb"[A-Za-z][A-Za-z0-9_]*", key):
                raise AdobeFontAssetError(f"unrecognized font-list field at line {number}")
            current["fields"].append({"line": number, "offset": offset, "kind": "key_value",
                                      "key_ascii": key.decode("ascii"), "value_raw_base64": b64(value),
                                      "value_utf8": text_value(value), "raw_line_base64": b64(physical)})
    if current is not None:
        raise AdobeFontAssetError("Adobe FontList has an unterminated font entry")
    if not entries:
        raise AdobeFontAssetError("Adobe FontList contains no font entries")
    types = Counter()
    for entry in entries:
        for field in entry["fields"]:
            if field.get("key_ascii") == "FontType" and field.get("value_utf8") is not None:
                types[field["value_utf8"].strip()] += 1
    return {"format": "adobe_font_list_entries", "line_count": len(lines), "header_records": header,
            "entry_count": len(entries), "font_type_counts": dict(sorted(types.items())), "entries": entries,
            "limitations": ["Retains ordered FontList key/value records and source offsets; paths and attributes are catalog metadata and are not dereferenced or applied to font runtime behavior."]}


def parse_inf(raw: bytes) -> dict[str, Any]:
    terminal_sub = raw.endswith(b"\x1a")
    body = raw[:-1] if terminal_sub else raw
    lines = line_records(body)
    if not lines:
        raise AdobeFontAssetError("INF file is empty")
    records = []
    for number, (offset, content, physical) in enumerate(lines, 1):
        stripped = content.strip(b" \t")
        if not stripped:
            records.append({"line": number, "offset": offset, "kind": "blank", "raw_line_base64": b64(physical)})
            continue
        match = re.fullmatch(rb"([A-Za-z][A-Za-z0-9_]*)[ \t]+(.*)", stripped)
        if not match:
            raise AdobeFontAssetError(f"INF key/value record is malformed at line {number}")
        key, value = match.groups()
        records.append({"line": number, "offset": offset, "kind": "key_value", "key_ascii": key.decode("ascii"),
                        "value_raw_base64": b64(value), "value_utf8": text_value(value),
                        "raw_line_base64": b64(physical)})
    keys = Counter(item["key_ascii"] for item in records if item["kind"] == "key_value")
    return {"format": "adobe_type1_inf_records", "line_count": len(lines), "record_count": len(records),
            "duplicate_keys": sorted(key for key, count in keys.items() if count > 1),
            "terminal_sub_byte_present": terminal_sub, "records": records,
            "limitations": ["Preserves installer/font-info keys and values without inferring platform installation or font-runtime behavior."]}


def parse_mmm(raw: bytes) -> dict[str, Any]:
    # The fixed fields below are limited to the offsets read by CoolType's
    # statically observed .MMM loader. No semantics are assigned to the rest.
    offsets = []
    cursor = 0
    while True:
        found = raw.find(MMM_SIGNATURE, cursor)
        if found < 0:
            break
        offsets.append(found)
        cursor = found + 1
    if not offsets:
        raise AdobeFontAssetError("observed Adobe MMM signature was not found")
    if len(raw) < 352:
        raise AdobeFontAssetError("MMM file is too short for the statically referenced table fields")
    record_count = int.from_bytes(raw[200:202], "little")
    record_start = int.from_bytes(raw[348:352], "little")
    record_width = 0x20
    records_end = record_start + record_count * record_width
    if record_start > len(raw) or records_end > len(raw):
        raise AdobeFontAssetError("reader-observed record table exceeds source bounds")
    records = []
    for index in range(record_count):
        offset = record_start + index * record_width
        record = raw[offset:offset + record_width]
        nul = record.find(b"\0")
        text_bytes = record[:nul] if nul >= 0 else record
        try:
            text_ascii = text_bytes.decode("ascii", errors="strict")
        except UnicodeDecodeError:
            text_ascii = None
        records.append({"index": index, "offset": offset, "size_bytes": record_width,
                        "raw_base64": b64(record), "raw_hex": record.hex(),
                        "nul_terminator_offset_in_record": nul if nul >= 0 else None,
                        "prefix_ascii_before_first_nul": text_ascii})
    strings = [{"offset": match.start(), "value_ascii": match.group().decode("ascii")}
               for match in re.finditer(rb"[\x20-\x7e]{4,}", raw)]
    opaque_prefix = raw[:record_start]
    entry_value = int.from_bytes(raw[0:2], "little")
    entry_minimum = 0x107
    return {"format": "adobe_mmm_candidate_table_index", "observed_signature_offsets": offsets,
            "static_reader_path": {"initial_gate_field": {"offset": 0, "width_bytes": 2,
                                                           "byte_order": "little", "value": entry_value,
                                                           "minimum_to_continue": entry_minimum,
                                                           "passes_for_source_bytes": entry_value >= entry_minimum},
                                   "post_gate_candidate_table_fields": {
                                       "record_count_field": {"offset": 200, "width_bytes": 2,
                                                              "byte_order": "little", "value": record_count},
                                       "record_data_offset_field": {"offset": 348, "width_bytes": 4,
                                                                     "byte_order": "little", "value": record_start},
                                       "record_width_bytes": record_width,
                                       "record_table_end_offset": records_end,
                                       "candidate_table_fits_source": True}},
            "post_gate_candidate_records": records,
            "opaque_prefix": {"offset": 0, "size_bytes": len(opaque_prefix),
                              "sha256": sha256(opaque_prefix)},
            "opaque_suffix": {"offset": records_end, "size_bytes": len(raw) - records_end,
                              "sha256": sha256(raw[records_end:])},
            "printable_ascii_spans": strings,
            "limitations": ["Offsets and record width come from code after the DL210CoolType reader's initial gate; candidate fields do not prove that a particular source passes the gate or is accepted by the reader.",
                            "Record bytes are preserved verbatim. ASCII text is descriptive only; axis names, units, master semantics, metrics, kerning, and numeric conversion behavior are not inferred.",
                            "The reader's expected value count and scaling constant are not resolved by this parser; source records are not converted to numeric design coordinates."]}


def parse(path: Path, raw: bytes) -> dict[str, Any]:
    ext = path.suffix.lower()
    if ext == ".lst":
        body = parse_font_list(raw)
    elif ext == ".inf":
        body = parse_inf(raw)
    elif ext == ".mmm":
        body = parse_mmm(raw)
    else:
        raise AdobeFontAssetError(f"unsupported extension {ext!r}")
    return {"schema": "adobe-font-asset-catalog-v1", "source_size_bytes": len(raw),
            "source_sha256": sha256(raw), **body}


def write_new(path: Path, raw: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir, manifest_path = out_dir.resolve(), manifest_path.resolve()
    if not source.is_dir():
        raise AdobeFontAssetError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise AdobeFontAssetError("--out-dir and --manifest must be new paths")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise AdobeFontAssetError("output paths must be outside the source tree")
    extensions = {".lst", ".inf", ".mmm"}
    candidates = sorted((p for p in source.rglob("*") if p.is_file() and p.suffix.lower() in extensions),
                        key=lambda p: p.relative_to(source).as_posix().casefold())
    if not candidates:
        raise AdobeFontAssetError("no .lst/.inf/.mmm files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files, errors = [], []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = parse(path, raw)
            index["source_relative_path"] = relative.as_posix()
            index_raw = (json.dumps(index, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
            base = out_dir / relative
            source_out, index_out = base.with_suffix(base.suffix + ".source"), base.with_suffix(base.suffix + ".records.json")
            write_new(source_out, raw)
            write_new(index_out, index_raw)
            if source_out.read_bytes() != raw:
                raise AdobeFontAssetError("byte-exact source-copy readback mismatch")
            if json.loads(index_out.read_text(encoding="utf-8")) != index:
                raise AdobeFontAssetError("JSON index readback mismatch")
            counts = {key: index[key] for key in ("entry_count", "record_count") if key in index}
            files.append({"source_relative_path": relative.as_posix(), "source_size_bytes": len(raw),
                          "source_sha256": sha256(raw), "format": index["format"], "format_counts": counts,
                          "index_sha256": sha256(index_raw),
                          "outputs": [{"path": str(source_out), "kind": "byte_exact_source_copy", "sha256": sha256(raw)},
                                      {"path": str(index_out), "kind": "catalog_or_opaque_index", "sha256": sha256(index_raw)}]})
        except Exception as exc:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(exc).__name__}: {exc}"})
    manifest = {"schema": "adobe-font-asset-extraction-manifest-v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_root": str(source), "output_root": str(out_dir), "candidate_count": len(candidates),
                "parsed_count": len(files), "output_file_count": len(files) * 2,
                "format_counts": dict(sorted(Counter(item["format"] for item in files).items())),
                "error_count": len(errors), "errors": errors, "files": files}
    manifest_raw = (json.dumps(manifest, ensure_ascii=True, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_raw)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise AdobeFontAssetError("manifest readback mismatch")
    return manifest


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", required=True, type=Path)
    cli.add_argument("--out-dir", required=True, type=Path)
    cli.add_argument("--manifest", required=True, type=Path)
    args = cli.parse_args()
    manifest = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: manifest[key] for key in ("candidate_count", "parsed_count", "output_file_count", "format_counts", "error_count")}))
    return 0 if not manifest["error_count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
