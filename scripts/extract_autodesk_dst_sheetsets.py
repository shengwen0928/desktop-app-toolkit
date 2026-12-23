#!/usr/bin/env python3
"""Decode AutoCAD Sheet Set DST files and index their XML structure."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# The observed byte substitution is documented by the MIT-licensed dst-codec
# implementation at https://github.com/Bedz01/dst-codec (README and dstCodec.js).
# Keep the confirmed mapping explicit and reject unknown blocks/bytes.
PERMUTE = (13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2)
BLOCK_BASE = {
    0x0: 127, 0x1: 111, 0x2: 159, 0x3: 143, 0x4: 191,
    0x5: 175, 0x6: 223, 0x7: 207, 0x9: 239, 0xA: 31,
    0xC: 63, 0xD: 47, 0xE: 95, 0xF: 79,
}
WHITESPACE = {131: 10, 134: 9, 135: 10}
DOCTYPE_RE = re.compile(br"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class DstError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_dst(data: bytes) -> bytes:
    decoded = bytearray(len(data))
    for offset, value in enumerate(data):
        whitespace = WHITESPACE.get(value)
        if whitespace is not None:
            decoded[offset] = whitespace
            continue
        base = BLOCK_BASE.get(value >> 4)
        if base is None:
            raise DstError(f"unconfirmed cipher block 0x{value >> 4:X} at byte offset {offset}")
        decoded[offset] = base + PERMUTE[value & 0x0F]
    return bytes(decoded)


def local_tag(tag: Any) -> str:
    if isinstance(tag, str):
        return tag
    if tag is ET.Comment:
        return "#comment"
    if tag is ET.ProcessingInstruction:
        return "#processing-instruction"
    return str(tag)


def structure_index(xml_bytes: bytes) -> dict[str, Any]:
    if DOCTYPE_RE.search(xml_bytes):
        raise DstError("DOCTYPE/ENTITY declarations are outside the supported DST XML profile")
    try:
        text = xml_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise DstError(f"decoded payload is not strict UTF-8: {error}") from error
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
    try:
        root = ET.fromstring(xml_bytes, parser=parser)
    except ET.ParseError as error:
        raise DstError(f"decoded payload is not well-formed XML: {error}") from error
    if root.tag != "AcSmDatabase":
        raise DstError(f"unexpected XML root {root.tag!r}; expected 'AcSmDatabase'")

    nodes: list[dict[str, Any]] = []
    tag_counts: Counter[str] = Counter()
    stack: list[tuple[ET.Element, int | None]] = [(root, None)]
    sheet_nodes: list[dict[str, Any]] = []
    while stack:
        element, parent = stack.pop()
        index = len(nodes)
        tag = local_tag(element.tag)
        attrs = [{"name": name, "value": value} for name, value in element.attrib.items()]
        node = {
            "index": index,
            "parent_index": parent,
            "kind": "element" if isinstance(element.tag, str) else tag[1:],
            "tag": tag,
            "attributes": attrs,
            "text": element.text,
            "tail": element.tail,
            "children": [],
        }
        nodes.append(node)
        tag_counts[tag] += 1
        if tag == "AcSmSheet":
            sheet_nodes.append(node)
        children = list(element)
        for child in reversed(children):
            stack.append((child, index))

    for node in nodes:
        parent_index = node["parent_index"]
        if parent_index is not None:
            nodes[parent_index]["children"].append(node["index"])

    return {
        "schema": "autodesk-dst-xml-tree-v1",
        "xml_root": root.tag,
        "xml_declaration_present": text.lstrip().startswith("<?xml"),
        "element_node_count": sum(1 for n in nodes if n["kind"] == "element"),
        "comment_node_count": sum(1 for n in nodes if n["kind"] == "comment"),
        "processing_instruction_count": sum(1 for n in nodes if n["kind"] == "processing-instruction"),
        "sheet_node_count": len(sheet_nodes),
        "tag_counts": dict(sorted(tag_counts.items())),
        "nodes": nodes,
    }


def parse_source(path: Path, source_root: Path) -> tuple[dict[str, Any], bytes, bytes]:
    raw = path.read_bytes()
    decoded = decode_dst(raw)
    index = structure_index(decoded)
    return {
        "source_relative_path": path.relative_to(source_root).as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": sha256(raw),
        "decoded_xml_size_bytes": len(decoded),
        "decoded_xml_sha256": sha256(decoded),
        "cipher": "confirmed fixed byte substitution; strict UTF-8 XML",
        "structure": {key: value for key, value in index.items() if key != "nodes"},
        "node_index": index,
    }, raw, decoded


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise DstError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise DstError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents:
        raise DstError("--out-dir must be outside the source tree")
    if manifest_path == source or source in manifest_path.parents:
        raise DstError("--manifest must be outside the source tree")
    sources = sorted(
        (path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".dst"),
        key=lambda path: path.relative_to(source).as_posix().casefold(),
    )
    if not sources:
        raise DstError("no .dst files found under --source")
    out_dir.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for src in sources:
        relative = src.relative_to(source)
        try:
            record, raw, decoded = parse_source(src, source)
            out_base = out_dir / relative
            xml_path = out_base.with_suffix(out_base.suffix + ".xml")
            index_path = out_base.with_suffix(out_base.suffix + ".tree.json")
            index_bytes = (json.dumps(record["node_index"], ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(xml_path, decoded)
            write_new(index_path, index_bytes)
            xml_readback = xml_path.read_bytes()
            index_readback = json.loads(index_path.read_text(encoding="utf-8"))
            if xml_readback != decoded or sha256(xml_readback) != record["decoded_xml_sha256"]:
                raise DstError("decoded XML output readback mismatch")
            if index_readback != record["node_index"]:
                raise DstError("structured index output readback mismatch")
            record["outputs"] = [
                {"path": str(xml_path), "size_bytes": len(xml_readback), "sha256": sha256(xml_readback), "kind": "decoded_xml"},
                {"path": str(index_path), "size_bytes": len(index_bytes), "sha256": sha256(index_bytes), "kind": "xml_tree_index"},
            ]
            record.pop("node_index")
            records.append(record)
        except Exception as error:
            errors.append({"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"})

    manifest = {
        "schema": "autodesk-dst-extraction-manifest-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source),
        "output_root": str(out_dir),
        "source_count": len(sources),
        "decoded_count": len(records),
        "output_file_count": sum(len(item["outputs"]) for item in records),
        "error_count": len(errors),
        "errors": errors,
        "files": records,
        "limitations": [
            "The index preserves XML structure and text; it does not implement AutoCAD Sheet Set Manager behavior.",
            "Referenced DWG/DWT assets, object-reference resolution, and runtime refresh/publish semantics are not interpreted.",
            "The DST cipher mapping is based on confirmed public reverse-engineered mappings; unconfirmed cipher blocks fail closed.",
        ],
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    reread = json.loads(manifest_path.read_text(encoding="utf-8"))
    if reread != manifest:
        raise DstError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory for decoded XML and indexes")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside the source tree")
    args = parser.parse_args()
    result = extract(args.source, args.out_dir, args.manifest)
    print(json.dumps({key: result[key] for key in ("source_count", "decoded_count", "output_file_count", "error_count")}, ensure_ascii=False))
    return 0 if result["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
