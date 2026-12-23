#!/usr/bin/env python3
"""Preserve real XML resources and index their complete parsed node trees."""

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


DECLARATION_ENCODING = re.compile(br"<\?xml\b[^>]*\bencoding\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
DECLARATION_ENCODING_TEXT = re.compile(r"<\?xml\b[^>]*\bencoding\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
DOCTYPE_DECLARATION = re.compile(br"<!DOCTYPE\s+([A-Za-z_][\w.:-]*)\s*>")
DOCTYPE_DECLARATION_TEXT = re.compile(r"<!DOCTYPE\s+([A-Za-z_][\w.:-]*)\s*>")


class XmlResourceError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bare_doctype_root(raw: bytes) -> str | None:
    """Read only a bare DOCTYPE from the XML prolog; never inspect comments as declarations."""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        codec = "utf-16-le" if raw.startswith(b"\xff\xfe") else "utf-16-be"
        text = raw[2:].decode(codec, errors="strict")
        offset = 0
        while offset < len(text):
            while offset < len(text) and text[offset] in " \t\r\n":
                offset += 1
            if text.startswith("<!--", offset):
                end = text.find("-->", offset + 4)
                if end < 0:
                    return None
                offset = end + 3
                continue
            if text.startswith("<?", offset):
                end = text.find("?>", offset + 2)
                if end < 0:
                    return None
                offset = end + 2
                continue
            if text.startswith("<!DOCTYPE", offset):
                match = DOCTYPE_DECLARATION_TEXT.match(text, offset)
                if match is None:
                    raise XmlResourceError("DOCTYPE external IDs, internal subsets, and non-bare declarations are rejected")
                return match.group(1)
            break
        return None
    offset = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
    while offset < len(raw):
        while offset < len(raw) and raw[offset] in b" \t\r\n":
            offset += 1
        if raw.startswith(b"<!--", offset):
            end = raw.find(b"-->", offset + 4)
            if end < 0:
                return None
            offset = end + 3
            continue
        if raw.startswith(b"<?", offset):
            end = raw.find(b"?>", offset + 2)
            if end < 0:
                return None
            offset = end + 2
            continue
        if raw.startswith(b"<!DOCTYPE", offset):
            match = DOCTYPE_DECLARATION.match(raw, offset)
            if match is None:
                raise XmlResourceError("DOCTYPE external IDs, internal subsets, and non-bare declarations are rejected")
            return match.group(1).decode("ascii", errors="strict")
        break
    return None


def xml_declaration_encoding(raw: bytes) -> str | None:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        codec = "utf-16-le" if raw.startswith(b"\xff\xfe") else "utf-16-be"
        prefix = raw[2:2050]
        if len(prefix) % 2:
            prefix = prefix[:-1]
        text = prefix.decode(codec, errors="strict")
        match = DECLARATION_ENCODING_TEXT.search(text)
        return match.group(1) if match else None
    match = DECLARATION_ENCODING.search(raw[:1024])
    return match.group(1).decode("ascii", errors="strict") if match else None


def xml_index(raw: bytes) -> dict[str, Any]:
    doctype_root = bare_doctype_root(raw)
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True))
    try:
        root = ET.fromstring(raw, parser=parser)
    except ET.ParseError as error:
        raise XmlResourceError(f"XML parse failed: {error}") from error
    if doctype_root is not None and root.tag.split("}")[-1] != doctype_root:
        raise XmlResourceError(f"DOCTYPE root {doctype_root!r} does not match document root {root.tag!r}")

    nodes: list[dict[str, Any]] = []
    tag_counts: Counter[str] = Counter()
    stack: list[tuple[ET.Element, int | None]] = [(root, None)]
    while stack:
        element, parent_index = stack.pop()
        index = len(nodes)
        tag = element.tag if isinstance(element.tag, str) else (
            "#comment" if element.tag is ET.Comment else "#processing-instruction" if element.tag is ET.ProcessingInstruction else str(element.tag)
        )
        kind = "element" if isinstance(element.tag, str) else tag.removeprefix("#")
        node = {
            "index": index,
            "parent_index": parent_index,
            "kind": kind,
            "tag": tag,
            "attributes": [{"name": key, "value": value} for key, value in element.attrib.items()],
            "text": element.text,
            "tail": element.tail,
            "children": [],
        }
        nodes.append(node)
        tag_counts[tag] += 1
        for child in reversed(list(element)):
            stack.append((child, index))
    for node in nodes:
        parent_index = node["parent_index"]
        if parent_index is not None:
            nodes[parent_index]["children"].append(node["index"])

    return {
        "schema": "xml-resource-tree-v1",
        "root_tag": root.tag if isinstance(root.tag, str) else str(root.tag),
        "xml_declaration_encoding": xml_declaration_encoding(raw),
        "xml_doctype_root": doctype_root,
        "xml_bom_present": raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")),
        "element_node_count": sum(node["kind"] == "element" for node in nodes),
        "comment_node_count": sum(node["kind"] == "comment" for node in nodes),
        "processing_instruction_count": sum(node["kind"] == "processing-instruction" for node in nodes),
        "tag_counts": dict(sorted(tag_counts.items())),
        "nodes": nodes,
    }


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path, extensions: set[str],
            selected_paths: set[str] | None = None) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise XmlResourceError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise XmlResourceError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise XmlResourceError("output paths must be outside the source tree")
    candidates = sorted(
        (path for path in source.rglob("*") if path.is_file() and not path.is_symlink()
         and path.suffix.lower() in extensions
         and (selected_paths is None or path.relative_to(source).as_posix() in selected_paths)),
        key=lambda path: path.relative_to(source).as_posix().casefold(),
    )
    if not candidates:
        raise XmlResourceError("no files matched --extensions")
    out_dir.mkdir(parents=True, exist_ok=False)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            index = xml_index(raw)
            base = out_dir / relative
            raw_output = base.with_suffix(base.suffix + ".xml")
            index_output = base.with_suffix(base.suffix + ".tree.json")
            index_bytes = (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(raw_output, raw)
            write_new(index_output, index_bytes)
            raw_readback = raw_output.read_bytes()
            index_readback = json.loads(index_output.read_text(encoding="utf-8"))
            if raw_readback != raw or sha256(raw_readback) != sha256(raw):
                raise XmlResourceError("raw XML output readback mismatch")
            if index_readback != index:
                raise XmlResourceError("XML tree index readback mismatch")
            records.append({
                "source_relative_path": relative.as_posix(),
                "source_size_bytes": len(raw),
                "source_sha256": sha256(raw),
                "structure": {key: value for key, value in index.items() if key != "nodes"},
                "outputs": [
                    {"path": str(raw_output), "kind": "byte_exact_xml_copy", "size_bytes": len(raw_readback), "sha256": sha256(raw_readback)},
                    {"path": str(index_output), "kind": "xml_tree_index", "size_bytes": len(index_bytes), "sha256": sha256(index_bytes)},
                ],
            })
        except Exception as error:
            error_row = {"source_relative_path": relative.as_posix(), "error": f"{type(error).__name__}: {error}"}
            try:
                raw = path.read_bytes()
                error_row.update({"source_size_bytes": len(raw), "source_sha256": sha256(raw)})
                error_output = out_dir / relative.with_suffix(relative.suffix + ".error.json")
                error_bytes = (json.dumps(error_row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                write_new(error_output, error_bytes)
                error_row["error_output"] = {"path": str(error_output), "size_bytes": len(error_bytes),
                                              "sha256": sha256(error_bytes)}
            except OSError:
                pass
            errors.append(error_row)
    manifest = {
        "schema": "xml-resource-tree-extraction-manifest-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source),
        "output_root": str(out_dir),
        "extensions": sorted(extensions),
        "candidate_count": len(candidates),
        "parsed_count": len(records),
        "output_file_count": sum(len(record["outputs"]) for record in records),
        "element_node_count": sum(record["structure"]["element_node_count"] for record in records),
        "error_count": len(errors),
        "errors": errors,
        "files": records,
        "limitations": [
            "The index preserves XML structure and parsed values but does not implement the resource consumer or its UI/runtime behavior.",
            "ElementTree exposes namespace-qualified names in expanded form; original XML bytes are preserved beside the index.",
        ],
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise XmlResourceError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory for byte-exact XML copies and indexes")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    parser.add_argument("--extensions", nargs="+", default=[".atc"], help="XML resource extensions to parse; default: .atc")
    parser.add_argument("--coverage-report", type=Path,
                        help="Limit extraction to real sources whose route inventory lists xml-resource-tree-parser")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    extensions = {value.lower() if value.startswith(".") else "." + value.lower() for value in args.extensions}
    selected_paths = None
    coverage_rows: dict[str, dict[str, Any]] = {}
    if args.coverage_report:
        coverage_path = args.coverage_report.resolve(strict=True)
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        if coverage.get("schema") != "extraction-route-coverage-v1" or Path(coverage.get("source_root", "")).resolve() != source:
            parser.error("coverage report schema or source_root does not match --source")
        coverage_rows = {row["relative_path"]: row for row in coverage.get("files", [])
                         if "xml-resource-tree-parser" in row.get("available_routes", [])
                         and Path(row["relative_path"]).suffix.casefold() in extensions}
        selected_paths = set(coverage_rows)
        if not selected_paths:
            parser.error("coverage report has no sources for xml-resource-tree-parser and selected extensions")
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    manifest_path = args.manifest.resolve(strict=False)
    if run_manifest is not None and (run_manifest.exists() or run_manifest.is_relative_to(source)
                                     or run_manifest == manifest_path):
        parser.error("--run-manifest must be a distinct new path outside the source tree")
    report = extract(source, args.out_dir, args.manifest, extensions, selected_paths)
    if selected_paths is not None:
        processed = {row["source_relative_path"] for row in report["files"]}
        processed.update(row["source_relative_path"] for row in report["errors"])
        if processed != selected_paths:
            raise XmlResourceError(f"coverage selection mismatch: selected={len(selected_paths)}, processed={len(processed)}")
        for row in report["files"]:
            expected = coverage_rows[row["source_relative_path"]]
            if row["source_size_bytes"] != expected["size_bytes"] or row["source_sha256"].casefold() != expected["source_sha256"].casefold():
                raise XmlResourceError(f"coverage source identity mismatch: {row['source_relative_path']}")
    if run_manifest is not None:
        out_dir = Path(report["output_root"]).resolve(strict=True)
        manifest_path = args.manifest.resolve(strict=True)
        scope = "Byte-exact XML source preservation and parsed element/attribute/text tree index; XML namespace names are expanded by ElementTree. Does not implement consuming application behavior."
        records = []
        for row in report["files"]:
            outputs = []
            for output in row["outputs"]:
                output_path = Path(output["path"]).resolve(strict=True)
                output_path.relative_to(out_dir)
                outputs.append({"path": output_path.relative_to(out_dir).as_posix(),
                                "size_bytes": output_path.stat().st_size,
                                "sha256": sha256_file(output_path)})
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "complete",
                            "scope": scope, "outputs": outputs})
        for row in report["errors"]:
            output = row.get("error_output")
            if "source_size_bytes" not in row or "source_sha256" not in row or not output:
                continue
            output_path = Path(output["path"]).resolve(strict=True)
            output_path.relative_to(out_dir)
            records.append({"source_relative_path": row["source_relative_path"],
                            "source_size_bytes": row["source_size_bytes"],
                            "source_sha256": row["source_sha256"], "status": "partial",
                            "scope": scope + " Parsing failed: " + row["error"],
                            "outputs": [{"path": output_path.relative_to(out_dir).as_posix(),
                                         "size_bytes": output_path.stat().st_size,
                                         "sha256": sha256_file(output_path)}]})
        route_run = {"schema": "toolkit-extraction-run-v1",
                     "run_id": f"xml-resource-tree-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "xml-resource-tree-parser", "source_root": str(source),
                     "output_root": str(out_dir), "supporting_root": str(manifest_path.parent),
                     "supporting_files": [{"path": manifest_path.name, "size_bytes": manifest_path.stat().st_size,
                                           "sha256": sha256_file(manifest_path)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        report["run_manifest"] = str(run_manifest)
    keys = ("candidate_count", "parsed_count", "output_file_count", "element_node_count", "error_count")
    print(json.dumps({key: report[key] for key in keys}, ensure_ascii=False))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
