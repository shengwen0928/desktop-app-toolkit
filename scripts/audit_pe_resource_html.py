#!/usr/bin/env python3
"""Index real HTML PE resource payloads as provenance-preserving parser events."""

from __future__ import annotations

import argparse
import hashlib
import html.parser
import json
import re
from pathlib import Path


class EventParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.events: list[dict] = []

    def _event(self, kind: str, **fields: object) -> None:
        line, column = self.getpos()
        self.events.append({"index": len(self.events), "kind": kind, "line": line, "column": column, **fields})

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._event("start_tag", tag=tag, attributes=attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._event("empty_tag", tag=tag, attributes=attrs)

    def handle_endtag(self, tag: str) -> None:
        self._event("end_tag", tag=tag)

    def handle_data(self, data: str) -> None:
        self._event("text", data=data)

    def handle_entityref(self, name: str) -> None:
        self._event("entity_reference", name=name)

    def handle_charref(self, name: str) -> None:
        self._event("character_reference", value=name)

    def handle_comment(self, data: str) -> None:
        self._event("comment", data=data)

    def handle_decl(self, decl: str) -> None:
        self._event("declaration", data=decl)

    def unknown_decl(self, data: str) -> None:
        self._event("unknown_declaration", data=data)

    def handle_pi(self, data: str) -> None:
        self._event("processing_instruction", data=data)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def decode_html(raw: bytes) -> tuple[str, str]:
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="strict"), "utf-8-sig-bom"
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16", errors="strict"), "utf-16-le-bom"
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="strict"), "utf-16-be-bom"
    header = raw[:8192].decode("ascii", errors="ignore")
    match = re.search(r"(?i)(?:charset\s*=\s*[\"']?)([A-Za-z0-9._:-]+)", header)
    encoding = match.group(1) if match else "utf-8"
    return raw.decode(encoding, errors="strict"), f"declared:{encoding}" if match else "utf-8-no-bom"


def markup_candidate(raw: bytes, include_xmlish: bool) -> str | None:
    if raw.startswith(b"\xff\xfe"):
        prefix = raw[2:1026].decode("utf-16-le", errors="strict")
    elif raw.startswith(b"\xfe\xff"):
        prefix = raw[2:1026].decode("utf-16-be", errors="strict")
    else:
        prefix = raw[:2048].decode("ascii", errors="ignore")
    prefix = prefix.lstrip(" \t\r\n\ufeff")
    if re.match(r"(?is)^(?:<!doctype\s+html\b|<html\b)", prefix):
        return "html"
    if include_xmlish:
        while prefix.startswith("<!--"):
            end = prefix.find("-->", 4)
            if end < 0:
                return "markup"
            prefix = prefix[end + 3:].lstrip(" \t\r\n")
        if prefix.startswith(("<?xml", "<!DOCTYPE")) or re.match(r"(?s)^<[A-Za-z_:][A-Za-z0-9_.:-]*(?:\s|/?>)", prefix):
            return "markup"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", type=Path, required=True, help="Full pe-resource-payload-coverage-v1 report")
    parser.add_argument("--resource-types", nargs="+", required=True, help="Resource type labels, such as #23")
    parser.add_argument("--out", type=Path, required=True, help="Write a new provenance-preserving HTML event report")
    parser.add_argument("--include-xmlish-markup", action="store_true", help="Also index XML-like markup with HTMLParser events, including malformed XML payloads")
    parser.add_argument("--lossless-byte-map-fallback", action="store_true", help="On undeclared invalid UTF-8, map each byte to U+00XX reversibly and mark text semantics unresolved")
    args = parser.parse_args()
    coverage = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if coverage.get("schema") != "pe-resource-payload-coverage-v1":
        parser.error("--coverage must be a pe-resource-payload-coverage-v1 report")
    dump_root = Path(coverage.get("raw_payload_supplement_root") or "").resolve()
    source_root = Path(coverage.get("source_root") or "").resolve()
    if not dump_root.is_dir() or not source_root.is_dir() or coverage.get("raw_payload_dump_validation_error_count", 0) != 0:
        parser.error("coverage must reference existing source and raw payload directories with zero dump validation errors")
    requested = set(args.resource_types)
    all_records = coverage.get("matches", []) + coverage.get("unmatched_payloads", [])
    selected = [item for item in all_records if item.get("resource_path") and item["resource_path"][0] in requested]
    absent = requested - {item["resource_path"][0] for item in selected}
    if absent:
        parser.error(f"requested resource types absent from coverage: {sorted(absent)}")

    module_hashes: dict[str, str] = {}
    module_errors: list[dict] = []
    payload_errors: list[dict] = []
    decode_errors: list[dict] = []
    rows: list[dict] = []
    non_html = 0
    markup_candidates = 0
    html_document_count = 0
    for item in sorted(selected, key=lambda row: (row["source_file"].casefold(), row["resource_path"])):
        source_file = item["source_file"]
        source_path = (source_root / Path(source_file)).resolve()
        if not source_path.is_relative_to(source_root):
            module_errors.append({"source_file": source_file, "error": "source module path escapes coverage source root"})
            continue
        if source_file not in module_hashes:
            try:
                actual = sha256_file(source_path)
                expected = coverage.get("source_modules", {}).get(source_file, {}).get("sha256")
                if actual != expected:
                    raise ValueError("source PE SHA-256 differs from coverage report")
                module_hashes[source_file] = actual
            except Exception as error:
                module_errors.append({"source_file": source_file, "error": f"{type(error).__name__}: {error}"})
                continue
        relative = item.get("dumped_file")
        if not relative:
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": "coverage report has no raw payload path"})
            continue
        payload_path = (dump_root / Path(relative)).resolve()
        if not payload_path.is_relative_to(dump_root):
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": "payload path escapes raw dump root"})
            continue
        try:
            raw = payload_path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if len(raw) != item.get("size") or digest != item.get("sha256"):
                raise ValueError("raw payload size or SHA-256 differs from PE resource leaf")
        except Exception as error:
            payload_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "error": f"{type(error).__name__}: {error}"})
            continue
        try:
            document_kind = markup_candidate(raw, args.include_xmlish_markup)
            if document_kind is None:
                non_html += 1
                continue
            markup_candidates += 1
            html_document_count += document_kind == "html"
        except UnicodeError as error:
            decode_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "source_payload_sha256": digest, "error": f"HTML prefix decode failed: {error}"})
            continue
        try:
            text, encoding = decode_html(raw)
        except (UnicodeError, LookupError) as error:
            if args.lossless_byte_map_fallback and "BOM" not in str(error) and not re.search(rb"(?i)charset\s*=", raw[:8192]):
                text, encoding = raw.decode("latin-1"), "lossless-byte-map:latin-1-projection; text encoding unresolved"
            else:
                decode_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "source_payload_sha256": digest, "error": f"{type(error).__name__}: {error}"})
                continue
        try:
            event_parser = EventParser()
            event_parser.feed(text)
            event_parser.close()
            rows.append({
                "source_file": source_file,
                "source_module_sha256": module_hashes[source_file],
                "resource_path": item["resource_path"],
                "document_kind": document_kind,
                "source_payload_size": len(raw),
                "source_payload_sha256": digest,
                "raw_payload_file": relative,
                "encoding_evidence": encoding,
                "markup_event_count": len(event_parser.events),
                "events": event_parser.events,
            })
        except Exception as error:
            decode_errors.append({"source_file": source_file, "resource_path": item["resource_path"], "source_payload_sha256": digest, "error": f"{type(error).__name__}: {error}"})

    summary = {
        "schema": "pe-resource-html-events-v1",
        "coverage_report": str(args.coverage.resolve()),
        "source_root": str(source_root),
        "raw_payload_root": str(dump_root),
        "resource_types": sorted(requested),
        "selected_resource_leaf_count": len(selected),
        "source_modules_hash_verified": len(module_hashes),
        "source_module_error_count": len(module_errors),
        "payload_integrity_error_count": len(payload_errors),
        "markup_mode": "html_and_xmlish" if args.include_xmlish_markup else "html_only",
        "markup_candidate_count": markup_candidates,
        "markup_event_indexed_count": len(rows),
        "html_document_count": html_document_count,
        "non_markup_payload_count": non_html,
        "decode_error_count": len(decode_errors),
        "scope": "HTMLParser event indexing preserves tag, attribute, text, entity, comment, and declaration events with line/column positions. Optional XML-like markup mode is a tolerant event index, not a semantic XML tree. Raw bytes remain authoritative; this event stream does not establish browser rendering, CSS layout, script behavior, resource consumers, or Rust UI equivalence.",
        "source_module_errors": module_errors,
        "payload_integrity_errors": payload_errors,
        "decode_errors": decode_errors,
        "resources": rows,
    }
    out = args.out.resolve(strict=False)
    if out.exists() or out.is_relative_to(dump_root) or out.is_relative_to(source_root):
        parser.error("--out must be a new path outside both source and raw payload trees")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("xb") as stream:
        stream.write((json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    console = {key: value for key, value in summary.items() if key not in {"resources", "source_module_errors", "payload_integrity_errors", "decode_errors"}}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 1 if module_errors or payload_errors or decode_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
