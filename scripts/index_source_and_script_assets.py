#!/usr/bin/env python3
"""Generic Structured Source, Script & Web Asset Extractor / Indexer.

Preserves exact source bytes AND extracts deep structural metadata for plain-text,
script, UI definition, configuration, and web assets in any desktop application:
  - AutoLISP / Script (`.lsp`, `.mnl`, `.scr`): indexes all `defun` / `c:` commands,
    `load` / `arxload` / `vl-load-com` dependencies, and `setvar` calls.
  - DCL Dialogs (`.dcl`): indexes every dialog block, tile key, and label.
  - JSON / RESJSON (`.json`, `.resjson`): parses structure, top-level keys, and
    localization string counts.
  - HTML / HTM / HTT (`.html`, `.htm`, `.htt`): indexes titles, script/link refs,
    and element IDs.
  - JavaScript (`.js`): detects minified bundles, extracts sourceMappingURL,
    function/class declarations, and embedded URLs/API routes.
  - CSS (`.css`): indexes custom properties (`--*`), `@media`/`@keyframes`, and rule counts.
  - XML (`.xml`): parses root tag, namespaces, and tag histogram.
  - RTF / VB6 / Config / Text (`.rtf`, `.cls`, `.vbp`, `.prp`, `.prv`, `.udl`,
    `.bat`, `.txt`, `.encoding`, `.log`): decodes exact text encoding (UTF-8 /
    UTF-16 / CP950 / Latin-1) and extracts format-specific records.

Emits a standard `toolkit-extraction-run-v1` route-run manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

RUN_SCHEMA = "toolkit-extraction-run-v1"
DEFAULT_ROUTE_ID = "structured-source-asset-indexer"

DEFAULT_EXTENSIONS = (
    ".lsp", ".mnl", ".dcl", ".scr", ".js", ".json", ".resjson",
    ".html", ".htm", ".htt", ".css", ".xml", ".txt", ".bat",
    ".cls", ".vbp", ".rtf", ".prp", ".prv", ".udl", ".encoding", ".log",
)


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_rel(name: str) -> PurePosixPath:
    rel = PurePosixPath(name.replace("\\", "/").lstrip("/"))
    if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
        raise ValueError(f"unsafe relative path: {name!r}")
    return rel


def decode_text_smart(raw: bytes) -> tuple[str, str]:
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le", errors="replace"), "utf-16-le-bom"
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be", errors="replace"), "utf-16-be-bom"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace"), "utf-8-bom"
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        try:
            return raw.decode("cp950"), "cp950"
        except UnicodeDecodeError:
            return raw.decode("latin1", errors="replace"), "latin1"


def analyze_lisp(text: str) -> dict[str, Any]:
    defuns = re.findall(r"\(\s*defun\s+([^\s()]+)", text, flags=re.IGNORECASE)
    commands = [d for d in defuns if d.lower().startswith("c:")]
    loads = re.findall(r"\(\s*(?:load|arxload|vl-load-all)\s+\"([^\"]+)\"", text, flags=re.IGNORECASE)
    setvars = sorted(set(re.findall(r"\(\s*setvar\s+\"([^\"]+)\"", text, flags=re.IGNORECASE)))
    return {
        "kind": "autolisp",
        "defun_count": len(defuns),
        "command_count": len(commands),
        "commands": commands[:500],
        "defuns": defuns[:500],
        "load_dependencies": sorted(set(loads))[:200],
        "setvars": setvars[:200],
    }


def analyze_dcl(text: str) -> dict[str, Any]:
    dialogs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*dialog\b", text, flags=re.IGNORECASE)
    keys = sorted(set(re.findall(r'\bkey\s*=\s*"([^"]+)"', text, flags=re.IGNORECASE)))
    labels = re.findall(r'\blabel\s*=\s*"([^"]*)"', text, flags=re.IGNORECASE)
    return {
        "kind": "dcl_dialog",
        "dialog_count": len(dialogs),
        "dialogs": dialogs,
        "tile_key_count": len(keys),
        "tile_keys": keys[:500],
        "label_count": len(labels),
        "labels_sample": labels[:200],
    }


def analyze_json(text: str) -> dict[str, Any]:
    try:
        # Allow JS-style comments in .resjson if needed
        cleaned = re.sub(r"(?m)^\s*//.*$", "", text)
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return {
                "kind": "json_object",
                "valid_json": True,
                "top_level_key_count": len(obj),
                "top_level_keys": list(obj.keys())[:300],
            }
        if isinstance(obj, list):
            return {"kind": "json_array", "valid_json": True, "item_count": len(obj)}
        return {"kind": "json_scalar", "valid_json": True, "type": type(obj).__name__}
    except Exception as exc:
        return {"kind": "json_invalid", "valid_json": False, "error": str(exc)}


def analyze_html(text: str) -> dict[str, Any]:
    title_m = re.search(r"<title[^>]*>(.*?)</title>", text, flags=re.IGNORECASE | re.DOTALL)
    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', text, flags=re.IGNORECASE)
    links = re.findall(r'<link[^>]+href=["\']([^"\']+)["\']', text, flags=re.IGNORECASE)
    ids = sorted(set(re.findall(r'\bid=["\']([^"\']+)["\']', text, flags=re.IGNORECASE)))
    return {
        "kind": "html",
        "title": title_m.group(1).strip() if title_m else None,
        "script_srcs": scripts[:200],
        "link_hrefs": links[:200],
        "element_id_count": len(ids),
        "element_ids_sample": ids[:200],
    }


def analyze_js(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    avg_line = len(text) / max(len(lines), 1)
    is_minified = avg_line > 300 and len(text) > 4096
    smap = re.findall(r"sourceMappingURL=([^\s*]+)", text)
    # Cap regex scan on giant 20MB bundles to keep indexing snappy
    sample = text[:2_000_000]
    funcs = sorted(set(re.findall(r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\s*\(", sample)))
    classes = sorted(set(re.findall(r"\bclass\s+([A-Za-z_$][A-Za-z0-9_$]{1,64})\b", sample)))
    urls = sorted(set(re.findall(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,160}", sample)))
    return {
        "kind": "javascript",
        "char_count": len(text),
        "line_count": len(lines),
        "is_minified_bundle": is_minified,
        "source_mapping_urls": smap[:20],
        "named_function_count_in_prefix": len(funcs),
        "named_functions_sample": funcs[:150],
        "class_count_in_prefix": len(classes),
        "classes_sample": classes[:150],
        "urls_sample": urls[:100],
    }


def analyze_css(text: str) -> dict[str, Any]:
    custom_props = sorted(set(re.findall(r"--[A-Za-z0-9_-]{2,64}", text)))
    at_rules = Counter(re.findall(r"@([a-z-]+)", text, flags=re.IGNORECASE))
    return {
        "kind": "css",
        "custom_property_count": len(custom_props),
        "custom_properties": custom_props[:300],
        "at_rule_counts": dict(at_rules.most_common(20)),
        "brace_block_count": text.count("{"),
    }


def analyze_xml(raw: bytes) -> dict[str, Any]:
    try:
        root = ET.fromstring(raw)
        tags: Counter[str] = Counter()
        for el in root.iter():
            t = el.tag.rsplit("}", 1)[-1] if "}" in el.tag else el.tag
            tags[t] += 1
        return {
            "kind": "xml",
            "valid_xml": True,
            "root_tag": root.tag,
            "element_count": sum(tags.values()),
            "tag_counts": dict(tags.most_common(60)),
        }
    except Exception as exc:
        return {"kind": "xml_malformed", "valid_xml": False, "error": str(exc)}


def analyze_rtf(text: str) -> dict[str, Any]:
    plain = re.sub(r"\\'[0-9a-fA-F]{2}", " ", text)
    plain = re.sub(r"\\[a-zA-Z]+-?\d* ?", "", plain)
    plain = re.sub(r"[{}]", "", plain)
    plain = re.sub(r"\s+", " ", plain).strip()
    return {
        "kind": "rtf",
        "rtf_char_count": len(text),
        "plain_text_char_count": len(plain),
        "plain_text_preview": plain[:600],
    }


def index_one_file(source_root: Path, rel_posix: str, output_root: Path) -> dict[str, Any]:
    rel = safe_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    raw = src_path.read_bytes()
    src_sha = sha256_bytes(raw)
    ext = src_path.suffix.lower()

    slug = "__".join(rel.parts)
    item_dir = output_root / slug
    item_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[dict[str, Any]] = []

    # Preserve exact source copy
    exact_path = item_dir / src_path.name
    exact_path.write_bytes(raw)
    outputs.append({
        "path": exact_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(raw),
        "sha256": src_sha,
    })

    text, encoding = decode_text_smart(raw)
    if ext in (".lsp", ".mnl", ".scr"):
        struct_meta = analyze_lisp(text)
    elif ext == ".dcl":
        struct_meta = analyze_dcl(text)
    elif ext in (".json", ".resjson"):
        struct_meta = analyze_json(text)
    elif ext in (".html", ".htm", ".htt"):
        struct_meta = analyze_html(text)
    elif ext == ".js":
        struct_meta = analyze_js(text)
    elif ext == ".css":
        struct_meta = analyze_css(text)
    elif ext == ".xml":
        struct_meta = analyze_xml(raw)
    elif ext == ".rtf":
        struct_meta = analyze_rtf(text)
    else:
        lines = text.splitlines()
        struct_meta = {
            "kind": f"text_{ext.lstrip('.') or 'plain'}",
            "line_count": len(lines),
            "first_lines": lines[:20],
        }

    idx_obj = {
        "schema": "toolkit-source-asset-index-v1",
        "generated_utc": now_utc(),
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "extension": ext,
        "detected_encoding": encoding,
        "line_count": text.count("\n") + (1 if text else 0),
        "analysis": struct_meta,
    }
    idx_path = item_dir / "source_asset_index.json"
    idx_bytes = (json.dumps(idx_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    idx_path.write_bytes(idx_bytes)
    outputs.append({
        "path": idx_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(idx_bytes),
        "sha256": sha256_bytes(idx_bytes),
    })

    return {
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "status": "complete",
        "scope": f"Preserved exact bytes and structurally indexed {struct_meta.get('kind', ext)} ({encoding}).",
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--coverage-report", type=Path)
    parser.add_argument("--extensions", default=",".join(DEFAULT_EXTENSIONS))
    parser.add_argument("--only-shallow-from-gap", type=Path, help="Optional deep-gap-audit JSON to filter to shallow_only files")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--route-id", default=DEFAULT_ROUTE_ID)
    parser.add_argument("--run-id", default="source-asset-index-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    exts = {e.strip().lower() for e in args.extensions.split(",") if e.strip()}
    targets: list[str] = []
    if args.coverage_report:
        cov = json.loads(args.coverage_report.resolve(strict=True).read_text(encoding="utf-8-sig"))
        source_root = Path(cov["source_root"]).resolve(strict=True)
        for row in cov.get("files", []):
            if str(row.get("extension", "")).lower() in exts:
                targets.append(str(row["relative_path"]))
    elif args.source_root:
        source_root = args.source_root.resolve(strict=True)
        for p in sorted(source_root.rglob("*")):
            if p.is_file() and p.suffix.lower() in exts:
                targets.append(p.relative_to(source_root).as_posix())
    else:
        parser.error("Provide --coverage-report or --source-root")

    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    records = [index_one_file(source_root, rel, output_root) for rel in sorted(targets)]

    script_path = Path(__file__).resolve()
    manifest = {
        "schema": RUN_SCHEMA,
        "run_id": args.run_id,
        "route_id": args.route_id,
        "source_root": str(source_root),
        "output_root": str(output_root),
        "generated_utc": now_utc(),
        "tools": [{"path": str(script_path), "sha256": sha256_file(script_path)}],
        "records": records,
    }
    out_m = args.manifest.resolve()
    out_m.parent.mkdir(parents=True, exist_ok=True)
    out_m.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "run_id": args.run_id,
        "files_indexed": len(records),
        "manifest": str(out_m),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
