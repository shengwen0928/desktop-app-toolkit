#!/usr/bin/env python3
"""Preserve and index Visual LISP project S-expression files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_MAGIC = b";;; VLisp project file [V2.0]"


class LispProjectError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tokenize(text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    tokens: list[dict[str, Any]] = []
    comments: list[dict[str, Any]] = []
    index = 0
    line = 1
    column = 1
    while index < len(text):
        char = text[index]
        if char in " \t\r\n\f":
            if char == "\n":
                line += 1
                column = 1
            else:
                column += 1
            index += 1
            continue
        start, start_line, start_column = index, line, column
        if char == ";":
            newline = text.find("\n", index)
            end = len(text) if newline < 0 else newline
            comments.append({"line": line, "column": column, "start_offset": start, "raw": text[start:end]})
            column += end - index
            index = end
            continue
        if char in "()'":
            kind = {"(": "open", ")": "close", "'": "quote"}[char]
            tokens.append({"kind": kind, "raw": char, "value": char, "start_offset": start,
                           "end_offset": start + 1, "line": start_line, "column": start_column})
            index += 1
            column += 1
            continue
        if char == '"':
            index += 1
            escaped = False
            while index < len(text):
                current = text[index]
                if current == "\n":
                    line += 1
                    column = 1
                else:
                    column += 1
                index += 1
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == '"':
                    break
            else:
                raise LispProjectError(f"unterminated string at line {start_line}, column {start_column}")
            raw = text[start:index]
            tokens.append({"kind": "string", "raw": raw, "value": raw[1:-1], "start_offset": start,
                           "end_offset": index, "line": start_line, "column": start_column})
            continue
        while index < len(text) and not text[index].isspace() and text[index] not in "();'\"":
            index += 1
            column += 1
        raw = text[start:index]
        if not raw:
            raise LispProjectError(f"unsupported token at line {line}, column {column}")
        tokens.append({"kind": "atom", "raw": raw, "value": raw, "start_offset": start,
                       "end_offset": index, "line": start_line, "column": start_column})
    return tokens, comments


def parse_forms(text: str) -> dict[str, Any]:
    tokens, comments = tokenize(text)
    nodes: list[dict[str, Any]] = []
    cursor = 0
    depth_limit = 512

    def parse_one(parent_index: int | None, depth: int) -> int:
        nonlocal cursor
        if depth > depth_limit:
            raise LispProjectError(f"nesting exceeds {depth_limit}")
        if cursor >= len(tokens):
            raise LispProjectError("source ends where an expression was required")
        token = tokens[cursor]
        if token["kind"] == "close":
            raise LispProjectError(f"unexpected ')' at line {token['line']}, column {token['column']}")
        if token["kind"] == "open":
            cursor += 1
            node_index = len(nodes)
            node = {"index": node_index, "parent_index": parent_index, "kind": "list", "start_offset": token["start_offset"],
                    "line": token["line"], "column": token["column"], "children": [], "end_offset": None}
            nodes.append(node)
            while cursor < len(tokens) and tokens[cursor]["kind"] != "close":
                child_index = parse_one(node_index, depth + 1)
                node["children"].append(child_index)
            if cursor >= len(tokens):
                raise LispProjectError(f"unclosed '(' at line {token['line']}, column {token['column']}")
            node["end_offset"] = tokens[cursor]["end_offset"]
            cursor += 1
            return node_index
        if token["kind"] == "quote":
            cursor += 1
            node_index = len(nodes)
            node = {"index": node_index, "parent_index": parent_index, "kind": "quote", "raw": "'",
                    "start_offset": token["start_offset"], "line": token["line"], "column": token["column"],
                    "children": [], "end_offset": None}
            nodes.append(node)
            node["children"].append(parse_one(node_index, depth + 1))
            node["end_offset"] = nodes[node["children"][0]]["end_offset"]
            return node_index
        cursor += 1
        node_index = len(nodes)
        nodes.append({"index": node_index, "parent_index": parent_index, "kind": token["kind"], "raw": token["raw"],
                      "value": token["value"], "start_offset": token["start_offset"], "end_offset": token["end_offset"],
                      "line": token["line"], "column": token["column"], "children": []})
        return node_index

    roots: list[int] = []
    while cursor < len(tokens):
        roots.append(parse_one(None, 0))
    kinds = Counter(node["kind"] for node in nodes)
    return {
        "schema": "visual-lisp-project-sexp-v1",
        "root_form_count": len(roots),
        "root_node_indexes": roots,
        "node_count": len(nodes),
        "list_count": kinds["list"],
        "symbol_count": kinds["atom"],
        "string_count": kinds["string"],
        "quote_count": kinds["quote"],
        "comment_count": len(comments),
        "comments": comments,
        "nodes": nodes,
    }


def write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def extract(source: Path, out_dir: Path, manifest_path: Path) -> dict[str, Any]:
    source = source.resolve(strict=True)
    out_dir = out_dir.resolve()
    manifest_path = manifest_path.resolve()
    if not source.is_dir():
        raise LispProjectError("--source must be a directory")
    if out_dir.exists() or manifest_path.exists():
        raise LispProjectError("--out-dir and --manifest must be new paths; existing outputs are never overwritten")
    if out_dir == source or source in out_dir.parents or manifest_path == source or source in manifest_path.parents:
        raise LispProjectError("output paths must be outside source tree")
    candidates = sorted(
        (path for path in source.rglob("*") if path.is_file() and path.suffix.lower() == ".prj"),
        key=lambda path: path.relative_to(source).as_posix().casefold(),
    )
    if not candidates:
        raise LispProjectError("no .prj files found")
    out_dir.mkdir(parents=True, exist_ok=False)
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for path in candidates:
        relative = path.relative_to(source)
        try:
            raw = path.read_bytes()
            if raw[:len(PROJECT_MAGIC)].upper() != PROJECT_MAGIC.upper():
                raise LispProjectError(".prj source does not have a recognized Visual LISP project V2.0 header")
            try:
                text = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as error:
                raise LispProjectError(f"project file is not strict UTF-8/ASCII: {error}") from error
            tree = parse_forms(text)
            if tree["root_form_count"] != 1 or tree["nodes"][tree["root_node_indexes"][0]]["kind"] != "list":
                raise LispProjectError("expected exactly one root project list")
            root = tree["nodes"][tree["root_node_indexes"][0]]
            head = tree["nodes"][root["children"][0]] if root["children"] else None
            if head is None or head["kind"] != "atom" or head["value"].casefold() != "vlisp-project-list":
                raise LispProjectError("root list is not VLISP-PROJECT-LIST")
            base = out_dir / relative
            raw_output = base.with_suffix(base.suffix + ".source")
            index_output = base.with_suffix(base.suffix + ".sexp.json")
            index = {
                "schema": tree["schema"],
                "source_relative_path": relative.as_posix(),
                "source_size_bytes": len(raw),
                "source_sha256": sha256(raw),
                "source_text": text,
                **tree,
                "limitations": [
                    "This is a syntax-preserving project data index, not a Visual LISP project builder or AutoCAD runtime implementation.",
                    "Project file paths and referenced Lisp sources are recorded as data; no external references are resolved.",
                ],
            }
            index_bytes = (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            write_new(raw_output, raw)
            write_new(index_output, index_bytes)
            if raw_output.read_bytes() != raw or json.loads(index_output.read_text(encoding="utf-8")) != index:
                raise LispProjectError("source/index output readback mismatch")
            files.append({
                "source_relative_path": relative.as_posix(),
                "source_size_bytes": len(raw),
                "source_sha256": sha256(raw),
                "root_form_count": tree["root_form_count"],
                "node_count": tree["node_count"],
                "list_count": tree["list_count"],
                "symbol_count": tree["symbol_count"],
                "string_count": tree["string_count"],
                "comment_count": tree["comment_count"],
                "outputs": [
                    {"path": str(raw_output), "kind": "byte_exact_source_copy", "size_bytes": len(raw), "sha256": sha256(raw)},
                    {"path": str(index_output), "kind": "sexp_tree_index", "size_bytes": len(index_bytes), "sha256": sha256(index_bytes)},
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
    if not files:
        raise LispProjectError("no Visual LISP project files were recognized")
    manifest = {
        "schema": "visual-lisp-project-extraction-manifest-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(source),
        "output_root": str(out_dir),
        "candidate_count": len(candidates),
        "parsed_count": len(files),
        "output_file_count": sum(len(item["outputs"]) for item in files),
        "node_count": sum(item["node_count"] for item in files),
        "error_count": len(errors),
        "errors": errors,
        "files": files,
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    write_new(manifest_path, manifest_bytes)
    if json.loads(manifest_path.read_text(encoding="utf-8")) != manifest:
        raise LispProjectError("manifest readback mismatch")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application source tree")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside source tree")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 source/tool/output hash evidence")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    out_dir = args.out_dir.resolve(strict=False)
    manifest_path = args.manifest.resolve(strict=False)
    run_manifest = args.run_manifest.resolve(strict=False) if args.run_manifest else None
    if run_manifest is not None and (run_manifest.exists() or run_manifest.is_relative_to(source)
                                     or run_manifest == manifest_path or run_manifest == out_dir):
        parser.error("--run-manifest must be a distinct new path outside the source tree")
    report = extract(args.source, args.out_dir, args.manifest)
    if run_manifest is not None:
        out_dir = Path(report["output_root"]).resolve(strict=True)
        manifest_path = args.manifest.resolve(strict=True)
        scope = "Byte-exact Visual LISP project source preservation and bounded S-expression tree indexing; does not implement Visual LISP runtime or AutoCAD application behavior."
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
                     "run_id": f"visual-lisp-project-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
                     "route_id": "visual-lisp-project-parser", "source_root": str(source),
                     "output_root": str(out_dir), "supporting_root": str(manifest_path.parent),
                     "supporting_files": [{"path": manifest_path.name, "size_bytes": manifest_path.stat().st_size,
                                           "sha256": sha256_file(manifest_path)}],
                     "tools": [{"path": str(Path(__file__).resolve()),
                                "sha256": sha256_file(Path(__file__).resolve())}],
                     "records": records}
        run_manifest.parent.mkdir(parents=True, exist_ok=True)
        with run_manifest.open("xb") as stream:
            stream.write((json.dumps(route_run, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    keys = ("candidate_count", "parsed_count", "output_file_count", "node_count", "error_count")
    report["run_manifest"] = str(run_manifest) if run_manifest else None
    print(json.dumps({key: report[key] for key in keys}, ensure_ascii=False))
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
