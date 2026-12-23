#!/usr/bin/env python3
"""Index real PostScript PE resource payloads and emit byte-preserving Rust bindings."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

WS = b"\x00\t\n\x0c\r "
DELIMS = b"()<>[]{}/%{}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_postscript(data: bytes) -> dict:
    try:
        data.decode("ascii", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"non-ASCII byte at offset {exc.start}") from exc
    tokens = []
    comments = []
    stack: list[tuple[int, str]] = []
    counts: Counter[str] = Counter()
    line = 1
    i = 0
    n = len(data)

    def add(kind: str, start: int, end: int, token_line: int) -> None:
        raw = data[start:end]
        tokens.append({"kind": kind, "offset": start, "end_offset_exclusive": end,
                       "line": token_line, "raw": raw.decode("ascii")})
        counts[kind] += 1

    while i < n:
        c = data[i]
        if c in WS:
            if c == 10:
                line += 1
            i += 1
            continue
        start, token_line = i, line
        if c == 37:  # PostScript comment through physical line end
            while i < n and data[i] not in (10, 13):
                i += 1
            comments.append({"offset": start, "end_offset_exclusive": i,
                             "line": token_line, "raw": data[start:i].decode("ascii")})
            counts["comment"] += 1
            continue
        if c == 40:  # nested literal string; backslash escapes the next byte
            depth = 1
            i += 1
            while i < n and depth:
                if data[i] == 92:
                    i += 2
                    continue
                if data[i] == 40:
                    depth += 1
                elif data[i] == 41:
                    depth -= 1
                if i < n and data[i] == 10:
                    line += 1
                i += 1
            if depth:
                raise ValueError(f"unterminated literal string at byte {start}")
            add("literal_string", start, i, token_line)
            continue
        if c == 60:
            if i + 1 < n and data[i + 1] == 60:
                i += 2
                stack.append((start, "dictionary"))
                add("dict_open", start, i, token_line)
            else:
                close = data.find(b">", i + 1)
                if close < 0:
                    raise ValueError(f"unterminated hex string at byte {start}")
                body = data[i + 1:close]
                if any(ch not in b"0123456789abcdefABCDEF" + WS for ch in body):
                    raise ValueError(f"invalid byte in hex string at byte {start}")
                i = close + 1
                add("hex_string", start, i, token_line)
            continue
        if c == 62:
            if i + 1 >= n or data[i + 1] != 62:
                raise ValueError(f"unpaired '>' at byte {i}")
            i += 2
            if not stack or stack[-1][1] != "dictionary":
                raise ValueError(f"unmatched dictionary close at byte {start}")
            stack.pop()
            add("dict_close", start, i, token_line)
            continue
        if c in b"[{":
            i += 1
            kind = "array" if c == 91 else "procedure"
            stack.append((start, kind))
            add(kind + "_open", start, i, token_line)
            continue
        if c in b"]}":
            i += 1
            kind = "array" if c == 93 else "procedure"
            if not stack or stack[-1][1] != kind:
                raise ValueError(f"unmatched {kind} close at byte {start}")
            stack.pop()
            add(kind + "_close", start, i, token_line)
            continue
        if c == 41:
            raise ValueError(f"unmatched ')' at byte {i}")
        i += 1
        while i < n and data[i] not in WS + DELIMS:
            i += 1
        kind = "name" if c == 47 else "atom"
        add(kind, start, i, token_line)
    if stack:
        start, kind = stack[-1]
        raise ValueError(f"unclosed {kind} opened at byte {start}")
    return {"encoding": "ASCII", "source_size_bytes": n, "source_sha256": sha256(data),
            "token_count": len(tokens), "token_counts": dict(sorted(counts.items())),
            "comment_count": len(comments), "tokens": tokens, "comments": comments}


def rust_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--coverage", type=Path, required=True)
    ap.add_argument("--resource-types", nargs="+", default=["PSPROCSET"])
    ap.add_argument("--export-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    cov = json.loads(args.coverage.read_text(encoding="utf-8-sig"))
    if cov.get("schema") != "pe-resource-payload-coverage-v1" or cov.get("raw_payload_dump_validation_error_count") != 0:
        ap.error("coverage must be verified pe-resource-payload-coverage-v1 JSON")
    source_root = Path(cov["source_root"]).resolve()
    raw_root = Path(cov["raw_payload_supplement_root"]).resolve()
    out_root = args.export_dir.resolve(strict=False)
    out_path = args.out.resolve(strict=False)
    if not source_root.is_dir() or not raw_root.is_dir():
        ap.error("coverage source and raw payload roots must exist")
    if out_root.exists() and (not out_root.is_dir() or any(out_root.iterdir())):
        ap.error("export directory must be new or empty")
    if out_root.is_relative_to(source_root) or out_root.is_relative_to(raw_root):
        ap.error("export directory must be outside source trees")
    if out_path.exists() or out_path.is_relative_to(source_root) or out_path.is_relative_to(raw_root) or out_path.is_relative_to(out_root):
        ap.error("report path must be new and outside source/export trees")
    requested = set(args.resource_types)
    rows = cov.get("matches", []) + cov.get("unmatched_payloads", [])
    selected = [r for r in rows if r.get("resource_path") and r["resource_path"][0] in requested]
    if not selected or requested - {r["resource_path"][0] for r in selected}:
        ap.error("requested resource type absent from coverage")
    modules: dict[str, str] = {}
    module_errors, payload_errors, parse_errors = [], [], []
    records, blobs = [], {}
    for row in sorted(selected, key=lambda r: (r["source_file"].casefold(), r["resource_path"])):
        src = row["source_file"]
        mp = (source_root / src).resolve()
        if not mp.is_relative_to(source_root):
            module_errors.append({"source_file": src, "error": "path escapes source root"})
            continue
        if src not in modules:
            try:
                digest = sha256(mp.read_bytes())
                if digest != cov.get("source_modules", {}).get(src, {}).get("sha256"):
                    raise ValueError("module SHA-256 differs from verified inventory")
                modules[src] = digest
            except Exception as exc:
                module_errors.append({"source_file": src, "error": f"{type(exc).__name__}: {exc}"})
                continue
        rel = row.get("dumped_file")
        pp = (raw_root / rel).resolve() if rel else raw_root
        try:
            if not rel or not pp.is_relative_to(raw_root):
                raise ValueError("payload path absent or escapes raw root")
            data = pp.read_bytes()
            digest = sha256(data)
            if len(data) != row["size"] or digest != row["sha256"]:
                raise ValueError("payload size/SHA-256 differs from verified inventory")
        except Exception as exc:
            payload_errors.append({"source_file": src, "resource_path": row["resource_path"],
                                   "error": f"{type(exc).__name__}: {exc}"})
            continue
        try:
            parsed = parse_postscript(data)
        except Exception as exc:
            parse_errors.append({"source_file": src, "resource_path": row["resource_path"],
                                 "source_payload_sha256": digest, "error": f"{type(exc).__name__}: {exc}"})
            continue
        prior = blobs.get(digest)
        if prior is not None and prior != data:
            parse_errors.append({"source_file": src, "resource_path": row["resource_path"],
                                 "source_payload_sha256": digest, "error": "SHA-256 collision with unequal bytes"})
            continue
        blobs[digest] = data
        records.append({"source_file": src, "source_module_sha256": modules[src],
                        "resource_path": row["resource_path"], "source_payload_size": len(data),
                        "source_payload_sha256": digest, **parsed})
    out_root.mkdir(parents=True, exist_ok=True)
    payload_dir = out_root / "payloads"
    payload_dir.mkdir()
    payload_rows = []
    for digest, data in sorted(blobs.items()):
        p = payload_dir / f"{digest}.ps"
        p.write_bytes(data)
        readback = p.read_bytes()
        if readback != data or sha256(readback) != digest:
            payload_errors.append({"file": p.as_posix(), "error": "exported raw payload readback mismatch"})
        payload_rows.append({"file": p.relative_to(out_root).as_posix(), "size": len(readback), "sha256": sha256(readback)})
    rust = ["// Exact PostScript PE resource bytes with source provenance; no PostScript execution is implied.",
            "#[derive(Clone, Copy, Debug)]", "pub struct PePostScriptResource { pub source_file: &'static str, pub resource_path: &'static str, pub source_module_sha256: &'static str, pub payload_sha256: &'static str, pub bytes: &'static [u8] }", "pub static RESOURCES: &[PePostScriptResource] = &[" ]
    for row in records:
        rust.append("    PePostScriptResource { source_file: %s, resource_path: %s, source_module_sha256: %s, payload_sha256: %s, bytes: include_bytes!(%s) }," % (
            rust_string(row["source_file"]), rust_string("/".join(row["resource_path"])),
            rust_string(row["source_module_sha256"]), rust_string(row["source_payload_sha256"]),
            rust_string("payloads/" + row["source_payload_sha256"] + ".ps")))
    rust.extend(["];"])
    (out_root / "ps_resources.rs").write_text("\n".join(rust) + "\n", encoding="utf-8", newline="\n")
    report = {"schema": "pe-resource-postscript-index-v1", "source_root": str(source_root),
              "raw_payload_root": str(raw_root), "coverage_report": str(args.coverage.resolve()),
              "resource_types": sorted(requested), "selected_resource_leaf_count": len(selected),
              "source_modules_hash_verified": len(modules), "source_module_errors": module_errors,
              "source_module_error_count": len(module_errors), "payload_integrity_errors": payload_errors,
              "payload_integrity_error_count": len(payload_errors), "parse_errors": parse_errors,
              "parse_error_count": len(parse_errors), "indexed_resource_count": len(records),
              "unique_payload_count": len(blobs), "output_payloads": payload_rows,
              "rust_source": str((out_root / "ps_resources.rs").resolve()),
              "rust_source_sha256": sha256((out_root / "ps_resources.rs").read_bytes()),
              "resources": records,
              "scope": "ASCII PostScript lexical span/comment indexing and exact raw payload/Rust byte bindings only; no PostScript interpreter, PDF renderer, or AutoCAD behavior is implemented."}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if module_errors or payload_errors or parse_errors or len(records) != len(selected):
        return 1
    print(json.dumps({k: report[k] for k in ("selected_resource_leaf_count", "source_modules_hash_verified", "indexed_resource_count", "unique_payload_count", "parse_error_count", "rust_source_sha256")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
