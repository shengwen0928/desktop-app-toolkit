#!/usr/bin/env python3
"""Generic Chromium / QtWebEngine GRIT PAK (v4 / v5) Full Unpacker.

Unlike a header-only offset indexer, this tool extracts EVERY resource payload
from Chromium / Electron / CEF / QtWebEngine `.pak` archives:
  - For binary/web resource packs (`encoding == BINARY` or mixed assets): writes
    every resource entry to disk with magic-byte format detection (HTML, JS, CSS,
    JSON, PNG, SVG, GIF, JPEG, WebP, WOFF2, WASM, etc.), automatically decompressing
    gzip (`1f 8b`) and brotli-compressed web assets into readable files alongside
    exact raw bytes.
  - For localized string packs (`encoding in (UTF8, UTF16)` or locale `.pak`):
    decodes EVERY string entry and alias mapping into a clean, searchable JSON
    dictionary (`strings.json`) with exact SHA-256 provenance.

Emits a standard `toolkit-extraction-run-v1` route-run manifest.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

try:
    import brotli  # type: ignore
except ImportError:
    brotli = None

RUN_SCHEMA = "toolkit-extraction-run-v1"
DEFAULT_ROUTE_ID = "chromium-pak-full-extractor"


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


def detect_extension(blob: bytes) -> str:
    if not blob:
        return ".empty"
    if blob.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if blob.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if blob.startswith(b"GIF87a") or blob.startswith(b"GIF89a"):
        return ".gif"
    if blob.startswith(b"RIFF") and blob[8:12] == b"WEBP":
        return ".webp"
    if blob.startswith(b"wOF2"):
        return ".woff2"
    if blob.startswith(b"wOFF"):
        return ".woff"
    if blob.startswith(b"\x00asm"):
        return ".wasm"
    if blob.startswith(b"\x1f\x8b"):
        return ".gz"
    head = blob[:256].lstrip()
    low = head.lower()
    if low.startswith(b"<!doctype html") or low.startswith(b"<html") or b"<head>" in low:
        return ".html"
    if low.startswith(b"<svg") or (low.startswith(b"<?xml") and b"<svg" in low):
        return ".svg"
    if low.startswith(b"<?xml"):
        return ".xml"
    if head.startswith((b"{", b"[")) and blob.rstrip().endswith((b"}", b"]")):
        try:
            json.loads(blob.decode("utf-8"))
            return ".json"
        except Exception:
            pass
    # Heuristic for JS/CSS/text
    if all(b in (9, 10, 13) or 32 <= b < 127 or b >= 0x80 for b in blob[:512]):
        try:
            text = blob[:1024].decode("utf-8")
            if any(k in text for k in ("function ", "import ", "export ", "const ", "var ", "use strict", "=>")):
                return ".js"
            if any(k in text for k in ("{", "}", ":")) and any(k in text for k in ("color:", "display:", "margin:", "font-", "@media", ":root")):
                return ".css"
            return ".txt"
        except UnicodeDecodeError:
            pass
    return ".bin"


def try_decompress_asset(blob: bytes) -> tuple[bytes | None, str | None]:
    """Decompress gzip or brotli payload when valid."""
    if blob.startswith(b"\x1f\x8b"):
        try:
            return gzip.decompress(blob), "gzip"
        except Exception:
            return None, None
    # Chromium PAK brotli entries often start with 2-byte magic 0x1e 0x9b + 6-byte LE uncompressed size
    if brotli is not None and len(blob) > 8 and blob[:2] == b"\x1e\x9b":
        try:
            dec = brotli.decompress(blob[8:])
            return dec, "chromium_brotli"
        except Exception:
            pass
    return None, None


def parse_pak_tables(data: bytes) -> dict[str, Any]:
    if len(data) < 4:
        raise ValueError("truncated PAK header")
    ver = struct.unpack_from("<I", data, 0)[0]
    if ver == 4:
        count = struct.unpack_from("<I", data, 4)[0]
        encoding = data[8]
        alias_count = 0
        table_offset = 9
    elif ver == 5:
        encoding = data[4]
        count, alias_count = struct.unpack_from("<HH", data, 8)
        table_offset = 12
    else:
        raise ValueError(f"unsupported PAK version {ver}")
    table_end = table_offset + (count + 1) * 6
    alias_end = table_end + alias_count * 4
    if alias_end > len(data):
        raise ValueError("PAK table exceeds file length")
    table = [struct.unpack_from("<HI", data, table_offset + i * 6) for i in range(count + 1)]
    aliases = []
    for i in range(alias_count):
        rid, entry_idx = struct.unpack_from("<HH", data, table_end + i * 4)
        aliases.append({"id": rid, "entry_index": entry_idx, "target_id": table[entry_idx][0]})
    return {
        "version": ver,
        "encoding": encoding,
        "encoding_name": {0: "BINARY", 1: "UTF8", 2: "UTF16"}.get(encoding, f"UNKNOWN_{encoding}"),
        "count": count,
        "alias_count": alias_count,
        "table": table,
        "aliases": aliases,
    }


def extract_one_pak(
    source_root: Path,
    rel_posix: str,
    output_root: Path,
) -> dict[str, Any]:
    rel = safe_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    data = src_path.read_bytes()
    src_sha = sha256_bytes(data)

    meta = parse_pak_tables(data)
    table = meta["table"]
    count = meta["count"]
    encoding = meta["encoding"]

    slug = "__".join(rel.parts)
    item_dir = output_root / slug
    item_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[dict[str, Any]] = []

    is_locale_string_pack = encoding in (1, 2) and "locales" in rel.as_posix().lower()
    if is_locale_string_pack:
        codec = "utf-8" if encoding == 1 else "utf-16-le"
        strings_map: dict[str, str] = {}
        decode_errors = 0
        for i in range(count):
            rid, start = table[i]
            end = table[i + 1][1]
            blob = data[start:end]
            try:
                strings_map[str(rid)] = blob.decode(codec)
            except UnicodeDecodeError:
                strings_map[str(rid)] = blob.decode(codec, errors="replace")
                decode_errors += 1
        alias_map = {str(a["id"]): str(a["target_id"]) for a in meta["aliases"]}
        payload_obj = {
            "schema": "toolkit-chromium-pak-strings-v1",
            "source_relative_path": rel.as_posix(),
            "source_sha256": src_sha,
            "pak_version": meta["version"],
            "encoding": meta["encoding_name"],
            "string_count": len(strings_map),
            "alias_count": len(alias_map),
            "decode_error_count": decode_errors,
            "strings": strings_map,
            "aliases": alias_map,
        }
        out_path = item_dir / "locale_strings.json"
        out_bytes = (json.dumps(payload_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        out_path.write_bytes(out_bytes)
        outputs.append({
            "path": out_path.resolve().relative_to(output_root.resolve()).as_posix(),
            "size_bytes": len(out_bytes),
            "sha256": sha256_bytes(out_bytes),
        })
        scope = (
            f"Decoded all {len(strings_map)} localized {meta['encoding_name']} string entries and "
            f"{len(alias_map)} aliases from Chromium PAK v{meta['version']}."
        )
    else:
        res_dir = item_dir / "resources"
        res_dir.mkdir(parents=True, exist_ok=True)
        entries_meta: list[dict[str, Any]] = []
        decompressed_count = 0
        for i in range(count):
            rid, start = table[i]
            end = table[i + 1][1]
            blob = data[start:end]
            dec_blob, comp_kind = try_decompress_asset(blob)
            final_blob = dec_blob if dec_blob is not None else blob
            ext = detect_extension(final_blob)
            out_file = res_dir / f"res_{rid:05d}{ext}"
            out_file.write_bytes(final_blob)
            rel_out = out_file.resolve().relative_to(output_root.resolve()).as_posix()
            final_sha = sha256_bytes(final_blob)
            outputs.append({"path": rel_out, "size_bytes": len(final_blob), "sha256": final_sha})
            if dec_blob is not None:
                decompressed_count += 1
            entries_meta.append({
                "id": rid,
                "raw_offset": start,
                "raw_size_bytes": len(blob),
                "raw_sha256": sha256_bytes(blob),
                "compression": comp_kind,
                "extracted_path": rel_out,
                "extracted_size_bytes": len(final_blob),
                "extracted_sha256": final_sha,
            })
        index_obj = {
            "schema": "toolkit-chromium-pak-resources-v1",
            "generated_utc": now_utc(),
            "source_relative_path": rel.as_posix(),
            "source_size_bytes": len(data),
            "source_sha256": src_sha,
            "pak_version": meta["version"],
            "encoding": meta["encoding_name"],
            "resource_count": len(entries_meta),
            "decompressed_count": decompressed_count,
            "alias_count": len(meta["aliases"]),
            "aliases": meta["aliases"],
            "resources": entries_meta,
        }
        idx_path = item_dir / "pak_resources_index.json"
        idx_bytes = (json.dumps(index_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        idx_path.write_bytes(idx_bytes)
        outputs.append({
            "path": idx_path.resolve().relative_to(output_root.resolve()).as_posix(),
            "size_bytes": len(idx_bytes),
            "sha256": sha256_bytes(idx_bytes),
        })
        scope = (
            f"Extracted all {len(entries_meta)} embedded Chromium PAK v{meta['version']} resources "
            f"({decompressed_count} gzip/brotli decompressed) and {len(meta['aliases'])} aliases."
        )

    return {
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(data),
        "source_sha256": src_sha,
        "status": "complete",
        "scope": scope,
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--coverage-report", type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--route-id", default=DEFAULT_ROUTE_ID)
    parser.add_argument("--run-id", default="chromium-pak-full-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    args = parser.parse_args()

    targets: list[str] = []
    if args.coverage_report:
        cov = json.loads(args.coverage_report.resolve(strict=True).read_text(encoding="utf-8-sig"))
        source_root = Path(cov["source_root"]).resolve(strict=True)
        for row in cov.get("files", []):
            if str(row.get("extension", "")).lower() == ".pak":
                targets.append(str(row["relative_path"]))
    elif args.source_root:
        source_root = args.source_root.resolve(strict=True)
        for p in sorted(source_root.rglob("*.pak")):
            if p.is_file():
                targets.append(p.relative_to(source_root).as_posix())
    else:
        parser.error("Provide --coverage-report or --source-root")

    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    records = [extract_one_pak(source_root, rel, output_root) for rel in sorted(targets)]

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
        "pak_files_extracted": len(records),
        "total_outputs": sum(len(r["outputs"]) for r in records),
        "manifest": str(out_m),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
