#!/usr/bin/env python3
"""Generic BitRock InstallBuilder / Raw-Deflate `.dat` Container Extractor.

Decompresses raw-deflate / zlib-framed `.dat` metadata containers (such as
BitRock InstallBuilder `uninstall.dat` / `Remove*.dat` prefixed with a 1-byte
format marker `0x01` followed by raw deflate stream `wbits=-15`), auto-detects
UTF-8 / UTF-16LE XML text, and writes decoded payloads with SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def try_decompress(raw: bytes) -> tuple[bytes, int, int]:
    for off in (1, 0, 2, 4):
        if off >= len(raw):
            continue
        for wbits in (-15, 15, 31):
            try:
                dec = zlib.decompress(raw[off:], wbits)
                if dec:
                    return dec, off, wbits
            except zlib.error:
                continue
    raise ValueError("Unable to decompress payload with standard raw-deflate/zlib/gzip framing")


def extract_one_dat(src: Path, out_dir: Path) -> dict[str, Any]:
    raw = src.read_bytes()
    src_sha = sha256_bytes(raw)
    dec, off, wbits = try_decompress(raw)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Detect UTF-16LE vs UTF-8 XML/text
    if len(dec) >= 4 and dec[1] == 0 and dec[3] == 0:
        text = dec.decode("utf-16-le", errors="replace")
        encoding = "utf-16-le"
    else:
        text = dec.decode("utf-8", errors="replace")
        encoding = "utf-8"

    ext = ".xml" if text.lstrip().startswith("<") else ".txt"
    out_raw = out_dir / f"{src.stem}.decompressed.bin"
    out_txt = out_dir / f"{src.stem}.decoded{ext}"
    out_raw.write_bytes(dec)
    utf8_bytes = text.encode("utf-8")
    out_txt.write_bytes(utf8_bytes)

    return {
        "source_path": str(src),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "offset": off,
        "wbits": wbits,
        "detected_encoding": encoding,
        "decompressed_size_bytes": len(dec),
        "decompressed_sha256": sha256_bytes(dec),
        "decoded_text_path": str(out_txt),
        "decoded_text_sha256": sha256_bytes(utf8_bytes),
        "status": "complete",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", required=True, help="One or more .dat files to decompress")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()

    out_dir = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    records = []
    errors = []
    for p in args.input:
        try:
            records.append(extract_one_dat(p.resolve(strict=True), out_dir))
        except Exception as exc:
            errors.append({"source_path": str(p), "error": str(exc)})

    summary = {
        "schema": "toolkit-deflate-dat-extract-v1",
        "generated_utc": now_utc(),
        "output_dir": str(out_dir),
        "files_extracted": len(records),
        "errors": errors,
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "records"}, ensure_ascii=False, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
