#!/usr/bin/env python3
"""Generic Repeating-Key XOR Obfuscated Text / Mapfile Cryptanalytic Decoder.

Automatically detects repeating XOR key lengths in obfuscated text/CSV/mapfiles
(such as Autodesk `.mlm` telemetry/migration mapfiles or similar desktop configs)
by combining CRLF low-byte pair spacing GCD analysis with per-position printable
character scoring, validates 100% printable UTF-8/ASCII plaintext output, parses
structured CSV/record rows, and emits a `toolkit-extraction-run-v1` manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

RUN_SCHEMA = "toolkit-extraction-run-v1"
DEFAULT_ROUTE_ID = "xor-obfuscated-text-decoder"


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


def recover_repeating_xor_key(data: bytes, max_key_len: int = 64) -> tuple[bytes, float]:
    """Recover the repeating XOR key for an obfuscated ASCII/UTF-8 text file."""
    best_key = b""
    best_score = -1.0

    # Candidate lengths: prioritize GCDs of repeated low-byte pairs + full sweep 1..max_key_len
    low_pairs: dict[tuple[int, int], list[int]] = {}
    for i in range(len(data) - 1):
        if data[i] < 0x20 and data[i + 1] < 0x20:
            low_pairs.setdefault((data[i], data[i + 1]), []).append(i)

    gcd_votes: Counter[int] = Counter()
    for positions in low_pairs.values():
        if len(positions) >= 2:
            diffs = [positions[j + 1] - positions[j] for j in range(len(positions) - 1)]
            g = 0
            for d in diffs:
                g = math.gcd(g, d)
            if 1 <= g <= max_key_len:
                gcd_votes[g] += len(positions)

    candidate_lengths = [k for k, _ in gcd_votes.most_common(6)] + list(range(1, max_key_len + 1))
    seen_lens: set[int] = set()

    for klen in candidate_lengths:
        if klen in seen_lens:
            continue
        seen_lens.add(klen)
        key_bytes = bytearray(klen)
        # First pass: CRLF vote per residue mod klen
        crlf_votes = [Counter() for _ in range(klen)]
        for i in range(len(data) - 1):
            if data[i] < 0x20 and data[i + 1] < 0x20:
                crlf_votes[i % klen][data[i] ^ 0x0D] += 1
                crlf_votes[(i + 1) % klen][data[i + 1] ^ 0x0A] += 1

        for pos in range(klen):
            if crlf_votes[pos]:
                key_bytes[pos] = crlf_votes[pos].most_common(1)[0][0]
            else:
                # Fallback: pick byte maximizing printable ASCII ratio for this column
                col = data[pos::klen]
                best_b = 0
                best_c = -1
                for cand in range(256):
                    c = sum(1 for v in col if (32 <= (v ^ cand) < 127) or (v ^ cand) in (9, 10, 13))
                    if c > best_c:
                        best_c = c
                        best_b = cand
                key_bytes[pos] = best_b

        dec = bytes(data[i] ^ key_bytes[i % klen] for i in range(len(data)))
        printable = sum(1 for c in dec if (32 <= c < 127) or c in (9, 10, 13))
        ratio = printable / max(len(dec), 1)
        if ratio > best_score:
            best_score = ratio
            best_key = bytes(key_bytes)
        if ratio == 1.0:
            break

    return best_key, best_score


def decode_one(source_root: Path, rel_posix: str, output_root: Path, explicit_key_hex: str | None) -> dict[str, Any]:
    rel = safe_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    raw = src_path.read_bytes()
    src_sha = sha256_bytes(raw)

    if explicit_key_hex:
        key = bytes.fromhex(explicit_key_hex)
        dec = bytes(raw[i] ^ key[i % len(key)] for i in range(len(raw)))
        score = sum(1 for c in dec if (32 <= c < 127) or c in (9, 10, 13)) / max(len(dec), 1)
    else:
        key, score = recover_repeating_xor_key(raw)
        dec = bytes(raw[i] ^ key[i % len(key)] for i in range(len(raw)))

    if score < 0.99:
        raise ValueError(f"XOR key recovery did not achieve printable plaintext for {rel_posix} (score={score:.4f})")

    text = dec.decode("utf-8", errors="strict")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    record_types: Counter[str] = Counter()
    parsed_rows: list[list[str]] = []
    for ln in lines:
        parts = [p.strip() for p in ln.split(",")]
        parsed_rows.append(parts)
        if parts:
            record_types[parts[0]] += 1

    slug = "__".join(rel.parts)
    item_dir = output_root / slug
    item_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[dict[str, Any]] = []

    txt_path = item_dir / f"{src_path.stem}.decoded.txt"
    txt_bytes = text.encode("utf-8")
    txt_path.write_bytes(txt_bytes)
    outputs.append({
        "path": txt_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(txt_bytes),
        "sha256": sha256_bytes(txt_bytes),
    })

    index_obj = {
        "schema": "toolkit-xor-obfuscated-text-v1",
        "generated_utc": now_utc(),
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "recovered_key_length": len(key),
        "recovered_key_hex": key.hex(),
        "printable_ratio": score,
        "line_count": len(lines),
        "record_type_counts": dict(sorted(record_types.items())),
        "rows_sample": parsed_rows[:50],
    }
    idx_path = item_dir / "decoded_index.json"
    idx_bytes = (json.dumps(index_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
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
        "scope": (
            f"Recovered {len(key)}-byte repeating XOR key (printable_ratio={score:.4f}) and decoded "
            f"{len(lines)} structured plaintext lines."
        ),
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--coverage-report", type=Path)
    parser.add_argument("--extensions", default=".mlm")
    parser.add_argument("--key-hex", help="Optional explicit repeating XOR key in hex")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--route-id", default=DEFAULT_ROUTE_ID)
    parser.add_argument("--run-id", default="xor-mapfile-decode-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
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
    records = [decode_one(source_root, rel, output_root, args.key_hex) for rel in sorted(targets)]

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
    print(json.dumps({"run_id": args.run_id, "files_decoded": len(records), "manifest": str(out_m)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
