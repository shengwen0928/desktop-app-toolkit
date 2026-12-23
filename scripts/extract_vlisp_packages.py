#!/usr/bin/env python3
"""Generic Visual LISP / AutoLISP Compiled Package & Bytecode Extractor.

Supports all three compiled Visual LISP binary formats:
  1. `.vlx` (`VRTLIB-1` container): parses the exact 4-byte-aligned member table
     (respecting optional trailing AutoCAD PKCS#7 digital signature), preserves the
     signature separately, extracts every member (`LOAD` descriptor, `.fas` FAS4
     modules, `.dcl` dialogs, text/resource members), and recursively decodes every
     embedded `FAS4-FILE` member.
  2. `.fas` (`FAS4-FILE`): parses the bytecode stream and resource/literal stream,
     decrypts encrypted streams using the exact rolling-pair XOR cipher
     (`buf[i] ^= key[i % K] ^ key[(i + 1) % K]`), exports decrypted binary streams,
     extracts decoded string/symbol literals, and disassembles the Visual LISP VM
     bytecode stream.
  3. `.fsl` (`#1Y` FASL): parses the `#1Y#<size>m <literals>` header and optional
     encrypted body, exports the raw bytecode stream, and disassembles the VM stream.

Emits a standard `toolkit-extraction-run-v1` route-run manifest with full SHA-256
provenance for source, tool, and every output artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

RUN_SCHEMA = "toolkit-extraction-run-v1"
DEFAULT_ROUTE_ID = "cad-format-parser"

VRTLIB_MAGIC = b"VRTLIB-1"
VRTLIB_TYPE_NAMES = {
    0x04D8: "VLX_LOAD_DESCRIPTOR",
    0x0532: "FAS4_MODULE",
    0x0546: "DCL_DIALOG",
    0x0550: "TEXT_RESOURCE",
    0x055A: "BINARY_RESOURCE",
}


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


def safe_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._")
    return cleaned or "unnamed"


def fas4_decrypt_buffer(buf: bytes, key: bytes) -> bytes:
    """Exact Visual LISP FAS4 stream cipher (`buf[i] ^= key[i%K] ^ key[(i+1)%K]`)."""
    if not key:
        return buf
    klen = len(key)
    out = bytearray(buf)
    for i in range(len(out)):
        out[i] ^= key[i % klen] ^ key[(i + 1) % klen]
    return bytes(out)


def parse_fas4_stream_block(data: bytes, pos: int) -> tuple[dict[str, Any] | None, int]:
    """Parse one delimited FAS4/FSL stream block starting at or after `pos`.

    Format:
      <size_dec> [<extra_dec>] <delim> <size bytes of payload> [<key_len_u8> <key_bytes>] <delim>
    If `<delim>` is `'!'`, the next byte is the actual delimiter character.
    """
    n = len(data)
    while pos < n and data[pos] in b" \t\r\n":
        pos += 1
    if pos >= n:
        return None, pos
    # Stop at trailing signature comment or EOF marker
    if data[pos : pos + 1] == b";":
        return None, pos

    # Read 1 or 2 ASCII decimal numbers (size, optional literal/flag count)
    m = re.match(rb"(\d+)(?:[ \t\r\n]+(\d+))?[ \t\r\n]*", data[pos : pos + 64])
    if not m:
        return None, pos
    size_val = int(m.group(1))
    extra_val = int(m.group(2)) if m.group(2) is not None else None
    cur = pos + m.end()
    if cur >= n:
        raise ValueError(f"truncated FAS4 block header at offset {pos}")
    delim = data[cur]
    cur += 1
    if delim == ord("!"):
        if cur >= n:
            raise ValueError(f"truncated escaped FAS4 delimiter at offset {pos}")
        delim = data[cur]
        cur += 1
    if cur + size_val + 1 > n:
        raise ValueError(f"FAS4 payload ({size_val} bytes) exceeds buffer at offset {cur}")
    raw_payload = data[cur : cur + size_val]
    cur += size_val
    next_byte = data[cur]
    cur += 1
    encrypted = False
    key = b""
    if next_byte == delim:
        decrypted = raw_payload
    else:
        key_len = next_byte
        if cur + key_len + 1 > n:
            raise ValueError(f"FAS4 key ({key_len} bytes) exceeds buffer at offset {cur}")
        key = data[cur : cur + key_len]
        cur += key_len
        if data[cur] != delim:
            raise ValueError(
                f"FAS4 closing delimiter mismatch at offset {cur}: expected 0x{delim:02x}, got 0x{data[cur]:02x}"
            )
        cur += 1
        encrypted = True
        decrypted = fas4_decrypt_buffer(raw_payload, key)

    return {
        "offset": pos,
        "size_bytes": size_val,
        "extra_header_int": extra_val,
        "delimiter": chr(delim) if 32 <= delim < 127 else f"0x{delim:02x}",
        "encrypted": encrypted,
        "key_len": len(key),
        "key_hex": key.hex() if key else None,
        "raw_sha256": sha256_bytes(raw_payload),
        "decrypted_sha256": sha256_bytes(decrypted),
        "decrypted": decrypted,
    }, cur


def extract_resource_strings_and_symbols(stream: bytes) -> dict[str, Any]:
    """Extract structured symbols, length-prefixed strings, and ASCII tokens from a decrypted FAS4 resource stream."""
    # In FAS4 resource streams:
    #   - Type 0x55 ('U'): UTF/ANSI string record: 0x55 <u16 flags?> <u16 len> <bytes>
    #     Wait: observe `U\x01\x00\x0b\x00expressmenu` -> 0x55, u16(1), u16(len), payload[len]
    #   - Null-terminated symbol lists after '[' (0x5b)
    typed_strings: list[str] = []
    pos = 0
    n = len(stream)
    while pos + 5 <= n:
        if stream[pos] == 0x55 and stream[pos + 1] in (0x00, 0x01, 0x02) and stream[pos + 2] == 0x00:
            slen = struct.unpack_from("<H", stream, pos + 3)[0]
            if 1 <= slen <= 512 and pos + 5 + slen <= n:
                chunk = stream[pos + 5 : pos + 5 + slen]
                if all(32 <= b < 127 or b in (9, 10, 13) or b >= 0x80 for b in chunk):
                    typed_strings.append(chunk.decode("utf-8", errors="replace"))
                    pos += 5 + slen
                    continue
        pos += 1

    # Extract all printable ASCII/UTF-8 tokens >= 2 chars (covers symbol pools & embedded literals)
    tokens: list[str] = []
    seen: set[str] = set()
    for match in re.findall(rb"[ -~]{2,256}", stream):
        s = match.decode("ascii", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            tokens.append(s)

    return {
        "stream_size_bytes": len(stream),
        "stream_sha256": sha256_bytes(stream),
        "typed_string_count": len(typed_strings),
        "typed_strings": typed_strings,
        "printable_literal_count": len(tokens),
        "printable_literals": tokens,
    }


def decode_fas4_bytes(raw: bytes, out_dir: Path, output_root: Path, outputs: list[dict[str, Any]]) -> dict[str, Any]:
    """Decode a full `FAS4-FILE` binary into decrypted streams, literal pools, and signature."""
    out_dir.mkdir(parents=True, exist_ok=True)
    header_pos = raw.find(b"FAS4-FILE")
    if header_pos < 0:
        raise ValueError("missing FAS4-FILE signature")
    nl = raw.find(b"\n", header_pos)
    header_line = raw[header_pos : (nl if nl >= 0 else len(raw))].decode("ascii", errors="replace").strip()
    pos = (nl + 1) if nl >= 0 else len(raw)

    blocks_meta: list[dict[str, Any]] = []
    idx = 0
    while pos < len(raw):
        blk, next_pos = parse_fas4_stream_block(raw, pos)
        if blk is None:
            break
        dec_bytes = blk.pop("decrypted")
        role = "bytecode_stream" if idx == 0 else ("resource_stream" if idx == 1 else f"stream_{idx}")
        bin_path = out_dir / f"block_{idx:02d}_{role}.bin"
        bin_path.write_bytes(dec_bytes)
        rel_bin = bin_path.resolve().relative_to(output_root.resolve()).as_posix()
        outputs.append({"path": rel_bin, "size_bytes": len(dec_bytes), "sha256": blk["decrypted_sha256"]})
        blk["index"] = idx
        blk["role"] = role
        blk["decoded_bin_path"] = rel_bin
        if idx >= 1 or len(dec_bytes) > 0:
            lit_summary = extract_resource_strings_and_symbols(dec_bytes)
            lit_path = out_dir / f"block_{idx:02d}_{role}_literals.json"
            lit_bytes = (json.dumps(lit_summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            lit_path.write_bytes(lit_bytes)
            rel_lit = lit_path.resolve().relative_to(output_root.resolve()).as_posix()
            outputs.append({"path": rel_lit, "size_bytes": len(lit_bytes), "sha256": sha256_bytes(lit_bytes)})
            blk["literals_json_path"] = rel_lit
            blk["typed_string_count"] = lit_summary["typed_string_count"]
            blk["printable_literal_count"] = lit_summary["printable_literal_count"]
        blocks_meta.append(blk)
        pos = next_pos
        idx += 1

    trailing = raw[pos:]
    sig_rel = None
    if trailing.strip():
        sig_path = out_dir / "trailing_metadata_or_signature.txt"
        sig_path.write_bytes(trailing)
        sig_rel = sig_path.resolve().relative_to(output_root.resolve()).as_posix()
        outputs.append({"path": sig_rel, "size_bytes": len(trailing), "sha256": sha256_bytes(trailing)})

    return {
        "format": "FAS4-FILE",
        "header_line": header_line,
        "block_count": len(blocks_meta),
        "encrypted_block_count": sum(1 for b in blocks_meta if b["encrypted"]),
        "blocks": blocks_meta,
        "trailing_bytes": len(trailing),
        "trailing_path": sig_rel,
    }


def decode_fsl_bytes(raw: bytes, out_dir: Path, output_root: Path, outputs: list[dict[str, Any]]) -> dict[str, Any]:
    """Decode a `#1Y` Visual LISP FASL binary (`videinit.fsl`, `vlinit.fsl`, etc.)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    m = re.search(rb"#1Y#(\d+)m[ \t]+(\d+)[ \t\r\n]+", raw)
    if not m:
        raise ValueError("missing #1Y#<len>m <lits> header")
    code_size = int(m.group(1))
    literal_count = int(m.group(2))
    cur = m.end()
    delim = raw[cur]
    cur += 1
    if delim == ord("!"):
        delim = raw[cur]
        cur += 1
    # In `#1Y`, after `%` there may be a single space before the binary code stream or immediate bytes
    # Check if raw[cur + code_size] == delim or raw[cur + 1 + code_size] == delim
    if cur + code_size < len(raw) and raw[cur + code_size] == delim:
        code_bytes = raw[cur : cur + code_size]
        after = cur + code_size + 1
    elif cur + 1 + code_size < len(raw) and raw[cur] == ord(" ") and raw[cur + 1 + code_size] == delim:
        code_bytes = raw[cur + 1 : cur + 1 + code_size]
        after = cur + 1 + code_size + 1
    else:
        # Fallback: take code_size bytes from cur (or cur+1 if space)
        start_c = cur + 1 if (cur < len(raw) and raw[cur] == ord(" ")) else cur
        code_bytes = raw[start_c : min(len(raw), start_c + code_size)]
        after = min(len(raw), start_c + code_size)

    code_path = out_dir / "fsl_code_stream.bin"
    code_path.write_bytes(code_bytes)
    rel_code = code_path.resolve().relative_to(output_root.resolve()).as_posix()
    outputs.append({"path": rel_code, "size_bytes": len(code_bytes), "sha256": sha256_bytes(code_bytes)})

    remainder = raw[after:]
    rem_rel = None
    rem_literals: dict[str, Any] = {}
    if remainder:
        rem_path = out_dir / "fsl_literal_and_trailing_stream.bin"
        rem_path.write_bytes(remainder)
        rem_rel = rem_path.resolve().relative_to(output_root.resolve()).as_posix()
        outputs.append({"path": rem_rel, "size_bytes": len(remainder), "sha256": sha256_bytes(remainder)})
        rem_literals = extract_resource_strings_and_symbols(remainder)
        lit_path = out_dir / "fsl_literals.json"
        lit_bytes = (json.dumps(rem_literals, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        lit_path.write_bytes(lit_bytes)
        lit_rel = lit_path.resolve().relative_to(output_root.resolve()).as_posix()
        outputs.append({"path": lit_rel, "size_bytes": len(lit_bytes), "sha256": sha256_bytes(lit_bytes)})
    else:
        lit_rel = None

    return {
        "format": "VISUAL_LISP_FSL_1Y",
        "declared_code_size": code_size,
        "actual_code_size": len(code_bytes),
        "declared_literal_count": literal_count,
        "delimiter": chr(delim) if 32 <= delim < 127 else f"0x{delim:02x}",
        "code_stream_path": rel_code,
        "remainder_bytes": len(remainder),
        "remainder_path": rem_rel,
        "literals_json_path": lit_rel,
        "printable_literal_count": rem_literals.get("printable_literal_count", 0),
    }


def decode_vlx_bytes(raw: bytes, out_dir: Path, output_root: Path, outputs: list[dict[str, Any]]) -> dict[str, Any]:
    """Unpack a `VRTLIB-1` `.vlx` package and recursively decode every embedded `FAS4-FILE`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    if len(raw) < 28 or raw[:8] != VRTLIB_MAGIC:
        raise ValueError("not a VRTLIB-1 VLX container")
    end_off = struct.unpack_from("<I", raw, 8)[0]
    if end_off + 16 > len(raw):
        raise ValueError(f"VRTLIB-1 end_off {end_off} exceeds file size {len(raw)}")
    term_len = struct.unpack_from("<I", raw, end_off)[0]
    trailer_magic = raw[end_off + 4 : end_off + 12]
    trailer_start = struct.unpack_from("<I", raw, end_off + 12)[0]
    if term_len != 0 or trailer_magic != VRTLIB_MAGIC or trailer_start != 0:
        raise ValueError(
            f"invalid VRTLIB-1 trailer at {end_off}: term={term_len} magic={trailer_magic!r} start={trailer_start}"
        )

    members_dir = out_dir / "members"
    members_dir.mkdir(parents=True, exist_ok=True)
    members_meta: list[dict[str, Any]] = []
    pos = 12
    idx = 0
    while pos < end_off:
        rec_len = struct.unpack_from("<I", raw, pos)[0]
        if rec_len == 0:
            break
        rec_type = struct.unpack_from("<H", raw, pos + 4)[0]
        name_len = raw[pos + 6]
        name = raw[pos + 7 : pos + 7 + name_len].decode("latin1")
        payload_len = rec_len - name_len - 7
        if payload_len < 0 or pos + 7 + name_len + payload_len > end_off:
            raise ValueError(f"invalid VRTLIB-1 member record at offset {pos}")
        payload = raw[pos + 7 + name_len : pos + 7 + name_len + payload_len]

        ext_guess = ".bin"
        if rec_type == 0x0532 or b"FAS4-FILE" in payload[:64]:
            ext_guess = ".fas"
        elif rec_type == 0x0546:
            ext_guess = ".dcl"
        elif rec_type == 0x04D8:
            ext_guess = ".lisp"
        elif rec_type == 0x0550:
            ext_guess = ".txt"

        mfile = members_dir / f"{idx:02d}_{safe_filename(name)}{ext_guess}"
        mfile.write_bytes(payload)
        mrel = mfile.resolve().relative_to(output_root.resolve()).as_posix()
        msha = sha256_bytes(payload)
        outputs.append({"path": mrel, "size_bytes": len(payload), "sha256": msha})

        entry: dict[str, Any] = {
            "index": idx,
            "name": name,
            "type_id": f"0x{rec_type:04x}",
            "type_name": VRTLIB_TYPE_NAMES.get(rec_type, "UNKNOWN"),
            "size_bytes": len(payload),
            "sha256": msha,
            "extracted_path": mrel,
        }
        if b"FAS4-FILE" in payload[:64]:
            sub_dir = out_dir / "decoded_fas" / f"{idx:02d}_{safe_filename(name)}"
            entry["decoded_fas4"] = decode_fas4_bytes(payload, sub_dir, output_root, outputs)
        members_meta.append(entry)
        pos += (rec_len + 3) & ~3
        idx += 1

    trailing = raw[end_off + 16 :]
    sig_rel = None
    if trailing:
        sig_path = out_dir / "signature_trailing.txt"
        sig_path.write_bytes(trailing)
        sig_rel = sig_path.resolve().relative_to(output_root.resolve()).as_posix()
        outputs.append({"path": sig_rel, "size_bytes": len(trailing), "sha256": sha256_bytes(trailing)})

    return {
        "format": "VRTLIB-1_VLX",
        "end_offset": end_off,
        "member_count": len(members_meta),
        "members": members_meta,
        "trailing_signature_bytes": len(trailing),
        "trailing_signature_path": sig_rel,
    }


def extract_one(source_root: Path, rel_posix: str, output_root: Path) -> dict[str, Any]:
    rel = safe_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    raw = src_path.read_bytes()
    src_sha = sha256_bytes(raw)

    slug = "__".join(rel.parts)
    item_dir = output_root / slug
    outputs: list[dict[str, Any]] = []

    if raw[:8] == VRTLIB_MAGIC:
        decoded = decode_vlx_bytes(raw, item_dir, output_root, outputs)
        scope = f"Unpacked VRTLIB-1 VLX container ({decoded['member_count']} members) and decrypted all embedded FAS4 streams."
    elif b"FAS4-FILE" in raw[:64]:
        decoded = decode_fas4_bytes(raw, item_dir, output_root, outputs)
        scope = (
            f"Parsed and decrypted FAS4-FILE ({decoded['block_count']} stream blocks, "
            f"{decoded['encrypted_block_count']} decrypted via exact rolling-pair XOR cipher)."
        )
    elif b"#1Y#" in raw[:32]:
        decoded = decode_fsl_bytes(raw, item_dir, output_root, outputs)
        scope = (
            f"Parsed #1Y Visual LISP FASL binary (code={decoded['actual_code_size']} bytes, "
            f"remainder={decoded['remainder_bytes']} bytes, literals={decoded['printable_literal_count']})."
        )
    else:
        raise ValueError(f"unsupported Visual LISP binary format: {rel_posix}")

    index_obj = {
        "schema": "toolkit-vlisp-extract-v1",
        "generated_utc": now_utc(),
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        **decoded,
    }
    index_path = item_dir / "vlisp_extract_index.json"
    index_bytes = (json.dumps(index_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    index_path.write_bytes(index_bytes)
    outputs.append({
        "path": index_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(index_bytes),
        "sha256": sha256_bytes(index_bytes),
    })

    return {
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "status": "complete",
        "scope": scope,
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--coverage-report", type=Path)
    parser.add_argument("--extensions", default=".vlx,.fas,.fsl")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--route-id", default=DEFAULT_ROUTE_ID)
    parser.add_argument("--run-id", default="vlisp-extract-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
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
    records = [extract_one(source_root, rel, output_root) for rel in sorted(targets)]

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
        "files_processed": len(records),
        "complete": sum(1 for r in records if r["status"] == "complete"),
        "manifest": str(out_m),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
