#!/usr/bin/env python3
"""Generic DirectX Compiled Shader & Effects Extractor / Disassembler.

Supports compiled DirectX shader/effect containers across Direct3D 9, 10, 11, and 12:
  - DXBC containers (`DXBC` magic): parses header, MD5 checksum, chunk table
    (RDEF, ISGN, OSGN, PCSG, SHDR, SHEX, STAT, FX10, SDBG, Aon9, etc.),
    extracts any nested DXBC shader blobs (e.g. inside FX10 chunks), and
    disassembles every shader via Windows `d3dcompiler_47.dll` (`D3DDisassemble`)
    when available.
  - FX11 containers (`0xFEFF2001` magic): parses Effects 11 header, heap strings,
    and all embedded DXBC shader blobs with full disassembly.
  - FX9 containers (`0xFEFF0901` magic): parses D3DX9 Effects 9 container header,
    parameter/technique/pass string table, and every embedded SM1/SM2/SM3 shader
    bytecode object (validated against length prefix and `0x0000FFFF` end token)
    with full disassembly via `D3DDisassemble`.
  - Standalone SM1/SM2/SM3 raw shader bytecode (`0xFFFE0100`..`0xFFFF0300`).

Emits a standard `toolkit-extraction-run-v1` route-run manifest with full SHA-256
provenance for source, tool, and every extracted blob and `.asm` disassembly.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

RUN_SCHEMA = "toolkit-extraction-run-v1"
DEFAULT_ROUTE_ID = "directx-shader-disassembler"
FX9_MAGIC = 0xFEFF0901
FX11_MAGIC = 0xFEFF2001
DXBC_MAGIC = b"DXBC"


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


class D3DDisassembler:
    """Thin ctypes wrapper around Windows system `d3dcompiler_47.dll`."""

    def __init__(self) -> None:
        self._dll = None
        try:
            dll = ctypes.windll.LoadLibrary("d3dcompiler_47.dll")
            dll.D3DDisassemble.argtypes = [
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_uint,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            dll.D3DDisassemble.restype = ctypes.c_long
            self._dll = dll
        except OSError:
            self._dll = None

    @property
    def available(self) -> bool:
        return self._dll is not None

    def disassemble(self, data: bytes) -> tuple[str | None, str | None]:
        if self._dll is None:
            return None, "d3dcompiler_47.dll unavailable on this host"
        blob_ptr = ctypes.c_void_p()
        hr = self._dll.D3DDisassemble(data, len(data), 0, None, ctypes.byref(blob_ptr))
        if hr != 0 or not blob_ptr.value:
            return None, f"D3DDisassemble HRESULT=0x{hr & 0xFFFFFFFF:08x}"
        try:
            vtbl = ctypes.cast(blob_ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
            get_ptr = ctypes.WINFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p)(vtbl[3])
            get_sz = ctypes.WINFUNCTYPE(ctypes.c_size_t, ctypes.c_void_p)(vtbl[4])
            release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtbl[2])
            ptr = get_ptr(blob_ptr)
            sz = get_sz(blob_ptr)
            raw = ctypes.string_at(ptr, sz)
            release(blob_ptr)
            return raw.decode("utf-8", errors="replace"), None
        except Exception as exc:  # pragma: no cover - defensive COM wrapper
            return None, f"ID3DBlob read failed: {exc}"


def parse_dxbc_container(data: bytes, base_offset: int = 0) -> dict[str, Any]:
    if len(data) < 32 or data[:4] != DXBC_MAGIC:
        raise ValueError("not a DXBC container")
    checksum = data[4:20].hex()
    version = struct.unpack_from("<I", data, 20)[0]
    total_size = struct.unpack_from("<I", data, 24)[0]
    chunk_count = struct.unpack_from("<I", data, 28)[0]
    if total_size > len(data) or total_size < 32:
        raise ValueError(f"invalid DXBC total_size {total_size} for buffer {len(data)}")
    if 32 + chunk_count * 4 > total_size:
        raise ValueError("DXBC chunk offset table exceeds total_size")
    chunks: list[dict[str, Any]] = []
    for idx in range(chunk_count):
        off = struct.unpack_from("<I", data, 32 + idx * 4)[0]
        if off + 8 > total_size:
            raise ValueError(f"DXBC chunk {idx} header out of bounds")
        fourcc = data[off : off + 4].decode("ascii", errors="replace")
        csize = struct.unpack_from("<I", data, off + 4)[0]
        if off + 8 + csize > total_size:
            raise ValueError(f"DXBC chunk {fourcc} payload out of bounds")
        payload = data[off + 8 : off + 8 + csize]
        chunks.append({
            "index": idx,
            "fourcc": fourcc,
            "offset": off,
            "size_bytes": csize,
            "sha256": sha256_bytes(payload),
        })
    return {
        "format": "DXBC",
        "offset_in_source": base_offset,
        "version": version,
        "checksum_hex": checksum,
        "total_size": total_size,
        "chunk_count": chunk_count,
        "chunks": chunks,
    }


def find_embedded_dxbc_blobs(data: bytes, start_pos: int = 0) -> list[tuple[int, bytes, dict[str, Any]]]:
    found: list[tuple[int, bytes, dict[str, Any]]] = []
    pos = start_pos
    while pos < len(data):
        idx = data.find(DXBC_MAGIC, pos)
        if idx < 0:
            break
        if idx + 32 <= len(data):
            total_size = struct.unpack_from("<I", data, idx + 24)[0]
            if 32 <= total_size <= len(data) - idx:
                candidate = data[idx : idx + total_size]
                try:
                    meta = parse_dxbc_container(candidate, base_offset=idx)
                    found.append((idx, candidate, meta))
                    pos = idx + total_size
                    continue
                except ValueError:
                    pass
        pos = idx + 4
    return found


def find_d3d9_sm_blobs(data: bytes, disasm: D3DDisassembler) -> list[dict[str, Any]]:
    """Locate SM1/SM2/SM3 shader bytecode blobs inside an FX9 or raw D3D9 binary.

    Validates each candidate against the preceding 4-byte length field (standard
    in D3DX9 compiled FX9 object tables) or exact `0x0000FFFF` termination, and
    advances past each confirmed shader span to avoid matching comment-table copies.
    """
    blobs: list[dict[str, Any]] = []
    pos = 0
    limit = len(data) - 8
    while pos <= limit:
        tok = struct.unpack_from("<I", data, pos)[0]
        hi = tok >> 16
        major = (tok >> 8) & 0xFF
        minor = tok & 0xFF
        if hi in (0xFFFE, 0xFFFF) and major in (1, 2, 3) and minor in (0, 1):
            # Prefer exact FX9 preceding u32 byte-size when present and aligned
            end = None
            if pos >= 4:
                declared_sz = struct.unpack_from("<I", data, pos - 4)[0]
                if 8 <= declared_sz <= len(data) - pos and (declared_sz % 4) == 0:
                    if struct.unpack_from("<I", data, pos + declared_sz - 4)[0] == 0x0000FFFF:
                        end = pos + declared_sz
            if end is None:
                # Walk instruction stream respecting CTAB / comment token skips
                cur = pos + 4
                while cur + 4 <= len(data):
                    w = struct.unpack_from("<I", data, cur)[0]
                    cur += 4
                    if w == 0x0000FFFF:
                        end = cur
                        break
                    if (w & 0xFFFF) == 0xFFFE:  # D3DSIO_COMMENT
                        comment_dwords = (w >> 16) & 0x7FFF
                        cur += comment_dwords * 4
            if end is not None and end > pos + 4:
                raw = data[pos:end]
                asm_text, asm_err = disasm.disassemble(raw)
                if asm_text and "???" not in asm_text:
                    stage = "vs" if hi == 0xFFFE else "ps"
                    blobs.append({
                        "kind": f"d3d9_{stage}_{major}_{minor}",
                        "offset_in_source": pos,
                        "size_bytes": len(raw),
                        "sha256": sha256_bytes(raw),
                        "raw": raw,
                        "asm": asm_text,
                        "asm_error": asm_err,
                    })
                    pos = end
                    continue
        pos += 4
    return blobs


def extract_ascii_identifiers(data: bytes) -> list[str]:
    seen: list[str] = []
    seen_set: set[str] = set()
    for match in re.findall(rb"[A-Za-z_][A-Za-z0-9_.$]{2,80}", data):
        s = match.decode("ascii", errors="ignore")
        if s not in seen_set:
            seen_set.add(s)
            seen.append(s)
    return seen


def extract_one_shader_file(
    source_root: Path,
    rel_posix: str,
    output_root: Path,
    disasm: D3DDisassembler,
) -> dict[str, Any]:
    rel = safe_rel(rel_posix)
    src_path = source_root.joinpath(*rel.parts).resolve(strict=True)
    src_path.relative_to(source_root)
    raw = src_path.read_bytes()
    src_sha = sha256_bytes(raw)

    slug = "__".join(rel.parts)
    item_dir = output_root / slug
    shaders_dir = item_dir / "shaders"
    shaders_dir.mkdir(parents=True, exist_ok=True)

    outputs: list[dict[str, Any]] = []
    shader_entries: list[dict[str, Any]] = []

    magic_u32 = struct.unpack_from("<I", raw, 0)[0] if len(raw) >= 4 else 0
    if raw[:4] == DXBC_MAGIC:
        container_kind = "DXBC_OR_FX10"
        outer_meta = parse_dxbc_container(raw, base_offset=0)
        # Check if outer DXBC itself is a shader or an FX10 container holding nested DXBCs
        nested = find_embedded_dxbc_blobs(raw, start_pos=4)
        targets: list[tuple[str, int, bytes, dict[str, Any]]] = []
        if nested:
            for idx, (off, blob, meta) in enumerate(nested):
                targets.append((f"dxbc_nested_{idx:02d}_off0x{off:x}", off, blob, meta))
        else:
            targets.append(("dxbc_root_00", 0, raw, outer_meta))

        for label, off, blob, meta in targets:
            bin_path = shaders_dir / f"{label}.dxbc"
            bin_path.write_bytes(blob)
            outputs.append({
                "path": bin_path.resolve().relative_to(output_root.resolve()).as_posix(),
                "size_bytes": len(blob),
                "sha256": sha256_bytes(blob),
            })
            asm_text, asm_err = disasm.disassemble(blob)
            asm_rel = None
            if asm_text is not None:
                asm_bytes = asm_text.encode("utf-8")
                asm_path = shaders_dir / f"{label}.asm"
                asm_path.write_bytes(asm_bytes)
                asm_rel = asm_path.resolve().relative_to(output_root.resolve()).as_posix()
                outputs.append({
                    "path": asm_rel,
                    "size_bytes": len(asm_bytes),
                    "sha256": sha256_bytes(asm_bytes),
                })
            shader_entries.append({
                "label": label,
                "offset_in_source": off,
                "size_bytes": len(blob),
                "sha256": sha256_bytes(blob),
                "dxbc": meta,
                "disassembly_path": asm_rel,
                "disassembly_error": asm_err,
            })
        container_meta: dict[str, Any] = {"outer_dxbc": outer_meta}
    elif magic_u32 == FX11_MAGIC:
        container_kind = "FX11"
        header_words = list(struct.unpack_from("<12I", raw, 0)) if len(raw) >= 48 else []
        nested = find_embedded_dxbc_blobs(raw, start_pos=4)
        for idx, (off, blob, meta) in enumerate(nested):
            label = f"fx11_dxbc_{idx:02d}_off0x{off:x}"
            bin_path = shaders_dir / f"{label}.dxbc"
            bin_path.write_bytes(blob)
            outputs.append({
                "path": bin_path.resolve().relative_to(output_root.resolve()).as_posix(),
                "size_bytes": len(blob),
                "sha256": sha256_bytes(blob),
            })
            asm_text, asm_err = disasm.disassemble(blob)
            asm_rel = None
            if asm_text is not None:
                asm_bytes = asm_text.encode("utf-8")
                asm_path = shaders_dir / f"{label}.asm"
                asm_path.write_bytes(asm_bytes)
                asm_rel = asm_path.resolve().relative_to(output_root.resolve()).as_posix()
                outputs.append({
                    "path": asm_rel,
                    "size_bytes": len(asm_bytes),
                    "sha256": sha256_bytes(asm_bytes),
                })
            shader_entries.append({
                "label": label,
                "offset_in_source": off,
                "size_bytes": len(blob),
                "sha256": sha256_bytes(blob),
                "dxbc": meta,
                "disassembly_path": asm_rel,
                "disassembly_error": asm_err,
            })
        container_meta = {
            "fx11_magic": f"0x{magic_u32:08x}",
            "header_u32_preview": header_words,
            "extracted_identifiers": extract_ascii_identifiers(raw),
        }
    elif magic_u32 == FX9_MAGIC:
        container_kind = "FX9"
        base_off = struct.unpack_from("<I", raw, 4)[0] if len(raw) >= 8 else 0
        sm_blobs = find_d3d9_sm_blobs(raw, disasm)
        for idx, item in enumerate(sm_blobs):
            label = f"fx9_{item['kind']}_{idx:02d}_off0x{item['offset_in_source']:x}"
            bin_path = shaders_dir / f"{label}.bin"
            bin_path.write_bytes(item["raw"])
            outputs.append({
                "path": bin_path.resolve().relative_to(output_root.resolve()).as_posix(),
                "size_bytes": len(item["raw"]),
                "sha256": item["sha256"],
            })
            asm_rel = None
            if item["asm"] is not None:
                asm_bytes = item["asm"].encode("utf-8")
                asm_path = shaders_dir / f"{label}.asm"
                asm_path.write_bytes(asm_bytes)
                asm_rel = asm_path.resolve().relative_to(output_root.resolve()).as_posix()
                outputs.append({
                    "path": asm_rel,
                    "size_bytes": len(asm_bytes),
                    "sha256": sha256_bytes(asm_bytes),
                })
            shader_entries.append({
                "label": label,
                "kind": item["kind"],
                "offset_in_source": item["offset_in_source"],
                "size_bytes": item["size_bytes"],
                "sha256": item["sha256"],
                "disassembly_path": asm_rel,
                "disassembly_error": item["asm_error"],
            })
        container_meta = {
            "fx9_magic": f"0x{magic_u32:08x}",
            "fx9_body_offset": base_off,
            "extracted_identifiers": extract_ascii_identifiers(raw),
        }
    else:
        container_kind = "RAW_SM_OR_UNKNOWN"
        asm_text, asm_err = disasm.disassemble(raw)
        if asm_text is not None:
            asm_bytes = asm_text.encode("utf-8")
            asm_path = shaders_dir / "shader_00.asm"
            asm_path.write_bytes(asm_bytes)
            asm_rel = asm_path.resolve().relative_to(output_root.resolve()).as_posix()
            outputs.append({
                "path": asm_rel,
                "size_bytes": len(asm_bytes),
                "sha256": sha256_bytes(asm_bytes),
            })
            shader_entries.append({
                "label": "shader_00",
                "offset_in_source": 0,
                "size_bytes": len(raw),
                "sha256": src_sha,
                "disassembly_path": asm_rel,
                "disassembly_error": None,
            })
        container_meta = {"magic_hex": raw[:8].hex(), "disassembly_error": asm_err}

    disassembled_count = sum(1 for e in shader_entries if e.get("disassembly_path"))
    index_obj = {
        "schema": "toolkit-directx-shader-index-v1",
        "generated_utc": now_utc(),
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "container_kind": container_kind,
        "d3dcompiler_available": disasm.available,
        "shader_blob_count": len(shader_entries),
        "disassembled_shader_count": disassembled_count,
        "container_metadata": container_meta,
        "shaders": shader_entries,
    }
    index_path = item_dir / "shader_container_index.json"
    index_bytes = (json.dumps(index_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    index_path.write_bytes(index_bytes)
    outputs.append({
        "path": index_path.resolve().relative_to(output_root.resolve()).as_posix(),
        "size_bytes": len(index_bytes),
        "sha256": sha256_bytes(index_bytes),
    })

    status = "complete" if shader_entries and disassembled_count == len(shader_entries) else "partial"
    return {
        "source_relative_path": rel.as_posix(),
        "source_size_bytes": len(raw),
        "source_sha256": src_sha,
        "status": status,
        "scope": (
            f"Parsed {container_kind} container and extracted/disassembled "
            f"{disassembled_count}/{len(shader_entries)} compiled DirectX shaders."
        ),
        "outputs": outputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, help="Application root directory")
    parser.add_argument("--coverage-report", type=Path, help="Optional extraction-route-coverage-v1 JSON")
    parser.add_argument("--extensions", default=".fxo,.cso,.fxc,.dxbc", help="Comma-separated extensions when scanning")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--route-id", default=DEFAULT_ROUTE_ID)
    parser.add_argument("--run-id", default="directx-shader-extract-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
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
    disasm = D3DDisassembler()
    records = [extract_one_shader_file(source_root, rel, output_root, disasm) for rel in sorted(targets)]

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
        "partial": sum(1 for r in records if r["status"] != "complete"),
        "manifest": str(out_m),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
