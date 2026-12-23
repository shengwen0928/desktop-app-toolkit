#!/usr/bin/env python3
"""Reconstruct the observed spell_init byte/codepage maps from a real libspel.dll.

This versioned native-layout adapter reads the locale profile strings and base
tables referenced by the analyzed libspel.dll. It does not load or execute the
DLL and does not interpret morphology dictionary records.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path

EXPECTED_SHA256 = "bdda3e8ffdcbdf1f123299ee5a7c8d33cc3a396907950801d48afc93f4181d14"
EXPECTED_IMAGE_BASE = 0x180000000
LOCALE_TABLE_VA = 0x18000EA40
ALPHABET_VA = 0x18000EBE1
CLASS_TABLE_VA = 0x18000EBC0
CLASS_VALUE_BASE_VA = 0x18000EB98
PRIMARY_CLASS_VA = 0x18000D031
SECONDARY_CLASS_VA = 0x18000D080
SECONDARY_CLASS_BASE_VA = 0x18000D060
OUTPUT_TABLE_SIZE = 0x700


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PeImage:
    def __init__(self, data: bytes):
        if data[:2] != b"MZ":
            raise ValueError("input is not an MZ/PE image")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("invalid PE signature")
        sections_count = struct.unpack_from("<H", data, pe + 6)[0]
        optional_size = struct.unpack_from("<H", data, pe + 20)[0]
        optional = pe + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        if magic != 0x20B:
            raise ValueError("libspel adapter requires a PE32+ image")
        self.data = data
        self.image_base = struct.unpack_from("<Q", data, optional + 24)[0]
        section_table = optional + optional_size
        self.sections = []
        for index in range(sections_count):
            offset = section_table + index * 40
            name = data[offset:offset + 8].split(b"\0", 1)[0].decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, offset + 8)
            self.sections.append((name, virtual_address, virtual_size, raw_size, raw_pointer))

    def file_offset(self, va: int, size: int = 1) -> int:
        rva = va - self.image_base
        for _, start, virtual_size, raw_size, raw_pointer in self.sections:
            if start <= rva and rva + size <= start + raw_size:
                return raw_pointer + rva - start
            if start <= rva < start + max(virtual_size, raw_size) and rva + size > start + raw_size:
                raise ValueError(f"VA {va:#x} points into zero-filled/unbacked section data")
        raise ValueError(f"VA {va:#x} is not backed by a PE section")

    def read(self, va: int, size: int) -> bytes:
        offset = self.file_offset(va, size)
        return self.data[offset:offset + size]

    def c_string(self, va: int, limit: int = 0x10000) -> bytes:
        offset = self.file_offset(va)
        end = self.data.find(b"\0", offset, min(len(self.data), offset + limit))
        if end < 0:
            raise ValueError(f"unterminated string at VA {va:#x}")
        return self.data[offset:end]


def locale_profiles(image: PeImage, names: tuple[bytes, ...]) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    for index in range(64):
        record_va = LOCALE_TABLE_VA + index * 16
        name = image.read(record_va, 8).split(b"\0", 1)[0]
        if not name:
            break
        if name not in names:
            continue
        profile_va = struct.unpack("<Q", image.read(record_va + 8, 8))[0]
        raw = image.c_string(profile_va)
        segments = raw.split(b"|")
        if len(segments) != 4 or segments[-1] != b"" or not (len(segments[0]) == len(segments[1]) == len(segments[2])):
            raise ValueError(f"unsupported locale profile framing for {name.decode('ascii')}")
        found[name.decode("ascii")] = {"record_va": record_va, "profile_va": profile_va, "raw": raw,
                                        "sections": segments[:3], "section_lengths": list(map(len, segments[:3]))}
    missing = sorted(set(name.decode("ascii") for name in names) - set(found))
    if missing:
        raise ValueError(f"locale profile(s) not found: {missing}")
    return found


def build_mapping(image: PeImage, profile: dict[str, object]) -> tuple[bytes, dict[str, object]]:
    table = bytearray(OUTPUT_TABLE_SIZE)
    alphabet = image.c_string(ALPHABET_VA - 1)
    class_table = image.c_string(CLASS_TABLE_VA)
    primary = image.c_string(PRIMARY_CLASS_VA)
    secondary = image.c_string(SECONDARY_CLASS_VA)

    rank = 1
    for byte in alphabet:
        table[byte + 0x100] = rank
        table[byte] = 0x3D
        rank += 1
    rank = 1
    for byte in primary:
        table[byte + 0x100] = rank
        table[byte] = 0x3E
        rank += 1
    rank = 0x20
    for byte in secondary:
        table[byte + 0x100] = rank
        table[byte] = 0
        rank += 1

    profile_raw = profile["raw"]
    section0, section1, section2 = profile["sections"]
    writes = 0
    unmapped_alphabet = 0
    for source_byte, alphabet_byte, class_byte in zip(section0, section1, section2, strict=True):
        if source_byte == 0x20:
            continue
        if class_byte == ord("*"):
            class_byte = ord('"')
        alphabet_rank = alphabet.find(bytes([alphabet_byte]))
        if alphabet_rank < 0:
            alphabet_rank = 0
            unmapped_alphabet += 1
        table[source_byte + 0x100] = alphabet_rank
        class_index = class_table.find(bytes([class_byte]))
        class_value = (CLASS_TABLE_VA - CLASS_VALUE_BASE_VA + class_index) if class_index >= 0 else 0x3D
        table[source_byte] = class_value
        reverse_index = 0x200 + alphabet_rank * 0x14 + (class_value - 0x28)
        if not 0 <= reverse_index < OUTPUT_TABLE_SIZE:
            raise ValueError(f"reverse-map write outside 0x700-byte table: {reverse_index:#x}")
        table[reverse_index] = source_byte
        writes += 1
    return bytes(table), {"alphabet_table_va": ALPHABET_VA - 1, "class_table_va": CLASS_TABLE_VA,
                          "primary_class_va": PRIMARY_CLASS_VA, "secondary_class_va": SECONDARY_CLASS_VA,
                          "secondary_class_base_va": SECONDARY_CLASS_BASE_VA,
                          "base_alphabet_length": len(alphabet), "base_class_table_length": len(class_table),
                          "primary_class_length": len(primary), "secondary_class_length": len(secondary),
                          "locale_overlay_writes": writes, "locale_overlay_alphabet_unmapped": unmapped_alphabet,
                          "mapping_table_size": len(table), "mapping_table_sha256": sha256(bytes(table)),
                          "profile_sha256": sha256(profile_raw),
                          "construction": "STATIC_REPLAY_OF_spell_init_TABLE_WRITES; NOT_DLL_EXECUTION"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", required=True, type=Path, help="Real libspel.dll binary")
    parser.add_argument("--out-dir", required=True, type=Path, help="New output directory; existing paths are not overwritten")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest JSON path outside the module and output directory")
    args = parser.parse_args()
    module_path = args.module.resolve(strict=True)
    out_dir = args.out_dir.resolve()
    manifest_path = args.manifest.resolve()
    if out_dir.exists() or manifest_path.exists():
        parser.error("output directory and manifest must not already exist")
    if out_dir.is_relative_to(module_path.parent) or manifest_path.is_relative_to(module_path.parent):
        parser.error("outputs must be outside the source module directory")
    module_bytes = module_path.read_bytes()
    module_hash = sha256(module_bytes)
    if module_hash != EXPECTED_SHA256:
        parser.error(f"unsupported libspel.dll SHA-256: {module_hash}")
    image = PeImage(module_bytes)
    if image.image_base != EXPECTED_IMAGE_BASE:
        parser.error(f"unexpected PE image base: {image.image_base:#x}")
    profiles = locale_profiles(image, (b"1250", b"1251", b"1252"))
    out_dir.mkdir(parents=True)
    records = []
    for codepage, profile in profiles.items():
        mapping, details = build_mapping(image, profile)
        target = out_dir / f"libspel_{codepage}_character_map.bin"
        target.write_bytes(mapping)
        records.append({"codepage": codepage, "locale_record_va": f"{profile['record_va']:#x}",
                        "profile_va": f"{profile['profile_va']:#x}",
                        "profile_section_lengths": profile["section_lengths"],
                        "profile_sections_sha256": [sha256(part) for part in profile["sections"]],
                        "output": target.name, "output_sha256": sha256(mapping), "details": details})
    manifest = {"schema": "aiwcad.libspel-static-codepage-map.v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "module_path": str(module_path), "module_size_bytes": len(module_bytes), "module_sha256": module_hash,
                "output_root": str(out_dir),
                "image_base": f"{image.image_base:#x}", "locale_table_va": f"{LOCALE_TABLE_VA:#x}", "records": records,
                "scope_limitations": ["The map is reconstructed by replaying writes visible in the exact hashed libspel.dll spell_init decompilation profile; the DLL is not executed.", "This decodes codepage byte normalization/class maps only, not LM4 table records, word graph links, morphology semantics, or runtime success."]}
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"module_sha256": module_hash, "codepages": [r["codepage"] for r in records],
                      "mapping_table_bytes_each": OUTPUT_TABLE_SIZE, "manifest": str(manifest_path)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
