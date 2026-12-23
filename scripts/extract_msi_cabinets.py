#!/usr/bin/env python3
"""Read and extract embedded cabinet streams from real MSI databases.

Uses the Windows Installer database APIs in read-only mode. It never invokes
an install, administrative install, custom action, or package executable.
Only embedded cabinets referenced by the MSI Media table are exported; all
other MSI data and application behavior remain outside this tool's scope.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import sys
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ERROR_NO_MORE_ITEMS = 259
ERROR_SUCCESS = 0
MSIDBOPEN_READONLY = 0
CAB_MAGIC = b"MSCF"
CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_name(value: str) -> str:
    encoded = re.sub(r"[^A-Za-z0-9._() -]", lambda m: f"%{ord(m.group(0)):02X}", value)
    encoded = encoded.rstrip(". ")
    if encoded in ("", ".", ".."):
        raise ValueError(f"unsafe empty output name from MSI stream {value!r}")
    if encoded.split(".", 1)[0].upper() in {
        "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))
    }:
        encoded = "_" + encoded
    return encoded


class InstallerApi:
    def __init__(self) -> None:
        if os.name != "nt":
            raise RuntimeError("MSI database extraction requires Windows")
        self.dll = ctypes.WinDLL("msi.dll")
        self._bind("MsiOpenDatabaseW", [wintypes.LPCWSTR, wintypes.LPVOID, ctypes.POINTER(wintypes.UINT)])
        self._bind("MsiDatabaseOpenViewW", [wintypes.UINT, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)])
        self._bind("MsiViewExecute", [wintypes.UINT, wintypes.UINT])
        self._bind("MsiViewFetch", [wintypes.UINT, ctypes.POINTER(wintypes.UINT)])
        self._bind("MsiRecordGetStringW", [wintypes.UINT, wintypes.UINT, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)])
        self._bind("MsiRecordDataSize", [wintypes.UINT, wintypes.UINT])
        self._bind("MsiRecordReadStream", [wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_char), ctypes.POINTER(wintypes.DWORD)])
        self._bind("MsiDatabaseApplyTransformW", [wintypes.UINT, wintypes.LPCWSTR, wintypes.DWORD])
        self._bind("MsiGetProductInfoW", [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)])
        component_path = self.dll.MsiGetComponentPathW
        component_path.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        component_path.restype = wintypes.INT
        query_component_state = self.dll.MsiQueryComponentStateW
        query_component_state.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT,
                                          wintypes.LPCWSTR, ctypes.POINTER(wintypes.INT)]
        query_component_state.restype = wintypes.UINT
        self._bind("MsiCloseHandle", [wintypes.UINT])

    def _bind(self, name: str, argtypes: list[Any]) -> None:
        fn = getattr(self.dll, name)
        fn.argtypes = argtypes
        fn.restype = wintypes.UINT

    def check(self, code: int, operation: str) -> None:
        if code != ERROR_SUCCESS:
            raise OSError(code, f"Windows Installer API {operation} failed with code {code}")

    def open_database(self, path: Path) -> int:
        handle = wintypes.UINT()
        self.check(self.dll.MsiOpenDatabaseW(str(path), ctypes.c_void_p(MSIDBOPEN_READONLY), ctypes.byref(handle)), "MsiOpenDatabaseW")
        return handle.value

    def apply_transform(self, database: int, path: str) -> None:
        self.check(self.dll.MsiDatabaseApplyTransformW(database, path, 0), "MsiDatabaseApplyTransformW")

    def product_info(self, product_code: str, property_name: str) -> str:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        self.check(self.dll.MsiGetProductInfoW(product_code, property_name, buffer, ctypes.byref(size)),
                   f"MsiGetProductInfoW({property_name})")
        return buffer.value

    def component_path(self, product_code: str, component_code: str) -> tuple[int, str]:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        state = self.dll.MsiGetComponentPathW(product_code, component_code, buffer, ctypes.byref(size))
        return int(state), buffer.value

    def query_component_state(self, product_code: str, component_code: str, context: int) -> tuple[int, int]:
        state = wintypes.INT()
        code = self.dll.MsiQueryComponentStateW(product_code, None, context, component_code, ctypes.byref(state))
        return int(code), int(state.value)

    def rows(self, database: int, query: str):
        view = wintypes.UINT()
        self.check(self.dll.MsiDatabaseOpenViewW(database, query, ctypes.byref(view)), "MsiDatabaseOpenViewW")
        record = wintypes.UINT()
        try:
            self.check(self.dll.MsiViewExecute(view.value, 0), "MsiViewExecute")
            while True:
                code = self.dll.MsiViewFetch(view.value, ctypes.byref(record))
                if code == ERROR_NO_MORE_ITEMS:
                    break
                self.check(code, "MsiViewFetch")
                yield record.value
        finally:
            self.dll.MsiCloseHandle(view.value)

    def string(self, record: int, field: int) -> str:
        size = wintypes.DWORD(0)
        code = self.dll.MsiRecordGetStringW(record, field, None, ctypes.byref(size))
        if code not in (ERROR_SUCCESS, 234):
            self.check(code, "MsiRecordGetStringW(size)")
        buffer = ctypes.create_unicode_buffer(size.value + 1)
        capacity = wintypes.DWORD(len(buffer))
        self.check(self.dll.MsiRecordGetStringW(record, field, buffer, ctypes.byref(capacity)), "MsiRecordGetStringW")
        return buffer.value

    def read_stream(self, record: int, field: int, output: Path) -> tuple[int, str]:
        expected = int(self.dll.MsiRecordDataSize(record, field))
        digest = hashlib.sha256()
        total = 0
        with output.open("xb") as stream:
            while total < expected:
                capacity = min(CHUNK_SIZE, expected - total)
                buffer = ctypes.create_string_buffer(capacity)
                count = wintypes.DWORD(capacity)
                self.check(self.dll.MsiRecordReadStream(record, field, buffer, ctypes.byref(count)), "MsiRecordReadStream")
                if count.value == 0:
                    raise OSError("Windows Installer returned an empty stream before its declared end")
                data = buffer.raw[:count.value]
                stream.write(data)
                digest.update(data)
                total += count.value
        if total != expected:
            raise OSError(f"MSI stream length mismatch: expected {expected}, read {total}")
        return total, digest.hexdigest()

    def close(self, handle: int) -> None:
        if handle:
            self.check(self.dll.MsiCloseHandle(handle), "MsiCloseHandle")


def extract_one(api: InstallerApi, source: Path, output: Path, relative: str) -> dict[str, Any]:
    source_hash = sha256_file(source)
    database = api.open_database(source)
    cabinets: list[dict[str, Any]] = []
    referenced: set[str] = set()
    try:
        for record in api.rows(database, "SELECT `Cabinet` FROM `Media`"):
            try:
                cabinet = api.string(record, 1)
                if cabinet.startswith("#"):
                    referenced.add(cabinet[1:])
                elif cabinet:
                    cabinets.append({"name": cabinet, "kind": "external", "status": "not_extracted"})
            finally:
                api.close(record)

        target_root = output / (relative + ".msi.cabinets")
        target_root.mkdir(parents=True, exist_ok=True)
        found: set[str] = set()
        for record in api.rows(database, "SELECT `Name`, `Data` FROM `_Streams`"):
            try:
                name = api.string(record, 1)
                if name not in referenced:
                    continue
                found.add(name)
                target = target_root / safe_name(name)
                size, digest = api.read_stream(record, 2, target)
                with target.open("rb") as stream:
                    if stream.read(4) != CAB_MAGIC:
                        raise ValueError(f"MSI Media references {name!r}, but stream does not have CAB signature")
                cabinets.append({"name": name, "kind": "embedded", "size_bytes": size,
                                 "sha256": digest, "output": str(target)})
            finally:
                api.close(record)
        missing = sorted(referenced - found)
        if missing:
            raise ValueError(f"Media table references embedded CAB stream(s) not found in _Streams: {missing}")
    finally:
        api.close(database)
    return {"source": str(source), "source_relative_path": relative,
            "source_size_bytes": source.stat().st_size, "source_sha256": source_hash,
            "embedded_cabinets": sum(c["kind"] == "embedded" for c in cabinets),
            "external_cabinets": sum(c["kind"] == "external" for c in cabinets),
            "cabinets": cabinets}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="One real MSI file or a directory of MSI files")
    parser.add_argument("--output", required=True, help="New output directory; existing paths are refused")
    args = parser.parse_args()
    source = Path(args.input).resolve(strict=True)
    output = Path(args.output).resolve(strict=False)
    if output.exists():
        parser.error(f"output already exists: {output}")
    files = [source] if source.is_file() else sorted(p for p in source.rglob("*") if p.is_file() and p.suffix.casefold() == ".msi")
    files = [p for p in files if p.is_file() and p.suffix.casefold() == ".msi"]
    if not files:
        parser.error("no MSI files found")
    if source.is_dir() and (source == output or source in output.parents or output in source.parents):
        parser.error("input and output directory trees must be disjoint")
    output.mkdir(parents=True)
    api = InstallerApi()
    results = []
    errors = []
    for path in files:
        relative = path.name if source.is_file() else path.relative_to(source).as_posix()
        try:
            result = extract_one(api, path, output, relative)
            results.append(result)
            print(f"{relative}: {result['embedded_cabinets']} embedded CABs, {result['external_cabinets']} external CABs")
        except Exception as exc:
            errors.append({"source": str(path), "error": f"{type(exc).__name__}: {exc}"})
    manifest = {"schema": "desktop-app-toolkit.msi-cabinet-extraction.v1",
                "generated_utc": datetime.now(timezone.utc).isoformat(),
                "input_root": str(source), "output_root": str(output),
                "files_scanned": len(files), "files_extracted": len(results),
                "embedded_cabinets_extracted": sum(x["embedded_cabinets"] for x in results),
                "external_cabinets_unresolved": sum(x["external_cabinets"] for x in results),
                "errors": errors, "results": results,
                "scope_note": "Read-only MSI database and embedded cabinet stream extraction only; MSI tables, external CAB payloads, install actions, and application runtime are not reconstructed."}
    manifest_path = output / "msi-cabinet-extraction-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("files_scanned", "files_extracted", "embedded_cabinets_extracted", "external_cabinets_unresolved", "errors")}, ensure_ascii=False))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
