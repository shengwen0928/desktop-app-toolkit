#!/usr/bin/env python3
"""Generic Multi-Root Deduplicated Desktop Component Unpacker.

Discovers every file across one or more external application component directories
(such as Common Files, ApplicationPlugins, ProgramData, LocalAppData, Shared SDKs),
deduplicates by exact SHA-256 against an optional baseline installation inventory
(and across the external roots themselves), classifies every unique file by magic
bytes and format, and dispatches the toolkit's generic deep extractors:
  - PE `.rsrc` extraction (`deep_pe_rsrc_extractor.py`) for EVERY unique PE file
  - Vercel `pkg` Node.js PE overlay extraction (`extract_pkg_node_overlay.py`)
  - Managed `.NET` C# decompilation (`ilspycmd`) + WPF `.baml` decompilation
  - COM TypeLib metadata extraction (`extract_com_typelib_metadata.ps1`)
  - DWG / DWT full section & preview unpacking (`extract_dwg_containers.py`)
  - CUIX ZIP & UI definition extraction (`extract_cuix_ui_definitions.py`)
  - CHM HTML Help member extraction (`extract_chm_archives.py`)
  - Raster image & font metadata auditing
  - Structured text / script / HTML / XML / PAT / LIN / CFG indexing
  - Emits an exact `external_native_queue.json` listing all unique native executable
    PE binaries for parallel Ghidra decompilation.

Produces full SHA-256 provenance manifests without executing any target binaries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

import pefile

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

from deep_pe_rsrc_extractor import dump_all_resources, extract_pe_resources
from extract_cuix_ui_definitions import extract_one_cuix
from extract_dwg_containers import extract_one_dwg
from extract_pkg_node_overlay import extract_pkg_binary
from index_source_and_script_assets import index_one_file

PE_EXTS = {".exe", ".dll", ".arx", ".crx", ".dbx", ".hdi", ".ocx", ".drv", ".xmx", ".node"}
ZIP_ARCHIVE_EXTS = {".adsklib", ".zip", ".nupkg", ".vsix", ".jar", ".xps", ".xlsx"}
SQLITE_EXTS = {".db", ".sqlite", ".sqlite3"}
TEXT_ASSET_EXTS = {
    ".xml", ".htm", ".html", ".htt", ".json", ".resjson", ".txt", ".cfg", ".ini",
    ".pat", ".lin", ".pgp", ".lsp", ".mnl", ".dcl", ".scr", ".css", ".js",
    ".bat", ".log", ".acngen", ".startup", ".dwl", ".dwl2", ".mls", ".unt", ".xpg",
    ".ies", ".mi", ".xlf", ".xsl", ".xslt", ".addin", ".manifest",
    ".fx", ".fxh", ".hlsl", ".hlsli", ".glsl", ".osl", ".mtlx", ".usda",
    ".mdl", ".metal", ".rtsl", ".sch_txt", ".h", ".list", ".svg", ".csv", ".gdc",
}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_baseline_hashes(paths: list[Path]) -> set[str]:
    hashes: set[str] = set()
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        for row in data.get("files", []):
            h = row.get("source_sha256") or row.get("sha256")
            if h:
                hashes.add(str(h).lower())
        for rec in data.get("records", []):
            h = rec.get("source_sha256")
            if h:
                hashes.add(str(h).lower())
        for it in data.get("items", []):
            h = it.get("sha256") or it.get("source_sha256")
            if h:
                hashes.add(str(h).lower())
    return hashes


def extract_zip_archive(src: Path, dest: Path) -> dict[str, Any]:
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    extracted = 0
    with zipfile.ZipFile(src, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = PurePosixPath(info.filename.replace("\\", "/"))
            if rel.is_absolute() or any(part in ("", ".", "..") for part in rel.parts):
                continue
            target = (dest_resolved / Path(*rel.parts)).resolve()
            target.relative_to(dest_resolved)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            extracted += 1
    return {"members_extracted": extracted}


def extract_sqlite_db(src: Path, out_json: Path) -> dict[str, Any]:
    out_json.parent.mkdir(parents=True, exist_ok=True)
    uri = f"file:{src.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    try:
        tables = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name"
        ).fetchall()
        payload: dict[str, Any] = {"source": str(src), "tables": {}}
        total_rows = 0
        for name, ddl in tables:
            cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{name}")').fetchall()]
            rows = []
            try:
                for row in conn.execute(f'SELECT * FROM "{name}"').fetchall():
                    rows.append([v.hex() if isinstance(v, bytes) else v for v in row])
            except Exception as exc:
                rows = [{"error": str(exc)}]
            total_rows += len(rows)
            payload["tables"][name] = {"ddl": ddl, "columns": cols, "row_count": len(rows), "rows": rows}
        out_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return {"table_count": len(tables), "total_rows": total_rows}
    finally:
        conn.close()


def inspect_pe_kind(path: Path) -> dict[str, Any]:
    try:
        pe = pefile.PE(str(path), fast_load=True)
        clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        is_managed = bool(clr.VirtualAddress or clr.Size)
        has_exec = any((s.Characteristics & 0x20000000) and s.SizeOfRawData > 0 for s in pe.sections)
        ov_off = pe.get_overlay_data_start_offset()
        sz = path.stat().st_size
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        non_sig_ov = 0
        if ov_off and ov_off < sz:
            ov_end = sec.VirtualAddress if (sec.VirtualAddress and sec.VirtualAddress >= ov_off) else sz
            non_sig_ov = max(0, ov_end - ov_off)
        is_pkg_node = False
        if non_sig_ov > 65536 and path.suffix.lower() == ".exe":
            raw = path.read_bytes()
            if b"PAYLOAD_POSITION" in raw and b"snapshot" in raw[ov_off:]:
                is_pkg_node = True
        return {
            "valid_pe": True,
            "is_managed": is_managed,
            "has_exec": has_exec,
            "kind": "pkg_node_exe" if is_pkg_node else ("managed_clr" if is_managed else ("native_exec" if has_exec else "resource_only")),
            "non_sig_overlay_bytes": non_sig_ov,
        }
    except Exception as exc:
        return {"valid_pe": False, "kind": "invalid_pe", "error": str(exc)}


def run_ilspy(dll_path: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["ilspycmd", "-p", "-o", str(out_dir), str(dll_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    cs_files = list(out_dir.rglob("*.cs"))
    baml_files = list(out_dir.rglob("*.baml"))
    return {
        "source": str(dll_path),
        "output_dir": str(out_dir),
        "exit_code": proc.returncode,
        "cs_count": len(cs_files),
        "baml_count": len(baml_files),
        "stderr": proc.stderr[:500] if proc.returncode != 0 else "",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-json", type=Path, action="append", default=[], help="Baseline coverage/audit JSON for SHA-256 deduplication")
    parser.add_argument("--root", action="append", required=True, help="External root spec: label=path or label=path:nonrecursive")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=6, help="Parallel workers for managed decompilation & PE resource extraction")
    parser.add_argument("--skip-managed", action="store_true")
    parser.add_argument("--skip-tlb", action="store_true")
    args = parser.parse_args()

    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    baseline_hashes = load_baseline_hashes([p.resolve(strict=True) for p in args.baseline_json])
    seen_hashes = set(baseline_hashes)

    # 1. Discover & deduplicate every file across all external roots
    unique_items: list[dict[str, Any]] = []
    dup_count = 0
    ext_counts: Counter[str] = Counter()
    root_stats: dict[str, dict[str, int]] = {}

    for spec in args.root:
        if "=" not in spec:
            parser.error(f"invalid --root spec (expected label=path): {spec}")
        label, rest = spec.split("=", 1)
        recursive = True
        if rest.endswith(":nonrecursive"):
            recursive = False
            rest = rest[: -len(":nonrecursive")]
        rpath = Path(rest).resolve(strict=True)
        root_stats[label] = {"unique": 0, "duplicate": 0, "unique_bytes": 0}
        iterator = rpath.rglob("*") if recursive else rpath.iterdir()
        for fp in sorted(iterator):
            if not fp.is_file():
                continue
            try:
                h = sha256_file(fp)
            except OSError:
                continue
            if h in seen_hashes:
                dup_count += 1
                root_stats[label]["duplicate"] += 1
                continue
            seen_hashes.add(h)
            sz = fp.stat().st_size
            ext = fp.suffix.lower()
            rel = fp.relative_to(rpath).as_posix()
            item: dict[str, Any] = {
                "label": label,
                "root": str(rpath),
                "relative_path": rel,
                "full_path": str(fp),
                "extension": ext,
                "size_bytes": sz,
                "sha256": h,
            }
            if ext in PE_EXTS:
                item["pe_info"] = inspect_pe_kind(fp)
            unique_items.append(item)
            ext_counts[ext] += 1
            root_stats[label]["unique"] += 1
            root_stats[label]["unique_bytes"] += sz

    print(f"Discovered {len(unique_items)} unique external files ({dup_count} duplicates skipped).", flush=True)

    # 2. Extract PE resources for ALL unique PEs
    pe_rsrc_dir = output_root / "pe_resources"
    pe_rsrc_dir.mkdir(parents=True, exist_ok=True)
    pe_items = [it for it in unique_items if it.get("pe_info", {}).get("valid_pe")]
    pe_rsrc_ok = 0
    pe_rsrc_err = 0

    def extract_one_pe_rsrc(it: dict[str, Any]) -> tuple[bool, str]:
        slug = f"{it['label']}__{it['relative_path'].replace('/', '__')}"
        out_dir = pe_rsrc_dir / slug
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            res = extract_pe_resources(Path(it["full_path"]), dump_icons_dir=out_dir / "icons")
            raw_dump = dump_all_resources(Path(it["full_path"]), out_dir / "raw")
            res["raw_dump_summary"] = raw_dump
            (out_dir / "pe-resource-report.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
            it["pe_resource_report"] = str((out_dir / "pe-resource-report.json").relative_to(output_root).as_posix())
            return True, ""
        except Exception as exc:
            return False, f"{it['full_path']}: {exc}"

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for ok, _ in ex.map(extract_one_pe_rsrc, pe_items):
            if ok:
                pe_rsrc_ok += 1
            else:
                pe_rsrc_err += 1
    print(f"PE resources extracted: {pe_rsrc_ok}/{len(pe_items)} (errors={pe_rsrc_err})", flush=True)

    # 3. Extract Vercel pkg Node.js PE overlays (e.g. WebFileOpen.exe)
    pkg_dir = output_root / "pkg_node_overlays"
    pkg_results = []
    for it in pe_items:
        if it["pe_info"]["kind"] == "pkg_node_exe":
            slug = f"{it['label']}__{Path(it['relative_path']).stem}"
            pout = pkg_dir / slug
            pm = pkg_dir / f"{slug}.manifest.json"
            try:
                res = extract_pkg_binary(Path(it["full_path"]), pout, pm)
                pkg_results.append({"source": it["full_path"], "status": "complete", "summary": res})
                it["pkg_extracted"] = str(pout.relative_to(output_root).as_posix())
            except Exception as exc:
                pkg_results.append({"source": it["full_path"], "status": "error", "error": str(exc)})
    print(f"Vercel pkg Node overlays extracted: {len(pkg_results)}", flush=True)

    # 4. Decompile ALL unique Managed .NET assemblies with ilspycmd
    managed_items = [it for it in pe_items if it["pe_info"]["kind"] == "managed_clr"]
    managed_results = []
    if not args.skip_managed and managed_items:
        mgd_dir = output_root / "managed_decompiled"
        mgd_dir.mkdir(parents=True, exist_ok=True)

        def decompile_one_mgd(it: dict[str, Any]) -> dict[str, Any]:
            slug = f"{it['label']}__{it['relative_path'].replace('/', '__')}"
            res = run_ilspy(Path(it["full_path"]), mgd_dir / slug)
            it["managed_decompile"] = {"cs_count": res["cs_count"], "baml_count": res["baml_count"], "exit_code": res["exit_code"]}
            return res

        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            managed_results = list(ex.map(decompile_one_mgd, managed_items))
        ok_m = sum(1 for r in managed_results if r["exit_code"] == 0)
        tot_cs = sum(r["cs_count"] for r in managed_results)
        tot_baml = sum(r["baml_count"] for r in managed_results)
        print(f"Managed .NET decompiled: {ok_m}/{len(managed_items)} ({tot_cs} .cs, {tot_baml} .baml)", flush=True)
        if tot_baml > 0:
            baml_script = SCRIPTS_DIR / "batch_baml_decompile.py"
            if baml_script.is_file():
                baml_out = output_root / "baml_decompiled"
                baml_manifest = output_root / "external_baml_decompiled.manifest.json"
                subprocess.run(
                    [sys.executable, str(baml_script), "--input-root", str(mgd_dir), "--output-root", str(baml_out), "--manifest", str(baml_manifest)],
                    check=False,
                )

    # 5. Extract ALL unique DWG / DWT containers
    dwg_dir = output_root / "dwg_dwt_containers"
    dwg_items = [it for it in unique_items if it["extension"] in (".dwg", ".dwt")]
    dwg_ok = 0
    dwg_err = []
    for it in dwg_items:
        try:
            sub = dwg_dir / it["label"]
            rec = extract_one_dwg(Path(it["root"]), it["relative_path"], sub)
            it["dwg_extract"] = {"status": rec["status"], "outputs": len(rec["outputs"])}
            dwg_ok += 1
        except Exception as exc:
            dwg_err.append({"file": it["full_path"], "error": str(exc)})
    print(f"DWG/DWT containers unpacked: {dwg_ok}/{len(dwg_items)} (errors={len(dwg_err)})", flush=True)

    # 6. Extract ALL unique CUIX packages
    cuix_dir = output_root / "cuix_ui"
    cuix_items = [it for it in unique_items if it["extension"] == ".cuix"]
    cuix_ok = 0
    for it in cuix_items:
        try:
            rec = extract_one_cuix(Path(it["root"]), it["relative_path"], cuix_dir / it["label"])
            it["cuix_extract"] = {"status": rec["status"], "outputs": len(rec["outputs"])}
            cuix_ok += 1
        except Exception as exc:
            it["cuix_error"] = str(exc)
    print(f"CUIX archives unpacked: {cuix_ok}/{len(cuix_items)}", flush=True)

    # 7. Extract ALL unique COM TypeLibs (.tlb) via Windows ITypeLib PowerShell script
    tlb_items = [it for it in unique_items if it["extension"] == ".tlb"]
    tlb_ok = 0
    if not args.skip_tlb and tlb_items:
        tlb_dir = output_root / "com_typelibs"
        tlb_dir.mkdir(parents=True, exist_ok=True)
        tlb_ps = SCRIPTS_DIR / "extract_com_typelib_metadata.ps1"
        if tlb_ps.is_file():
            for it in tlb_items:
                slug = f"{it['label']}__{it['relative_path'].replace('/', '__')}"
                out_sub = tlb_dir / slug
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tlb_ps), "-SourcePath", it["full_path"], "-OutDir", str(out_sub)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                json_matches = list(out_sub.glob("*.typelib.json")) if out_sub.is_dir() else []
                if proc.returncode == 0 and json_matches:
                    tlb_ok += 1
                    it["typelib_json"] = str(json_matches[0].relative_to(output_root).as_posix())
                else:
                    it["typelib_error"] = (proc.stderr or proc.stdout)[:200]
        print(f"COM TypeLibs (.tlb) extracted: {tlb_ok}/{len(tlb_items)}", flush=True)

    # 8. Extract ALL unique CHM HTML Help archives via 7z or hh.exe
    chm_items = [it for it in unique_items if it["extension"] == ".chm"]
    chm_ok = 0
    if chm_items:
        chm_dir = output_root / "chm_archives"
        chm_dir.mkdir(parents=True, exist_ok=True)
        seven_z = None
        for cand in (Path(r"C:\Program Files\7-Zip\7z.exe"), Path(r"C:\Program Files (x86)\7-Zip\7z.exe")):
            if cand.is_file():
                seven_z = cand
                break
        for it in chm_items:
            slug = f"{it['label']}__{Path(it['relative_path']).stem}"
            dest = chm_dir / slug
            dest.mkdir(parents=True, exist_ok=True)
            if seven_z:
                proc = subprocess.run([str(seven_z), "x", "-y", f"-o{dest}", it["full_path"]], capture_output=True, text=True)
                if proc.returncode == 0:
                    chm_ok += 1
                    it["chm_extracted_files"] = sum(1 for p in dest.rglob("*") if p.is_file())
            else:
                proc = subprocess.run(["hh.exe", "-decompile", str(dest), it["full_path"]], capture_output=True, text=True)
                cnt = sum(1 for p in dest.rglob("*") if p.is_file())
                if cnt > 0:
                    chm_ok += 1
                    it["chm_extracted_files"] = cnt
        print(f"CHM archives unpacked: {chm_ok}/{len(chm_items)}", flush=True)

    # 8b. Extract ALL unique ZIP / ADSKLIB archives
    zip_items = [it for it in unique_items if it["extension"] in ZIP_ARCHIVE_EXTS]
    zip_ok = 0
    if zip_items:
        zip_dir = output_root / "zip_adsklib_archives"
        for it in zip_items:
            slug = f"{it['label']}__{it['relative_path'].replace('/', '__')}"
            try:
                if zipfile.is_zipfile(it["full_path"]):
                    info = extract_zip_archive(Path(it["full_path"]), zip_dir / slug)
                    it["zip_extract"] = info
                    zip_ok += 1
            except Exception as exc:
                it["zip_error"] = str(exc)
        print(f"ZIP/ADSKLIB archives unpacked: {zip_ok}/{len(zip_items)}", flush=True)

    # 8c. Extract ALL unique SQLite databases (read-only schema + table dump)
    sqlite_items = [it for it in unique_items if it["extension"] in SQLITE_EXTS]
    sqlite_ok = 0
    if sqlite_items:
        sql_dir = output_root / "sqlite_databases"
        for it in sqlite_items:
            slug = f"{it['label']}__{it['relative_path'].replace('/', '__')}"
            try:
                head = Path(it["full_path"]).read_bytes()[:16]
                if head.startswith(b"SQLite format 3\x00"):
                    out_j = sql_dir / f"{slug}.json"
                    info = extract_sqlite_db(Path(it["full_path"]), out_j)
                    it["sqlite_extract"] = info
                    sqlite_ok += 1
            except Exception as exc:
                it["sqlite_error"] = str(exc)
        print(f"SQLite databases extracted: {sqlite_ok}/{len(sqlite_items)}", flush=True)

    # 9. Preserve & index ALL remaining unique non-PE assets (text/xml/htm/pat/lin/ttf/png/shx/etc.)
    text_dir = output_root / "structured_text_assets"
    other_dir = output_root / "preserved_other_assets"
    text_ok = 0
    other_ok = 0
    handled_exts = PE_EXTS | {".dwg", ".dwt", ".cuix", ".tlb", ".chm"}
    for it in unique_items:
        if it["extension"] in handled_exts or "zip_extract" in it or "sqlite_extract" in it:
            continue
        if it["extension"] in TEXT_ASSET_EXTS:
            try:
                rec = index_one_file(Path(it["root"]), it["relative_path"], text_dir / it["label"])
                it["text_index"] = {"status": rec["status"], "outputs": len(rec["outputs"])}
                text_ok += 1
                continue
            except Exception:
                pass
        # Preserve byte-exact copy for fonts (.ttf), images (.png), .shx, .lib, .dgn, .dst, etc.
        dest = other_dir / it["label"] / it["relative_path"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = Path(it["full_path"]).read_bytes()
        dest.write_bytes(raw)
        it["preserved_path"] = str(dest.relative_to(output_root).as_posix())
        other_ok += 1
    print(f"Structured text assets indexed: {text_ok}, other assets byte-preserved: {other_ok}", flush=True)

    # 10. Save dedicated unique external native PE queue for Ghidra decompilation
    native_queue = [
        {
            "label": it["label"],
            "root": it["root"],
            "relative_path": it["relative_path"],
            "full_path": it["full_path"],
            "size_bytes": it["size_bytes"],
            "sha256": it["sha256"],
        }
        for it in pe_items
        if it["pe_info"]["kind"] == "native_exec"
    ]
    native_queue.sort(key=lambda x: (x["size_bytes"], x["full_path"].casefold()))
    nq_path = output_root / "external_native_queue.json"
    nq_path.write_text(json.dumps({"generated_utc": now_utc(), "count": len(native_queue), "items": native_queue}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    summary = {
        "schema": "toolkit-external-components-unpack-v1",
        "generated_utc": now_utc(),
        "output_root": str(output_root),
        "baseline_hash_count": len(baseline_hashes),
        "total_unique_files": len(unique_items),
        "total_duplicates_skipped": dup_count,
        "root_stats": root_stats,
        "extension_counts": dict(ext_counts.most_common()),
        "pe_total": len(pe_items),
        "pe_resources_extracted": pe_rsrc_ok,
        "pe_resources_errors": pe_rsrc_err,
        "pkg_node_overlays": pkg_results,
        "managed_total": len(managed_items),
        "managed_decompiled_ok": sum(1 for r in managed_results if r["exit_code"] == 0),
        "managed_total_cs": sum(r["cs_count"] for r in managed_results),
        "managed_total_baml": sum(r["baml_count"] for r in managed_results),
        "dwg_dwt_unpacked": dwg_ok,
        "dwg_dwt_errors": dwg_err,
        "cuix_unpacked": cuix_ok,
        "typelibs_extracted": tlb_ok,
        "chm_unpacked": chm_ok,
        "zip_adsklib_unpacked": zip_ok,
        "sqlite_extracted": sqlite_ok,
        "structured_text_indexed": text_ok,
        "other_assets_preserved": other_ok,
        "unique_native_exec_queue_count": len(native_queue),
        "unique_native_exec_queue_path": str(nq_path),
        "items": unique_items,
    }
    out_m = args.manifest.resolve()
    out_m.parent.mkdir(parents=True, exist_ok=True)
    out_m.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    console = {k: v for k, v in summary.items() if k not in ("items", "pkg_node_overlays")}
    print(json.dumps(console, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
