#!/usr/bin/env python3
"""Join MSI File rows to real CAB members or loose ODIS TAR members.

Reads MSI databases in read-only mode and joins on the MSI cabinet File key or,
for non-cabinet packages, the FileName plus declared size. Every resolved file
is re-read and hashed. Directory roots remain symbolic because MSI properties
are not evaluated and install actions are never run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from extract_msi_cabinets import InstallerApi, sha256_file


def read_rows(api: InstallerApi, database: int, query: str, width: int) -> list[list[str]]:
    result: list[list[str]] = []
    try:
        for record in api.rows(database, query):
            try:
                result.append([api.string(record, index) for index in range(1, width + 1)])
            finally:
                api.close(record)
    except Exception as exc:
        raise ValueError(f"failed MSI query {query!r}: {exc}") from exc
    return result


def long_name(value: str) -> str:
    target = value.split(":", 1)[0]
    return target.split("|", 1)[1] if "|" in target else target


def directory_chain(directory_id: str, directories: dict[str, tuple[str, str]]) -> dict[str, Any]:
    chain = []
    seen: set[str] = set()
    current = directory_id
    while current:
        if current in seen:
            raise ValueError(f"MSI Directory parent cycle at {current!r}")
        seen.add(current)
        if current not in directories:
            raise ValueError(f"MSI Component references missing Directory {current!r}")
        parent, raw_default = directories[current]
        chain.append({"directory_id": current, "parent_id": parent, "default_dir_raw": raw_default,
                      "target_segment": long_name(raw_default)})
        current = parent
    chain.reverse()
    roots = [part["directory_id"] for part in chain if not part["parent_id"]]
    segments = [part["target_segment"] for part in chain if part["target_segment"] not in ("", ".")]
    return {"root_directory_id": roots[0] if roots else None,
            "segments": segments, "parts": chain}


def msi_file_hashes(api: InstallerApi, database: int) -> dict[str, str]:
    result: dict[str, str] = {}
    for row in read_rows(api, database,
                         "SELECT `File_`, `HashPart1`, `HashPart2`, `HashPart3`, `HashPart4` FROM `MsiFileHash`", 5):
        parts = [int(value) & 0xFFFFFFFF for value in row[1:]]
        result[row[0]] = b"".join(struct.pack("<I", value) for value in parts).hex()
    return result


def output_path(root: Path, relative: str) -> Path:
    path = root.joinpath(*PurePosixPath(relative).parts)
    if not path.is_file():
        raise FileNotFoundError(path)
    return path


def md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_file_for_tar_member(member: dict[str, Any], tar: dict[str, Any], unpacked: Path) -> Path:
    if member["status"] == "extracted":
        return output_path(Path(tar["destination"]), member["supplement_relative_path"])
    candidates = member.get("existing_output_candidates") or []
    if not candidates:
        raise ValueError(f"exact TAR member has no existing output candidate: {member['member_path']}")
    path = output_path(unpacked, sorted(candidates, key=str.casefold)[0])
    if path.stat().st_size != int(member["member_size_bytes"]) or sha256_file(path) != member["member_sha256"]:
        raise ValueError(f"existing TAR candidate does not match member provenance: {member['member_path']}")
    return path


def audit(input_root: Path, cab_manifest_path: Path, tar_manifest_path: Path,
          unpacked: Path, output: Path) -> dict[str, Any]:
    cab = json.loads(cab_manifest_path.read_text(encoding="utf-8-sig"))
    tar = json.loads(tar_manifest_path.read_text(encoding="utf-8-sig"))
    cab_by_msi: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for item in cab["results"]:
        archive_relative = item["source_relative_path"]
        marker = ".msi.cabinets/"
        if marker not in archive_relative.casefold():
            continue
        msi_relative = archive_relative[:archive_relative.casefold().index(marker)]
        for member in item["members"]:
            cab_by_msi.setdefault(msi_relative.casefold(), []).append((item, member))

    tar_by_basename_size: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for member in tar["members"]:
        key = (PurePosixPath(member["member_path"]).name.casefold(), int(member["member_size_bytes"]))
        tar_by_basename_size.setdefault(key, []).append(member)

    msi_files = sorted(p for p in input_root.rglob("*") if p.is_file() and p.suffix.casefold() == ".msi")
    if not msi_files:
        raise ValueError("no MSI files under input root")
    output.mkdir(parents=True)
    api = InstallerApi()
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for msi_path in msi_files:
        relative = msi_path.relative_to(input_root).as_posix()
        database = 0
        try:
            database = api.open_database(msi_path)
            file_rows = read_rows(api, database,
                                  "SELECT `File`, `Component_`, `FileName`, `FileSize` FROM `File`", 4)
            component_rows = read_rows(api, database,
                                       "SELECT `Component`, `Directory_` FROM `Component`", 2)
            directory_rows = read_rows(api, database,
                                       "SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`", 3)
            components = {row[0]: row[1] for row in component_rows}
            directories = {row[0]: (row[1], row[2]) for row in directory_rows}
            table_names = {row[0] for row in read_rows(api, database, "SELECT `Name` FROM `_Tables`", 1)}
            expected_md5 = msi_file_hashes(api, database) if "MsiFileHash" in table_names else {}
            cab_candidates = cab_by_msi.get(relative.casefold(), [])
            rows_out = []
            for key, component, raw_name, raw_size in file_rows:
                name = long_name(raw_name)
                size = int(raw_size)
                matches = [(cab_info, member, rule) for cab_info, member in cab_candidates
                           for rule, candidate_name in (("msi_file_key", key), ("msi_long_filename", name))
                           if PurePosixPath(member["path"]).name.casefold() == candidate_name.casefold()
                           and int(member["size_bytes"]) == size]
                # One cabinet entry can match both File key and display name; collapse by source path.
                unique_matches: dict[str, tuple[dict[str, Any], dict[str, Any], str]] = {}
                for cab_info, member, rule in matches:
                    identity = (cab_info["source_relative_path"] + "|" + member["path"]).casefold()
                    current = unique_matches.get(identity)
                    if current is None or rule == "msi_file_key":
                        unique_matches[identity] = (cab_info, member, rule)

                candidates: list[dict[str, Any]] = []
                if unique_matches:
                    for cab_info, member, rule in unique_matches.values():
                        path = output_path(Path(cab["output_root"]), cab_info["source_relative_path"] + ".members/" + member["path"])
                        candidates.append({"kind": "cab_member", "match_rule": rule,
                                           "source_path": str(path), "source_size_bytes": path.stat().st_size,
                                           "source_sha256": sha256_file(path)})
                else:
                    loose = tar_by_basename_size.get((PurePosixPath(name).name.casefold(), size), [])
                    for member in loose:
                        path = source_file_for_tar_member(member, tar, unpacked)
                        candidates.append({"kind": "outer_tar_member", "match_rule": "long_filename_and_declared_size",
                                           "source_archive": member["source_archive"],
                                           "source_member_path": member["member_path"],
                                           "source_path": str(path), "source_size_bytes": path.stat().st_size,
                                           "source_sha256": sha256_file(path)})

                if len(candidates) == 1:
                    candidate = candidates[0]
                    if candidate["source_size_bytes"] != size:
                        raise ValueError(f"MSI FileSize mismatch for {key}")
                    expected = expected_md5.get(key)
                    candidate["msi_file_hash_md5"] = expected
                    if expected == "00" * 16 and size == 0:
                        candidate["md5_status"] = "zero_sentinel_for_empty_file"
                    elif expected:
                        candidate["md5_status"] = "match" if expected == md5_file(Path(candidate["source_path"])) else "mismatch"
                    else:
                        candidate["md5_status"] = "not_present_in_msi_file_hash_table"
                else:
                    candidate = None
                component_dir = components.get(component)
                chain = directory_chain(component_dir, directories) if component_dir else None
                rows_out.append({"file_key": key, "component": component, "component_directory": component_dir,
                                 "filename_raw": raw_name, "filename_long": name, "file_size_bytes": size,
                                 "install_directory": chain, "mapping_candidate_count": len(candidates),
                                 "mapping": candidate, "candidate_sources": candidates if len(candidates) != 1 else []})
            results.append({"msi_relative_path": relative, "msi_size_bytes": msi_path.stat().st_size,
                            "msi_sha256": sha256_file(msi_path), "file_row_count": len(rows_out),
                            "mapped_rows": sum(r["mapping_candidate_count"] == 1 for r in rows_out),
                            "unmapped_or_ambiguous_rows": sum(r["mapping_candidate_count"] != 1 for r in rows_out),
                            "msi_file_hash_table_present": "MsiFileHash" in table_names,
                            "msi_hash_rows": len(expected_md5),
                            "md5_matches": sum((r.get("mapping") or {}).get("md5_status") == "match" for r in rows_out),
                            "md5_mismatches": sum((r.get("mapping") or {}).get("md5_status") == "mismatch" for r in rows_out),
                            "zero_hash_empty_file_sentinels": sum((r.get("mapping") or {}).get("md5_status") == "zero_sentinel_for_empty_file" for r in rows_out),
                            "rows_without_msi_hash": sum((r.get("mapping") or {}).get("md5_status") == "not_present_in_msi_file_hash_table" for r in rows_out),
                            "files": rows_out})
        except Exception as exc:
            errors.append({"msi": str(msi_path), "error": f"{type(exc).__name__}: {exc}"})
        finally:
            if database:
                api.close(database)
    manifest = {"schema": "desktop-app-toolkit.msi-payload-mapping.v1",
                "generated_utc": datetime.now(timezone.utc).isoformat(), "input_root": str(input_root),
                "cab_manifest": str(cab_manifest_path), "tar_member_manifest": str(tar_manifest_path),
                "unpacked_root": str(unpacked), "output_root": str(output),
                "msi_count": len(msi_files), "file_rows": sum(x["file_row_count"] for x in results),
                "mapped_rows": sum(x["mapped_rows"] for x in results),
                "unmapped_or_ambiguous_rows": sum(x["unmapped_or_ambiguous_rows"] for x in results),
                "msi_hash_matches": sum(x["md5_matches"] for x in results),
                "msi_hash_mismatches": sum(x["md5_mismatches"] for x in results),
                "zero_hash_empty_file_sentinels": sum(x["zero_hash_empty_file_sentinels"] for x in results),
                "rows_without_msi_hash": sum(x["rows_without_msi_hash"] for x in results),
                "errors": errors, "results": results,
                "scope_note": "MSI payload bytes are matched by File key and size against cabinet members or by long FileName and size against ODIS TAR members; available MSI FileHash MD5 values are checked. Directory tables are preserved as symbolic path chains; root properties are not resolved and no install action is executed."}
    (output / "msi-payload-mapping-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("msi_count", "file_rows", "mapped_rows", "unmapped_or_ambiguous_rows", "msi_hash_matches", "msi_hash_mismatches", "rows_without_msi_hash", "errors")}, ensure_ascii=False))
    return 1 if errors or manifest["unmapped_or_ambiguous_rows"] or manifest["msi_hash_mismatches"] else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Directory of real MSI files")
    parser.add_argument("--cab-manifest", required=True, help="cab-extract manifest")
    parser.add_argument("--tar-manifest", required=True, help="outer TAR member extraction manifest")
    parser.add_argument("--unpacked", required=True, help="Root containing TAR exact-reuse candidates")
    parser.add_argument("--output", required=True, help="New output directory")
    args = parser.parse_args()
    return 0 if audit(Path(args.input).resolve(strict=True), Path(args.cab_manifest).resolve(strict=True),
                      Path(args.tar_manifest).resolve(strict=True), Path(args.unpacked).resolve(strict=True),
                      Path(args.output).resolve(strict=False)) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
