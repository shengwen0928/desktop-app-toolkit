"""Extract decoded VBA source modules from real OLE/CFBF VBA projects."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote


CHUNK_SIZE = 1024 * 1024
CFBF_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def safe_name(value: str) -> str:
    if value in ("", ".", ".."):
        raise ValueError(f"unsafe empty VBA module filename: {value!r}")
    return quote(value, safe="-_.() ")


def extract(source: Path, unpacked: Path, destination: Path, manifest_path: Path) -> dict[str, Any]:
    try:
        from oletools.olevba import VBA_Parser
    except ImportError as error:
        raise RuntimeError("VBA source extraction requires the Python 'oletools' package") from error
    source = source.resolve(strict=True)
    unpacked = unpacked.resolve(strict=True)
    destination = destination.resolve(strict=False)
    manifest_path = manifest_path.resolve(strict=False)
    if not source.is_dir() or not unpacked.is_dir():
        raise ValueError("--source and --unpacked must be existing directories")
    if source == unpacked or within(source, unpacked) or within(unpacked, source):
        raise ValueError("--source and --unpacked must be disjoint directory trees")
    if not within(destination, unpacked) or destination == unpacked or destination.exists():
        raise ValueError("--destination must be a new directory under --unpacked")
    if not destination.parent.is_dir():
        raise ValueError("--destination parent must already exist under --unpacked")
    if within(manifest_path, source) or within(manifest_path, unpacked) or manifest_path.exists():
        raise ValueError("--manifest must be a new path outside both source and unpacked trees")

    projects = sorted((path for path in source.rglob("*") if path.is_file() and not path.is_symlink()
                       and path.suffix.casefold() in {".dvb", ".xls"}
                       and path.open("rb").read(8) == CFBF_MAGIC),
                      key=lambda path: path.relative_to(source).as_posix().casefold())
    if not projects:
        raise ValueError("no CFBF .dvb projects found under --source")

    stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=destination.parent))
    project_records: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    skipped_no_vba: list[str] = []
    pcode_records: list[dict[str, Any]] = []
    try:
        pcodedmp_version = importlib.metadata.version("pcodedmp")
    except importlib.metadata.PackageNotFoundError:
        pcodedmp_version = None
    try:
        for project in projects:
            relative = project.relative_to(source).as_posix()
            source_hash = sha256_file(project)
            project_dir = stage / Path(relative + ".vba-source")
            project_dir.mkdir(parents=True)
            parser = VBA_Parser(str(project))
            try:
                if not parser.detect_vba_macros():
                    skipped_no_vba.append(relative)
                    continue
                pcode_record: dict[str, Any] = {
                    "status": "dependency_missing" if pcodedmp_version is None else "empty_or_unavailable",
                    "output": None,
                    "size_bytes": 0,
                    "sha256": None,
                }
                if pcodedmp_version is not None:
                    try:
                        pcode_text = parser.extract_pcode()
                        if pcode_text:
                            pcode_bytes = pcode_text.encode("utf-8", errors="strict")
                            pcode_name = "VBA_P-code.txt"
                            pcode_output = project_dir / pcode_name
                            pcode_output.write_bytes(pcode_bytes)
                            pcode_record = {
                                "status": "extracted",
                                "output": (Path(relative + ".vba-source") / pcode_name).as_posix(),
                                "size_bytes": len(pcode_bytes),
                                "sha256": hashlib.sha256(pcode_bytes).hexdigest(),
                            }
                    except Exception as error:
                        pcode_record = {
                            "status": "error",
                            "error": f"{type(error).__name__}: {error}",
                            "output": None,
                            "size_bytes": 0,
                            "sha256": None,
                        }
                pcode_records.append({"source": relative, "source_sha256": source_hash,
                                      "pcode": pcode_record})
                modules = []
                seen_names: set[str] = set()
                for source_path, stream_path, module_name, code in parser.extract_macros():
                    if not isinstance(code, str):
                        raise ValueError(f"decoded source is not text for module {module_name!r}")
                    relative_module = safe_name(module_name)
                    key = relative_module.casefold()
                    if key in seen_names:
                        raise ValueError(f"duplicate case-insensitive module filename: {module_name!r}")
                    seen_names.add(key)
                    output = project_dir / relative_module
                    output.parent.mkdir(parents=True, exist_ok=True)
                    encoded = code.encode("utf-8", errors="strict")
                    output.write_bytes(encoded)
                    record = {
                        "source_cfbf": relative,
                        "source_cfbf_sha256": source_hash,
                        "ole_stream_path": stream_path,
                        "module_name": module_name,
                        "relative_output": (Path(relative + ".vba-source") / relative_module).as_posix(),
                        "encoding": "UTF-8 encoding of oletools-decoded VBA source text",
                        "size_bytes": len(encoded),
                        "sha256": hashlib.sha256(encoded).hexdigest(),
                        "line_count": code.count("\n") + (1 if code and not code.endswith("\n") else 0),
                    }
                    modules.append(record)
                    files.append(record)
                if not modules:
                    errors.append({"source": relative, "error": "VBA project detected but yielded no source modules"})
                project_records.append({"source": relative, "source_sha256": source_hash,
                                        "module_count": len(modules), "modules": modules,
                                        "pcode": pcode_record})
            except Exception as error:
                errors.append({"source": relative, "error": f"{type(error).__name__}: {error}"})
            finally:
                parser.close()
            if sha256_file(project) != source_hash:
                errors.append({"source": relative, "error": "source hash changed during extraction"})

        if errors:
            shutil.rmtree(stage)
            status = "refused_due_to_project_errors"
        elif destination.exists():
            raise FileExistsError(f"refusing to overwrite destination: {destination}")
        else:
            status = "complete"

        manifest = {
            "schema": "desktop-app-toolkit.vba-project-source-and-pcode-extraction.v2",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "oletools_version": importlib.metadata.version("oletools"),
            "pcodedmp_version": pcodedmp_version,
            "source_root": str(source),
            "unpacked_root": str(unpacked),
            "destination": str(destination),
            "projects_scanned": len(projects),
            "projects_with_vba": len(project_records),
            "projects_skipped_no_vba": skipped_no_vba,
            "modules_extracted": len(files),
            "source_text_bytes_utf8": sum(item["size_bytes"] for item in files),
            "pcode_projects_extracted": sum(item["pcode"]["status"] == "extracted" for item in pcode_records),
            "pcode_projects_with_gaps": sum(item["pcode"]["status"] != "extracted" for item in pcode_records),
            "pcode_records": pcode_records,
            "status": status,
            "errors": errors,
            "projects": project_records,
            "scope_note": "This stores oletools-decoded VBA source and pcodedmp static P-code disassembly as derived UTF-8 text linked to original CFBF hashes and OLE module streams. It preserves the original streams separately through cfbf-extract. It does not recover missing source, execute macros, prove disassembly is complete or semantically equivalent, or translate/implement VBA runtime behavior.",
        }
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        if status == "complete":
            stage.rename(destination)
        return manifest
    except Exception:
        if stage.exists() and within(stage.resolve(), destination.parent.resolve()):
            shutil.rmtree(stage)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application installation/source tree")
    parser.add_argument("--unpacked", required=True, type=Path, help="Existing derived output tree")
    parser.add_argument("--destination", required=True, type=Path, help="New VBA source directory under --unpacked")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside both trees")
    args = parser.parse_args()
    try:
        result = extract(args.source, args.unpacked, args.destination, args.manifest)
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))
    print(json.dumps({key: result[key] for key in
                      ("oletools_version", "pcodedmp_version", "projects_scanned", "projects_with_vba", "projects_skipped_no_vba", "modules_extracted",
                       "source_text_bytes_utf8", "pcode_projects_extracted", "pcode_projects_with_gaps", "status", "errors")}, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
