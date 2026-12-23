#!/usr/bin/env python3
"""Fetch ODIS manifest payload archives and verify their declared size/SHA-256.

This performs network reads and writes only the named payload archives under a
new output directory. It never launches an installer or extracts an archive.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_manifest(path: Path, base_url: str) -> list[dict]:
    root = ET.parse(path).getroot()
    entries = []
    for payload in (n for n in root.iter() if local_name(n.tag) == "Payload"):
        for item in payload:
            if local_name(item.tag) != "File":
                continue
            relative = (item.text or "").strip().replace("\\", "/")
            rel = PurePosixPath(relative)
            if not relative or rel.is_absolute() or any(p in ("", ".", "..") for p in rel.parts):
                raise ValueError(f"unsafe/empty payload path in {path}: {relative!r}")
            if ":" in relative or re.match(r"^[A-Za-z]:", relative):
                raise ValueError(f"drive-qualified payload path in {path}: {relative!r}")
            size_text = item.attrib.get("sizePacked")
            digest = item.attrib.get("checkSum", "").strip().lower()
            if not size_text or not size_text.isdecimal() or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError(f"missing/invalid packed size or SHA-256 in {path}: {relative!r}")
            url = urllib.parse.urljoin(base_url.rstrip("/") + "/", relative)
            parts = urllib.parse.urlsplit(url)
            if parts.scheme != "https" or not parts.netloc:
                raise ValueError(f"payload URL must use HTTPS: {url}")
            entries.append({"manifest": str(path.resolve()), "relative_path": rel.as_posix(),
                            "url": url, "expected_size_bytes": int(size_text),
                            "expected_sha256": digest})
    if not entries:
        raise ValueError(f"no Payload/File entries found in {path}")
    return entries


def hash_file(path: Path) -> tuple[int, str]:
    size = 0
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def fetch(entry: dict, root: Path, timeout: float) -> dict:
    target = root.joinpath(*PurePosixPath(entry["relative_path"]).parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    expected = (entry["expected_size_bytes"], entry["expected_sha256"])
    if target.exists():
        actual = hash_file(target)
        if actual != expected:
            raise ValueError(f"existing output differs from manifest; refusing overwrite: {target}")
        return {**entry, "output": str(target), "actual_size_bytes": actual[0],
                "actual_sha256": actual[1], "status": "already_exact"}

    temporary = target.with_name(target.name + ".download-part")
    if temporary.exists():
        raise ValueError(f"partial download already exists; inspect/remove explicitly: {temporary}")
    request = urllib.request.Request(entry["url"], headers={"User-Agent": "desktop-app-toolkit/ODIS-payload-fetch"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, temporary.open("xb") as output:
            content_length = response.headers.get("Content-Length")
            if content_length and content_length.isdecimal() and int(content_length) != expected[0]:
                raise ValueError(f"HTTP Content-Length differs from manifest: {entry['relative_path']}")
            digest = hashlib.sha256()
            size = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > expected[0]:
                    raise ValueError(f"download exceeds manifest size: {entry['relative_path']}")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        actual_hash = digest.hexdigest()
        if size != expected[0] or actual_hash != expected[1]:
            raise ValueError(f"download size/SHA-256 mismatch for {entry['relative_path']}: {size}, {actual_hash}")
        temporary.replace(target)
        return {**entry, "output": str(target), "actual_size_bytes": size,
                "actual_sha256": actual_hash, "status": "downloaded_verified"}
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", action="append", required=True, help="ODIS package XML; repeatable")
    parser.add_argument("--base-url", required=True, help="HTTPS CDN base matching the manifest's relative Payload/File paths")
    parser.add_argument("--output", required=True, help="new payload output directory")
    parser.add_argument("--report", help="optional JSON operation report path")
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()

    try:
        base_parts = urllib.parse.urlsplit(args.base_url)
        if base_parts.scheme != "https" or not base_parts.netloc:
            raise ValueError("--base-url must be an HTTPS URL")
        entries = []
        for value in args.manifest:
            entries.extend(parse_manifest(Path(value), args.base_url))
        unique = {}
        for entry in entries:
            key = entry["relative_path"].casefold()
            previous = unique.get(key)
            if previous and (previous["expected_size_bytes"], previous["expected_sha256"]) != (
                    entry["expected_size_bytes"], entry["expected_sha256"]):
                raise ValueError(f"conflicting manifest entries for {entry['relative_path']}")
            unique.setdefault(key, entry)
        root = Path(args.output).resolve()
        root.mkdir(parents=True, exist_ok=True)
        records = [fetch(entry, root, args.timeout) for entry in unique.values()]
        report = {"schema": "desktop-app-toolkit.odis-manifest-payload-fetch.v1",
                  "base_url": args.base_url, "output_root": str(root),
                  "status": "complete", "payloads": records}
        if args.report:
            report_path = Path(args.report).resolve()
            if report_path.exists():
                raise ValueError(f"report already exists; refusing overwrite: {report_path}")
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
