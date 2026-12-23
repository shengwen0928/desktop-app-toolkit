#!/usr/bin/env python3
"""Batch-decode extracted WPF .baml binary streams into readable JSON + XAML outlines.

Uses `deep_baml_decompiler.parse_msbaml_records` to decode MSBAML headers,
assembly/type/attribute/string tables, elements, properties, and text records
from every `.baml` file discovered under an input directory (or listed in an
ILSpy route-run manifest), recording exact source/output SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from deep_baml_decompiler import parse_msbaml_records


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render_xaml_outline(decoded: dict[str, Any]) -> str:
    lines = ["<!-- Reconstructed structural XAML outline from MSBAML binary stream -->"]
    elems = decoded.get("elements") or []
    props = decoded.get("properties") or []
    texts = decoded.get("texts") or []
    if not elems:
        lines.append("<!-- No ElementStart records decoded -->")
        return "\n".join(lines) + "\n"
    root = escape(str(elems[0]))
    lines.append(f"<{root}>")
    for el in elems[1:]:
        lines.append(f"  <{escape(str(el))} />")
    if props:
        lines.append("  <!-- Decoded Properties -->")
        for p in props[:500]:
            if isinstance(p, dict):
                k = escape(str(p.get("name") or p.get("attribute") or "Prop"))
                v = escape(str(p.get("value") or ""))
                lines.append(f'  <!-- {k}="{v}" -->')
            else:
                lines.append(f"  <!-- {escape(str(p))} -->")
    if texts:
        lines.append("  <!-- Decoded Text Nodes -->")
        for t in texts[:500]:
            lines.append(f"  <!-- {escape(str(t))} -->")
    lines.append(f"</{root}>")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ilspy-manifest", type=Path, help="Optional ILSpy toolkit-extraction-run-v1 manifest to enumerate .baml files")
    parser.add_argument("--input-dir", type=Path, help="Optional directory to recursively scan for .baml files")
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()

    if not args.ilspy_manifest and not args.input_dir:
        parser.error("provide --ilspy-manifest or --input-dir")

    baml_items: list[tuple[str, Path]] = []
    seen: set[str] = set()

    if args.ilspy_manifest:
        m = json.loads(args.ilspy_manifest.resolve(strict=True).read_text(encoding="utf-8-sig"))
        base = Path(m["output_root"]).resolve(strict=True)
        for rec in m.get("records", []):
            for out in rec.get("outputs", []):
                rel = str(out.get("path", ""))
                if rel.lower().endswith(".baml") and rel.casefold() not in seen:
                    seen.add(rel.casefold())
                    baml_items.append((rel, base / rel))

    if args.input_dir:
        in_dir = args.input_dir.resolve(strict=True)
        for p in sorted(in_dir.rglob("*.baml")):
            rel = p.relative_to(in_dir).as_posix()
            if rel.casefold() not in seen:
                seen.add(rel.casefold())
                baml_items.append((rel, p))

    out_root = args.output_root.resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    valid_count = 0
    invalid_count = 0

    for rel, bpath in baml_items:
        raw = bpath.read_bytes()
        src_sha = sha256_bytes(raw)
        decoded = parse_msbaml_records(raw, include_records=True, include_tables=True)
        is_valid = bool(decoded.get("valid_msbaml"))
        if is_valid:
            valid_count += 1
        else:
            invalid_count += 1

        json_out = out_root / (rel + ".decoded.json")
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_bytes = (json.dumps({"source_baml_relpath": rel, "source_sha256": src_sha, **decoded}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        json_out.write_bytes(json_bytes)

        xaml_out = out_root / (rel[:-5] + ".outline.xaml")
        xaml_bytes = render_xaml_outline(decoded).encode("utf-8")
        xaml_out.write_bytes(xaml_bytes)

        records.append({
            "source_baml_relpath": rel,
            "source_size_bytes": len(raw),
            "source_sha256": src_sha,
            "valid_msbaml": is_valid,
            "element_count": len(decoded.get("elements") or []),
            "property_count": len(decoded.get("properties") or []),
            "text_count": len(decoded.get("texts") or []),
            "outputs": [
                {"path": json_out.relative_to(out_root).as_posix(), "size_bytes": len(json_bytes), "sha256": sha256_bytes(json_bytes)},
                {"path": xaml_out.relative_to(out_root).as_posix(), "size_bytes": len(xaml_bytes), "sha256": sha256_bytes(xaml_bytes)},
            ],
        })

    manifest = {
        "schema": "toolkit-baml-batch-decompile-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "output_root": str(out_root),
        "total_baml_files": len(records),
        "valid_msbaml_count": valid_count,
        "invalid_msbaml_count": invalid_count,
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "total_baml_files": len(records),
        "valid_msbaml_count": valid_count,
        "invalid_msbaml_count": invalid_count,
        "manifest": str(mpath),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
