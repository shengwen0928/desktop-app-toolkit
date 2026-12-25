#!/usr/bin/env python3
"""Generic System-Variable Value-Spec Extractor.

100% portable (zero hardcoded paths). Reads a target-application system
variable catalog (Rust ``CatalogEntry``-style struct literals with the fields
``name``, ``data_type``, ``storage``, ``default_value``, ``description``, or a
JSON list/object with the same keys) and emits a structured JSON report with
conservative, verifiable value-range hints so the remaining unimplemented
variables can be translated to Rust without manual doc lookups.

Range hints are only produced when the description states them explicitly:
- ``range``   : ``range from 1 to 6``, ``from 0 to 100``, ``between 1 and 10``.
- ``enum``    : a ``Value<TAB>Description`` table (``0 ... 1 ... 2 ...``).
- ``bitcode`` : such a table whose description says it is a sum / bitcode and
                whose values are all 0 or powers of two (``mask`` = their sum).
Anything else yields ``range_hint: null`` (never guessed).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_RUST_STR = r'"((?:[^"\\]|\\.)*)"'
_FIELDS = ("name", "data_type", "storage", "default_value", "description")
_ENTRY_RE = re.compile(
    r"".join(rf"\b{f}\s*:\s*{_RUST_STR}\s*,?\s*" for f in _FIELDS)
)
_ESCAPE_RE = re.compile(r"\\(u\{[0-9a-fA-F]+\}|.)", re.S)
_SIMPLE_ESC = {"t": "\t", "n": "\n", "r": "\r", '"': '"', "'": "'", "\\": "\\", "0": "\0"}

_NUM = r"-?\d+(?:\.\d+)?"
_RANGE_RES = (
    re.compile(rf"\brange\s+(?:of\s+|from\s+)?({_NUM})\s+(?:to|through)\s+({_NUM})", re.I),
    re.compile(rf"\bfrom\s+({_NUM})\s+(?:to|through)\s+({_NUM})", re.I),
    re.compile(rf"\bbetween\s+({_NUM})\s+and\s+({_NUM})", re.I),
    re.compile(rf"\bvalid\s+values?\s+(?:are\s+)?({_NUM})\s+(?:to|through)\s+({_NUM})", re.I),
)
_TABLE_HEAD_RE = re.compile(r"\bValue\s+Description\b")
_ROW_START_RE = re.compile(r"(?:(?<=\s)|^)(-?\d+)[ \t]*\t+")
_OBSOLETE_RE = re.compile(r"\bobsolete\b", re.I)
_READONLY_RE = re.compile(r"\bread-only\b", re.I)
_UNITS_RE = re.compile(r"\(\s*imperial\s*\)|\(\s*metric\s*\)", re.I)
_BITCODE_RE = re.compile(r"\bbit\s*code\b|\bbitcode\b|\bsum of\b", re.I)


def _unescape(val: str) -> str:
    def repl(m: "re.Match[str]") -> str:
        tok = m.group(1)
        if tok.startswith("u{"):
            try:
                return chr(int(tok[2:-1], 16))
            except (ValueError, OverflowError):
                return m.group(0)
        return _SIMPLE_ESC.get(tok, m.group(0))

    return _ESCAPE_RE.sub(repl, val)


def _to_num(text: str) -> Any:
    return float(text) if "." in text else int(text)


def load_entries(path: Path) -> List[Dict[str, str]]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    entries: List[Dict[str, str]] = []
    if path.suffix.lower() == ".json":
        data: Any = json.loads(text)
        if isinstance(data, dict):
            for key in ("variables", "sysvars", "entries", "items"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break
        if not isinstance(data, list):
            raise ValueError("JSON catalog must be a list or an object with a variables/sysvars/entries list")
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip():
                entries.append({f: str(item.get(f, "") or "") for f in _FIELDS})
    else:
        for m in _ENTRY_RE.finditer(text):
            entries.append({f: _unescape(m.group(i + 1)) for i, f in enumerate(_FIELDS)})
    seen = set()
    unique: List[Dict[str, str]] = []
    for e in entries:
        key = e["name"].strip().upper()
        if key and key not in seen:
            seen.add(key)
            e["name"] = key
            # Catalog generators often store tab separators as a literal backslash-t pair.
            e["description"] = e["description"].replace("\\t", "\t").replace("\\n", "\n")
            unique.append(e)
    if not unique:
        raise ValueError(f"Catalog yielded 0 entries: {path}")
    return unique


def load_implemented(path: Path) -> set:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("implemented_in_catalog"), list):
        raise ValueError("implemented report must be a JSON object with an 'implemented_in_catalog' list")
    return {str(n).strip().upper() for n in data["implemented_in_catalog"]}


def _parse_table(description: str) -> List[Dict[str, Any]]:
    head = _TABLE_HEAD_RE.search(description)
    if not head:
        return []
    body = description[head.end():]
    starts = list(_ROW_START_RE.finditer(body))
    rows: List[Dict[str, Any]] = []
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(body)
        meaning = body[m.end():end]
        if i + 1 == len(starts):
            # trailing prose after the last row starts at a double space / NOTE
            meaning = re.split(r"\s{2,}|\bNOTE\b", meaning.strip(), maxsplit=1)[0]
        meaning = re.sub(r"\s+", " ", meaning).strip()
        rows.append({"value": int(m.group(1)), "meaning": meaning[:120]})
    values = [r["value"] for r in rows]
    if len(rows) < 2 or len(set(values)) != len(values):
        return []
    return rows


def infer_range_hint(description: str) -> Optional[Dict[str, Any]]:
    rows = _parse_table(description)
    stated: Optional[Dict[str, Any]] = None
    for rx in _RANGE_RES:
        m = rx.search(description)
        if m:
            lo, hi = _to_num(m.group(1)), _to_num(m.group(2))
            if lo < hi:
                stated = {"min": lo, "max": hi, "source": re.sub(r"\s+", " ", m.group(0))}
                break
    if rows:
        values = [r["value"] for r in rows]
        is_bit = bool(_BITCODE_RE.search(description)) and all(
            v == 0 or (v > 0 and v & (v - 1) == 0) for v in values
        )
        hint: Dict[str, Any] = {"kind": "bitcode" if is_bit else "enum", "values": rows}
        if is_bit:
            hint["mask"] = sum(v for v in values if v > 0)
        if stated:
            hint["stated_range"] = stated
        return hint
    if stated:
        return {"kind": "range", **stated}
    return None


def build_entry(e: Dict[str, str], excerpt_len: int) -> Dict[str, Any]:
    desc = e["description"]
    flat = re.sub(r"\s+", " ", desc).strip()
    return {
        "name": e["name"],
        "data_type": e["data_type"],
        "storage": e["storage"],
        "default_value": e["default_value"],
        "is_read_only": bool(_READONLY_RE.search(desc)),
        "is_obsolete": bool(_OBSOLETE_RE.search(desc)),
        "has_units_default": bool(_UNITS_RE.search(e["default_value"]) or _UNITS_RE.search(desc)),
        "range_hint": infer_range_hint(desc),
        "description_excerpt": flat if len(flat) <= excerpt_len else flat[: excerpt_len - 3] + "...",
    }


def _count(values: List[str]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Generic System-Variable Value-Spec Extractor.")
    p.add_argument("--catalog", required=True, help="Target-app system variable catalog (.rs or .json).")
    p.add_argument("--implemented-report", default="", help="Optional sysvar-parity-auditor JSON report; its implemented variables are excluded.")
    p.add_argument("--storage", nargs="+", action="append", default=[], help="Keep only these storage values (case-insensitive; repeatable).")
    p.add_argument("--data-type", nargs="+", action="append", default=[], help="Keep only these data types (case-insensitive; repeatable).")
    p.add_argument("--exclude-obsolete", action="store_true", help="Drop entries marked Obsolete.")
    p.add_argument("--exclude-readonly", action="store_true", help="Drop entries marked Read-only.")
    p.add_argument("--limit", type=int, default=0, help="Maximum number of output entries (0 = unlimited).")
    p.add_argument("--excerpt-length", type=int, default=240, help="Max characters of description_excerpt.")
    p.add_argument("--output-report", required=True, help="Path to write the structured JSON report.")
    args = p.parse_args(argv)

    if args.limit < 0 or args.excerpt_length < 4:
        print("error: --limit must be >= 0 and --excerpt-length >= 4", file=sys.stderr)
        return 2
    storages = {s.lower() for grp in args.storage for s in grp}
    dtypes = {s.lower() for grp in args.data_type for s in grp}

    try:
        entries = load_entries(Path(args.catalog))
        implemented = load_implemented(Path(args.implemented_report)) if args.implemented_report else set()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    matched: List[Dict[str, Any]] = []
    for e in entries:
        if e["name"] in implemented:
            continue
        if storages and e["storage"].strip().lower() not in storages:
            continue
        if dtypes and e["data_type"].strip().lower() not in dtypes:
            continue
        item = build_entry(e, args.excerpt_length)
        if args.exclude_obsolete and item["is_obsolete"]:
            continue
        if args.exclude_readonly and item["is_read_only"]:
            continue
        matched.append(item)

    total = len(matched)
    if args.limit:
        matched = matched[: args.limit]
    report = {
        "catalog_entry_count": len(entries),
        "excluded_implemented_count": len(implemented),
        "summary": {
            "total_matched": total,
            "returned": len(matched),
            "by_storage": _count([m["storage"] for m in matched]),
            "by_data_type": _count([m["data_type"] for m in matched]),
            "by_range_kind": _count([(m["range_hint"] or {}).get("kind", "none") for m in matched]),
            "with_explicit_range_count": sum(1 for m in matched if m["range_hint"] is not None),
        },
        "entries": matched,
    }
    out = Path(args.output_report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
