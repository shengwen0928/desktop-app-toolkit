#!/usr/bin/env python3
"""Extract and index IESNA LM-63 photometric light-distribution files (.ies).

Preserves exact source bytes and parses header keywords, TILT directives,
photometric parameters, vertical/horizontal angle arrays, and candela tables.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_ies(raw: bytes) -> dict[str, Any]:
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    header_line = lines[0].strip() if lines else ""
    keywords: dict[str, list[str]] = {}
    tilt_line = None
    data_start_idx = None

    for idx, line in enumerate(lines[1:], start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.upper().startswith("TILT="):
            tilt_line = stripped
            data_start_idx = idx + 1
            break
        if stripped.startswith("[") and "]" in stripped:
            end = stripped.index("]")
            key = stripped[1:end].strip()
            val = stripped[end + 1 :].strip()
            keywords.setdefault(key, []).append(val)

    numeric_tokens: list[float] = []
    if data_start_idx is not None:
        for line in lines[data_start_idx:]:
            for tok in line.replace(",", " ").split():
                try:
                    numeric_tokens.append(float(tok))
                except ValueError:
                    pass

    parsed_params: dict[str, Any] = {}
    if len(numeric_tokens) >= 13:
        num_lamps = int(numeric_tokens[0])
        lumens_per_lamp = numeric_tokens[1]
        multiplier = numeric_tokens[2]
        n_vert = int(numeric_tokens[3])
        n_horiz = int(numeric_tokens[4])
        photometric_type = int(numeric_tokens[5])
        units_type = int(numeric_tokens[6])
        width, length, height = numeric_tokens[7], numeric_tokens[8], numeric_tokens[9]
        ballast_factor = numeric_tokens[10]
        future_use = numeric_tokens[11]
        input_watts = numeric_tokens[12]
        offset = 13
        vert_angles = numeric_tokens[offset : offset + n_vert]
        offset += n_vert
        horiz_angles = numeric_tokens[offset : offset + n_horiz]
        offset += n_horiz
        candela_values = numeric_tokens[offset : offset + n_vert * n_horiz]
        parsed_params = {
            "num_lamps": num_lamps,
            "lumens_per_lamp": lumens_per_lamp,
            "candela_multiplier": multiplier,
            "num_vertical_angles": n_vert,
            "num_horizontal_angles": n_horiz,
            "photometric_type": photometric_type,
            "units_type": units_type,
            "dimensions": {"width": width, "length": length, "height": height},
            "ballast_factor": ballast_factor,
            "future_use": future_use,
            "input_watts": input_watts,
            "vertical_angles": vert_angles,
            "horizontal_angles": horiz_angles,
            "candela_count": len(candela_values),
            "candela_values": candela_values,
        }

    return {
        "header": header_line,
        "keywords": keywords,
        "tilt": tilt_line,
        "numeric_token_count": len(numeric_tokens),
        "photometric_data": parsed_params,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()

    src_root = args.source_dir.resolve(strict=True)
    out_root = args.output_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)

    records = []
    for ies_file in sorted(src_root.rglob("*.ies")):
        rel = ies_file.relative_to(src_root).as_posix()
        raw = ies_file.read_bytes()
        src_sha = sha256_bytes(raw)
        preserved = out_root / "raw" / rel
        preserved.parent.mkdir(parents=True, exist_ok=True)
        preserved.write_bytes(raw)

        parsed = parse_ies(raw)
        parsed_path = out_root / "parsed" / (rel + ".json")
        parsed_path.parent.mkdir(parents=True, exist_ok=True)
        parsed_bytes = (json.dumps({"source_relative_path": rel, "source_sha256": src_sha, **parsed}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        parsed_path.write_bytes(parsed_bytes)

        records.append({
            "source_relative_path": rel,
            "source_size_bytes": len(raw),
            "source_sha256": src_sha,
            "status": "complete",
            "header": parsed["header"],
            "candela_count": parsed["photometric_data"].get("candela_count", 0),
            "outputs": [
                {"path": preserved.relative_to(out_root).as_posix(), "size_bytes": len(raw), "sha256": src_sha},
                {"path": parsed_path.relative_to(out_root).as_posix(), "size_bytes": len(parsed_bytes), "sha256": sha256_bytes(parsed_bytes)},
            ],
        })

    manifest = {
        "schema": "toolkit-ies-photometric-extract-v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "source_root": str(src_root),
        "output_root": str(out_root),
        "file_count": len(records),
        "records": records,
    }
    mpath = args.manifest.resolve()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    mpath.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"files_extracted": len(records), "manifest": str(mpath)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
