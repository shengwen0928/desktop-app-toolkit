"""Generic Color Book (.acb) Decoder & Calibration Solver (`acb_color_decoder.py`).
Supports:
  - Plaintext `<RGB8>` color books -> exact RGB & #RRGGBB
  - Encrypted `<RGB8Encrypt>` 3-char per-channel color books -> structural extraction
    (detects fixed channel marker `'H'` at R[1], G[2], B[0]) and calibration-pair solver
  - Direct Rust `const COLOR_BOOK: &[ColorSwatch]` export
"""
import argparse
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def build_calibration_table(calib_json: Path) -> dict[str, dict[str, int]]:
    """Build per-channel (R/G/B) 3-char token -> uint8 lookup from calibration pairs."""
    pairs = json.loads(calib_json.read_text(encoding="utf-8-sig"))
    lut = {"R": {}, "G": {}, "B": {}}
    for item in pairs:
        rgb = item["rgb"]
        toks = item["enc_tokens"]
        lut["R"][toks[0]] = int(rgb[0])
        lut["G"][toks[1]] = int(rgb[1])
        lut["B"][toks[2]] = int(rgb[2])
    return lut


def decode_acb(acb_path: Path, out_rs: Path | None = None, calib_path: Path | None = None) -> dict:
    tree = ET.parse(acb_path)
    root = tree.getroot()
    book_name = root.findtext("bookName") or acb_path.stem
    lut = build_calibration_table(calib_path) if calib_path else {"R": {}, "G": {}, "B": {}}

    swatches = []
    plain_count = 0
    enc_count = 0
    calibrated_hits = 0

    for ce in root.iter("colorEntry"):
        cname = (ce.findtext("colorName") or "").strip()
        rgb_el = ce.find("RGB8")
        enc_el = ce.find("RGB8Encrypt")
        if rgb_el is not None:
            plain_count += 1
            r = int(rgb_el.findtext("red") or 0)
            g = int(rgb_el.findtext("green") or 0)
            b = int(rgb_el.findtext("blue") or 0)
            swatches.append({"name": cname, "rgb": [r, g, b], "hex": f"#{r:02X}{g:02X}{b:02X}", "encrypted": False})
        elif enc_el is not None:
            enc_count += 1
            er = enc_el.findtext("redEncrypt") or ""
            eg = enc_el.findtext("greenEncrypt") or ""
            eb = enc_el.findtext("blueEncrypt") or ""
            r_val = lut["R"].get(er)
            g_val = lut["G"].get(eg)
            b_val = lut["B"].get(eb)
            if r_val is not None and g_val is not None and b_val is not None:
                calibrated_hits += 1
                swatches.append({"name": cname, "rgb": [r_val, g_val, b_val], "hex": f"#{r_val:02X}{g_val:02X}{b_val:02X}", "enc_tokens": [er, eg, eb], "encrypted": False, "calibrated": True})
            else:
                swatches.append({
                    "name": cname,
                    "enc_tokens": [er, eg, eb],
                    "channel_markers_valid": (len(er) == 3 and er[1] == "H" and len(eg) == 3 and eg[2] == "H" and len(eb) == 3 and eb[0] == "H"),
                    "encrypted": True,
                })

    if out_rs:
        safe = re.sub(r"[^A-Za-z0-9_]", "_", acb_path.stem).upper()
        lines = [
            f"//! Auto-extracted Color Book table from: {acb_path.name}",
            "#![allow(dead_code)]",
            "",
            "pub struct ColorSwatchSpec { pub name: &'static str, pub rgb: [u8; 3], pub raw_token: &'static str }",
            f"pub const COLOR_BOOK_{safe}: &[ColorSwatchSpec] = &[",
        ]
        for s in swatches[:200]:
            nm = s["name"].replace("\\", "\\\\").replace('"', '\\"')
            if not s["encrypted"]:
                r, g, b = s["rgb"]
                lines.append(f'    ColorSwatchSpec {{ name: "{nm}", rgb: [{r}, {g}, {b}], raw_token: "{s["hex"]}" }},')
            else:
                tok = ",".join(s["enc_tokens"])
                lines.append(f'    ColorSwatchSpec {{ name: "{nm}", rgb: [0, 0, 0], raw_token: "{tok}" }},')
        lines.append("];")
        out_rs.parent.mkdir(parents=True, exist_ok=True)
        out_rs.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "file": str(acb_path),
        "book_name": book_name,
        "total_swatches": len(swatches),
        "plaintext_count": plain_count,
        "encrypted_count": enc_count,
        "calibrated_hits": calibrated_hits,
        "sample": swatches[:10],
        "output_rs": str(out_rs) if out_rs else None,
    }


def main():
    p = argparse.ArgumentParser(description="Generic Color Book (.acb) Decoder & Calibration Rust Exporter")
    p.add_argument("--acb", required=True, help="Path to .acb file")
    p.add_argument("--out-rs", default=None, help="Optional Rust output file")
    p.add_argument("--calibrate", default=None, help="Optional JSON calibration pairs [{rgb:[r,g,b], enc_tokens:[er,eg,eb]}]")
    args = p.parse_args()
    print(json.dumps(decode_acb(Path(args.acb), Path(args.out_rs) if args.out_rs else None, Path(args.calibrate) if args.calibrate else None), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
