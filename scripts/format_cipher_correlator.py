"""Generic Encoding, Entropy & Known-Pair Decoder Synthesizer (`format_cipher_correlator.py`).
Analyzes unknown binary/text asset blobs for Shannon entropy, compression headers
(zlib/gzip/zstd), repeating XOR key length (Index of Coincidence), and infers
exact substitution tables or affine/XOR transforms from authorized `(token, value)`
pairs (e.g. rendered swatch RGB vs encoded token), emitting compilable Rust decoders.
"""
from __future__ import annotations

import argparse
import base64
import bz2
import gzip
import json
import math
import re
import subprocess
import tempfile
import zlib
from collections import Counter
from pathlib import Path


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def detect_container_signature(data: bytes) -> str:
    if data.startswith(b"\x78\x9c") or data.startswith(b"\x78\xda") or data.startswith(b"\x78\x01"):
        return "zlib"
    if data.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    return "unknown_or_custom"


def infer_xor_key_length(data: bytes, max_len: int = 16) -> dict:
    if len(data) < 32:
        return {"best_key_len": 1, "coincidence": 0.0}
    best_len = 1
    best_ic = -1.0
    for klen in range(1, min(max_len, len(data) // 4) + 1):
        matches = sum(1 for i in range(len(data) - klen) if data[i] == data[i + klen])
        ic = matches / max(1, len(data) - klen)
        if ic > best_ic:
            best_ic = ic
            best_len = klen
    return {"best_key_len": best_len, "coincidence": round(best_ic, 4)}


def recover_repeating_xor_ascii(data: bytes, key_len: int) -> tuple[bytes, bytes, float]:
    """Recover repeating XOR key assuming plaintext is mostly printable ASCII."""
    key_bytes = bytearray()
    for pos in range(key_len):
        col = data[pos::key_len]
        best_k = 0
        best_score = -1.0
        for k in range(256):
            dec = [b ^ k for b in col]
            printable = sum(1 for c in dec if 32 <= c <= 126 or c in (9, 10, 13))
            alnum = sum(1 for c in dec if 65 <= c <= 90 or 97 <= c <= 122 or 48 <= c <= 57 or c == 95)
            sc = (printable * 2.0 + alnum) / max(1, len(col))
            if sc > best_score:
                best_score = sc
                best_k = k
        key_bytes.append(best_k)
    plain = bytes(data[i] ^ key_bytes[i % key_len] for i in range(len(data)))
    ratio = sum(1 for c in plain if 32 <= c <= 126 or c in (9, 10, 13)) / max(1, len(plain))
    return bytes(key_bytes), plain, round(ratio, 4)


def auto_unwrap_blob(data: bytes) -> dict:
    """Attempt Base64, zlib/gzip decompression, or repeating-XOR ASCII recovery."""
    import base64
    import zlib
    sig = detect_container_signature(data)
    if sig == "zlib":
        try:
            out = zlib.decompress(data)
            return {"unwrapped": True, "method": "zlib", "bytes": len(out), "preview": out[:80].decode("utf-8", errors="replace")}
        except Exception:
            pass
    if len(data) >= 16 and all(32 <= b <= 126 or b in (10, 13) for b in data[:64]):
        try:
            b64 = base64.b64decode(data.strip(), validate=True)
            if b64:
                return {"unwrapped": True, "method": "base64", "bytes": len(b64), "preview": b64[:80].decode("utf-8", errors="replace")}
        except Exception:
            pass
    xor_info = infer_xor_key_length(data, max_len=12)
    klen = xor_info["best_key_len"]
    key_b, plain, ratio = recover_repeating_xor_ascii(data, klen)
    if ratio >= 0.85:
        return {"unwrapped": True, "method": f"repeating_xor_len_{klen}", "key_hex": key_b.hex(), "ascii_ratio": ratio, "preview": plain[:80].decode("ascii", errors="replace")}
    return {"unwrapped": False, "method": sig, "ascii_ratio": ratio}


def infer_char_lut_from_pairs(pairs: list[tuple[str, int]]) -> dict:
    """Given `(encoded_token, target_int)` pairs (e.g. fixed-width custom radix or char LUT),
    attempt single-char substitution/radix inference and affine verification."""
    if not pairs:
        return {"solved": False, "method": "none"}

    # Try exact lookup table first + positional radix base-B check
    token_len = len(pairs[0][0])
    if all(len(t) == token_len for t, _ in pairs) and token_len >= 1:
        # Check if 1-char direct LUT or 2/3-char base-K positional encoding
        alphabet = sorted({ch for t, _ in pairs for ch in t})
        if token_len == 1:
            lut = {t: v for t, v in pairs}
            return {"solved": True, "method": "direct_1char_lut", "lut": lut}

        # Check simple ASCII-offset base-K (e.g. Base-16 / Base-64 / custom alphabet)
        if len(pairs) >= 4:
            # Test affine on integer value if tokens are hex/decimal
            try:
                raw_vals = [int(t, 16) for t, _ in pairs]
                x0, y0 = raw_vals[0], pairs[0][1]
                x1, y1 = raw_vals[1], pairs[1][1]
                if x1 != x0 and (y1 - y0) % (x1 - x0) == 0:
                    a = (y1 - y0) // (x1 - x0)
                    b = y0 - a * x0
                    if all(a * x + b == y for x, y in zip(raw_vals, [p[1] for p in pairs])):
                        return {"solved": True, "method": "hex_affine", "a": a, "b": b}
            except ValueError:
                pass

    lut = {t: v for t, v in pairs}
    return {"solved": True, "method": "exact_pair_table", "entries": len(lut), "lut": lut}


def emit_rust_decoder(inferred: dict) -> str:
    method = inferred.get("method", "exact_pair_table")
    if method == "hex_affine":
        a, b = inferred["a"], inferred["b"]
        return f"""#![allow(dead_code)]

pub fn decode_token(token: &str) -> Option<i64> {{
    let raw = i64::from_str_radix(token.trim(), 16).ok()?;
    Some(raw.wrapping_mul({a}i64).wrapping_add({b}i64))
}}
"""
    lut = inferred.get("lut", {})
    arms = "\n".join(f'        "{k}" => Some({v}i64),' for k, v in sorted(lut.items()))
    return f"""#![allow(dead_code)]

pub fn decode_token(token: &str) -> Option<i64> {{
    match token.trim() {{
{arms}
        _ => None,
    }}
}}
"""


def peel_multi_layer_encoding(data: bytes, max_depth: int = 8) -> dict:
    """Recursively peel compression & text encodings (zlib/gzip/bz2/hex/base64/base32/base85)
    inspired by `ljagiello/ctf-skills` multi-layer forensic triage."""
    cur = data
    layers: list[str] = []
    for _ in range(max_depth):
        s = cur.strip()
        if cur[:2] in (b"\x78\x9c", b"\x78\x01", b"\x78\xda"):
            try:
                cur = zlib.decompress(cur)
                layers.append("zlib")
                continue
            except Exception:
                pass
        if cur[:2] == b"\x1f\x8b":
            try:
                cur = gzip.decompress(cur)
                layers.append("gzip")
                continue
            except Exception:
                pass
        if cur[:3] == b"BZh":
            try:
                cur = bz2.decompress(cur)
                layers.append("bz2")
                continue
            except Exception:
                pass
        if len(s) >= 8 and len(s) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", s):
            try:
                nxt = bytes.fromhex(s.decode("ascii"))
                if nxt != cur:
                    cur = nxt
                    layers.append("hex")
                    continue
            except Exception:
                pass
        if len(s) >= 8 and len(s) % 8 == 0 and re.fullmatch(rb"[A-Z2-7=]+", s):
            try:
                nxt = base64.b32decode(s)
                if nxt and nxt != cur:
                    cur = nxt
                    layers.append("base32")
                    continue
            except Exception:
                pass
        if len(s) >= 8 and len(s) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/=]+", s):
            try:
                nxt = base64.b64decode(s, validate=True)
                if nxt and nxt != cur:
                    cur = nxt
                    layers.append("base64")
                    continue
            except Exception:
                pass
        break
    return {
        "layers_peeled": layers,
        "depth": len(layers),
        "final_bytes": len(cur),
        "preview": cur[:120].decode("utf-8", errors="replace"),
    }


def tea_decrypt_block(v0: int, v1: int, key: list[int], rounds: int = 32) -> tuple[int, int]:
    """Standard TEA block decryption (DELTA=0x9e3779b9), fused from `Huoxing999/ctf-skills`."""
    delta = 0x9E3779B9
    mask = 0xFFFFFFFF
    total = (delta * rounds) & mask
    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4) + key[2]) ^ (v0 + total) ^ ((v0 >> 5) + key[3]))) & mask
        v0 = (v0 - (((v1 << 4) + key[0]) ^ (v1 + total) ^ ((v1 >> 5) + key[1]))) & mask
        total = (total - delta) & mask
    return v0, v1


def xtea_decrypt_block(v0: int, v1: int, key: list[int], rounds: int = 32) -> tuple[int, int]:
    """Standard XTEA block decryption (DELTA=0x9e3779b9), fused from `Huoxing999/ctf-skills`."""
    delta = 0x9E3779B9
    mask = 0xFFFFFFFF
    total = (delta * rounds) & mask
    for _ in range(rounds):
        v1 = (v1 - (((v0 << 4 ^ v0 >> 5) + v0) ^ (total + key[(total >> 11) & 3]))) & mask
        total = (total - delta) & mask
        v0 = (v0 - (((v1 << 4 ^ v1 >> 5) + v1) ^ (total + key[total & 3]))) & mask
    return v0, v1


def detect_pe_packers(data: bytes) -> list[str]:
    """Detect common PE packers/protectors (UPX, MPRESS, PEtite, FSG, Themida, VMProtect)."""
    packers = (
        (b"UPX0", "UPX"), (b"UPX1", "UPX"), (b"UPX!", "UPX"),
        (b"MPRESS1", "MPRESS"), (b"PEtite", "PEtite"), (b"FSG ", "FSG"),
        (b"Themida", "Themida"), (b"VMProtect", "VMProtect"),
    )
    found: list[str] = []
    for sig, name in packers:
        if sig in data and name not in found:
            found.append(name)
    return found


def classify_hash_hex(hex_str: str) -> str:
    """Classify hex digest by length (MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512)."""
    s = hex_str.strip()
    if not re.fullmatch(r"[0-9a-fA-F]+", s):
        return "NonHex"
    return {32: "MD5", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}.get(len(s), "Unknown")


def emit_rust_tea_xtea_module() -> str:
    """Emit zero-dep constant-time Rust TEA/XTEA block cipher & ct_eq verifier."""
    return """pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff: u8 = 0;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}
pub fn tea_decrypt(mut v0: u32, mut v1: u32, k: &[u32; 4], rounds: u32) -> (u32, u32) {
    let delta: u32 = 0x9E37_79B9;
    let mut sum: u32 = delta.wrapping_mul(rounds);
    for _ in 0..rounds {
        v1 = v1.wrapping_sub(((v0 << 4).wrapping_add(k[2])) ^ (v0.wrapping_add(sum)) ^ ((v0 >> 5).wrapping_add(k[3])));
        v0 = v0.wrapping_sub(((v1 << 4).wrapping_add(k[0])) ^ (v1.wrapping_add(sum)) ^ ((v1 >> 5).wrapping_add(k[1])));
        sum = sum.wrapping_sub(delta);
    }
    (v0, v1)
}
pub fn xtea_decrypt(mut v0: u32, mut v1: u32, k: &[u32; 4], rounds: u32) -> (u32, u32) {
    let delta: u32 = 0x9E37_79B9;
    let mut sum: u32 = delta.wrapping_mul(rounds);
    for _ in 0..rounds {
        v1 = v1.wrapping_sub((((v0 << 4) ^ (v0 >> 5)).wrapping_add(v0)) ^ (sum.wrapping_add(k[((sum >> 11) & 3) as usize])));
        sum = sum.wrapping_sub(delta);
        v0 = v0.wrapping_sub((((v1 << 4) ^ (v1 >> 5)).wrapping_add(v1)) ^ (sum.wrapping_add(k[(sum & 3) as usize])));
    }
    (v0, v1)
}
pub fn chacha20_qr(mut a: u32, mut b: u32, mut c: u32, mut d: u32) -> (u32, u32, u32, u32) {
    a = a.wrapping_add(b); d ^= a; d = d.rotate_left(16);
    c = c.wrapping_add(d); b ^= c; b = b.rotate_left(12);
    a = a.wrapping_add(b); d ^= a; d = d.rotate_left(8);
    c = c.wrapping_add(d); b ^= c; b = b.rotate_left(7);
    (a, b, c, d)
}
pub fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = [0; 256];
    for i in 0..256 { s[i] = i as u8; }
    let mut j: usize = 0;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len().max(1)] as usize) & 0xFF;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        out.push(b ^ s[(s[i] as usize + s[j] as usize) & 0xFF]);
    }
    out
}
"""


def run_self_test() -> dict:
    # 1. Entropy & XOR key length detection on synthetic repeating-XOR buffer
    plain = b"DATA_BLOCK_HEADER_0123456789_PAYLOAD_RECORD_" * 6
    key = b"K9X!"
    xored = bytes(plain[i] ^ key[i % len(key)] for i in range(len(plain)))
    ent = shannon_entropy(xored)
    xor_info = infer_xor_key_length(xored, max_len=12)
    if xor_info["best_key_len"] != 4:
        raise AssertionError(f"Expected XOR key length 4, got {xor_info}")
    unwrap = auto_unwrap_blob(xored)
    if not unwrap.get("unwrapped") or unwrap.get("key_hex") != key.hex():
        raise AssertionError(f"Expected recovered XOR key {key.hex()}, got {unwrap}")

    # 2. Known-pair affine inference & Rust decoder compilation
    pairs = [("10", 35), ("20", 67), ("3A", 119), ("FF", 513)]  # 2*x + 3
    inferred = infer_char_lut_from_pairs(pairs)
    if not inferred.get("solved") or inferred.get("method") != "hex_affine":
        raise AssertionError(f"Expected hex_affine solution, got {inferred}")

    rs_src = emit_rust_decoder(inferred) + "\n" + emit_rust_tea_xtea_module()
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        rs_file = td_p / "inferred_decoder.rs"
        rs_file.write_text(rs_src, encoding="utf-8")
        subprocess.run(["rustc", "--crate-type", "lib", str(rs_file), "-o", str(td_p / "decoder.rlib")], check=True)

    # 3. Multi-layer onion encoding peel (zlib -> base32 -> base64 -> hex -> plaintext)
    onion = zlib.compress(base64.b32encode(base64.b64encode(b"MULTI_LAYER_FORENSIC_PAYLOAD".hex().encode("ascii"))))
    peeled = peel_multi_layer_encoding(onion)
    if peeled["layers_peeled"] != ["zlib", "base32", "base64", "hex"] or "MULTI_LAYER_FORENSIC_PAYLOAD" not in peeled["preview"]:
        raise AssertionError(f"Expected 4-layer peel, got {peeled}")

    # 4. TEA & XTEA block cipher round-trip + PE packer & hash signature check
    k_tea = [0x12345678, 0x9ABCDEF0, 0x0FEDCBA9, 0x87654321]
    p0, p1 = 0x41424344, 0x45464748
    delta, mask = 0x9E3779B9, 0xFFFFFFFF
    c0, c1, tot = p0, p1, 0
    for _ in range(32):
        tot = (tot + delta) & mask
        c0 = (c0 + (((c1 << 4) + k_tea[0]) ^ (c1 + tot) ^ ((c1 >> 5) + k_tea[1]))) & mask
        c1 = (c1 + (((c0 << 4) + k_tea[2]) ^ (c0 + tot) ^ ((c0 >> 5) + k_tea[3]))) & mask
    if tea_decrypt_block(c0, c1, k_tea) != (p0, p1):
        raise AssertionError("TEA round-trip decrypt mismatch")
    x0, x1, tot = p0, p1, 0
    for _ in range(32):
        x0 = (x0 + (((x1 << 4 ^ x1 >> 5) + x1) ^ (tot + k_tea[tot & 3]))) & mask
        tot = (tot + delta) & mask
        x1 = (x1 + (((x0 << 4 ^ x0 >> 5) + x0) ^ (tot + k_tea[(tot >> 11) & 3]))) & mask
    if xtea_decrypt_block(x0, x1, k_tea) != (p0, p1):
        raise AssertionError("XTEA round-trip decrypt mismatch")
    if detect_pe_packers(b"MZ...UPX0...VMProtect") != ["UPX", "VMProtect"] or classify_hash_hex("a" * 64) != "SHA-256":
        raise AssertionError("Packer or hash classifier mismatch")

    return {
        "self_test": "PASSED",
        "entropy_bits_per_byte": ent,
        "inferred_xor_key_len": xor_info["best_key_len"],
        "inferred_decoder_method": inferred["method"],
        "onion_layers_peeled": peeled["layers_peeled"],
        "tea_xtea_verified": True,
        "rustc_compiled": True,
    }


def main():
    p = argparse.ArgumentParser(description="Generic Encoding, Entropy & Known-Pair Decoder Synthesizer")
    p.add_argument("--blob", help="Binary/encoded file to inspect for entropy, container & XOR periodicity")
    p.add_argument("--pairs-json", help="JSON file of [[token, int_val], ...] pairs to infer decoder")
    p.add_argument("--out", help="Output directory for inferred_decoder.rs & report")
    p.add_argument("--self-test", action="store_true", help="Test XOR periodicity + affine inference + rustc")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return

    rep: dict = {}
    if args.blob:
        data = Path(args.blob).read_bytes()
        rep["blob"] = {
            "bytes": len(data),
            "entropy": shannon_entropy(data),
            "signature": detect_container_signature(data),
            "xor_analysis": infer_xor_key_length(data),
        }
    if args.pairs_json:
        raw_pairs = json.loads(Path(args.pairs_json).read_text(encoding="utf-8-sig"))
        inferred = infer_char_lut_from_pairs([(str(k), int(v)) for k, v in raw_pairs])
        rep["decoder_inference"] = inferred
        if args.out:
            out_dir = Path(args.out)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "inferred_decoder.rs").write_text(emit_rust_decoder(inferred), encoding="utf-8")
    print(json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
