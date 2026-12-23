"""Post-Quantum Cryptography (PQC) Binary Auditor & Pure-Rust LWE-KEM Generator (`pqc_crypto_auditor.py`).
Audits PE binaries / source directories against Shor's algorithm (RSA/ECC/DH) and
Grover's algorithm (AES-128/SHA-1/MD5), generates NIST FIPS 203/204 (ML-KEM /
ML-DSA) migration manifests, and emits a zero-dependency pure-Rust LWE (Learning
With Errors) educational/prototype KEM module verified with `rustc`.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

SHOR_VULNERABLE_PATTERNS = [
    ("RSA", rb"\bRSA(?:_|Sign|Verify|Public|Private|OAEP|PKCS)?\b"),
    ("ECDSA_ECDH", rb"\b(?:ECDSA|ECDH|secp256r1|secp384r1|prime256v1|P-256|P-384)\b"),
    ("DSA_DH", rb"\b(?:Diffie-Hellman|DH_compute_key|DSA_verify)\b"),
]

GROVER_WEAKENED_PATTERNS = [
    ("AES_128", rb"\bAES[-_]?128\b"),
    ("LEGACY_HASH", rb"\b(?:MD5|SHA1|SHA-1)\b"),
    ("LEGACY_CIPHER", rb"\b(?:RC4|DES|3DES)\b"),
]

PQC_INDICATORS = [
    ("ML_KEM_KYBER", rb"\b(?:ML-KEM|ML_KEM|Kyber512|Kyber768|Kyber1024)\b"),
    ("ML_DSA_DILITHIUM", rb"\b(?:ML-DSA|ML_DSA|Dilithium[235]?)\b"),
    ("SLH_DSA_SPHINCS", rb"\b(?:SLH-DSA|SPHINCS)\b"),
]


def audit_bytes(data: bytes, label: str = "target") -> dict:
    shor_hits = {}
    for name, pat in SHOR_VULNERABLE_PATTERNS:
        cnt = len(re.findall(pat, data, flags=re.IGNORECASE))
        if cnt:
            shor_hits[name] = cnt

    grover_hits = {}
    for name, pat in GROVER_WEAKENED_PATTERNS:
        cnt = len(re.findall(pat, data, flags=re.IGNORECASE))
        if cnt:
            grover_hits[name] = cnt

    from lean_recon_engine import recover_algorithm_symbols
    for asym in recover_algorithm_symbols(data):
        if asym in ("MD5_INIT", "CRC32_POLY", "TEA_XTEA_DELTA", "AES_SBOX"):
            grover_hits[f"BINARY_CONST_{asym}"] = grover_hits.get(f"BINARY_CONST_{asym}", 0) + 1

    pqc_hits = {}
    for name, pat in PQC_INDICATORS:
        cnt = len(re.findall(pat, data, flags=re.IGNORECASE))
        if cnt:
            pqc_hits[name] = cnt

    if shor_hits and not pqc_hits:
        posture = "CRITICAL_SHOR_VULNERABLE"
    elif grover_hits and not pqc_hits:
        posture = "WARN_GROVER_HALVED"
    elif pqc_hits:
        posture = "PQC_HYBRID_OR_READY"
    else:
        posture = "NO_EXPLICIT_CRYPTO_MARKERS"

    return {
        "target": label,
        "posture": posture,
        "shor_vulnerable_hits": shor_hits,
        "grover_weakened_hits": grover_hits,
        "pqc_ready_hits": pqc_hits,
        "recommended_migration": {
            "key_exchange": "FIPS 203 ML-KEM-768 (or X25519MLKEM768 hybrid)",
            "signatures": "FIPS 204 ML-DSA-65 (or SLH-DSA-SHA2-128f)",
            "symmetric": "AES-256-GCM / ChaCha20-Poly1305 (128-bit post-Grover security)",
            "hash": "SHA-384 / SHA3-256 / BLAKE3",
        },
    }


def emit_pure_rust_lwe_prototype() -> str:
    """Emit a self-contained, zero-dependency pure-Rust LWE (Learning With Errors)
    lattice key-encapsulation prototype (for education/scaffolding; production must
    use audited FIPS 203 `ml-kem` crate)."""
    return """#![allow(dead_code)]
//! Educational/Prototype Pure-Rust Module-LWE Lattice Primitive (q = 3329, n = 16).
//! For production FIPS 203 compliance, replace with audited `ml-kem` + `ml-dsa` crates.

pub const LWE_Q: i32 = 3329;
pub const LWE_N: usize = 16;

#[inline]
pub fn mod_q(x: i32) -> i32 {
    let r = x % LWE_Q;
    if r < 0 { r + LWE_Q } else { r }
}

pub fn poly_add(a: &[i32; LWE_N], b: &[i32; LWE_N]) -> [i32; LWE_N] {
    let mut out = [0i32; LWE_N];
    for i in 0..LWE_N {
        out[i] = mod_q(a[i] + b[i]);
    }
    out
}

pub fn poly_mul_negacyclic(a: &[i32; LWE_N], b: &[i32; LWE_N]) -> [i32; LWE_N] {
    let mut out = [0i32; LWE_N];
    for i in 0..LWE_N {
        for j in 0..LWE_N {
            let idx = i + j;
            let prod = a[i] * b[j];
            if idx < LWE_N {
                out[idx] = mod_q(out[idx] + prod);
            } else {
                out[idx - LWE_N] = mod_q(out[idx - LWE_N] - prod);
            }
        }
    }
    out
}

pub fn lwe_keygen(a: &[i32; LWE_N], s: &[i32; LWE_N], e: &[i32; LWE_N]) -> [i32; LWE_N] {
    let as_poly = poly_mul_negacyclic(a, s);
    poly_add(&as_poly, e)
}

pub fn lwe_encrypt_bit(
    a: &[i32; LWE_N],
    pk_b: &[i32; LWE_N],
    r: &[i32; LWE_N],
    e1: &[i32; LWE_N],
    e2: i32,
    bit: u8,
) -> ([i32; LWE_N], i32) {
    let u = poly_add(&poly_mul_negacyclic(a, r), e1);
    let br = poly_mul_negacyclic(pk_b, r);
    let msg = if (bit & 1) == 1 { LWE_Q / 2 } else { 0 };
    let v = mod_q(br[0] + e2 + msg);
    (u, v)
}

pub fn lwe_decrypt_bit(s: &[i32; LWE_N], u: &[i32; LWE_N], v: i32) -> u8 {
    let us = poly_mul_negacyclic(u, s);
    let diff = mod_q(v - us[0]);
    let dist_half = (diff - LWE_Q / 2).abs();
    let dist_zero = diff.min(LWE_Q - diff);
    if dist_half < dist_zero { 1 } else { 0 }
}
"""


def simulate_bb84_qkd(n_qubits: int = 256, eve_intercept: bool = False, seed: int = 42) -> dict:
    """Software protocol simulation of BB84 Quantum Key Distribution (for QBER testing)."""
    import random
    rng = random.Random(seed)
    alice_bits = [rng.randint(0, 1) for _ in range(n_qubits)]
    alice_bases = [rng.randint(0, 1) for _ in range(n_qubits)]
    bob_bases = [rng.randint(0, 1) for _ in range(n_qubits)]

    transmitted = list(alice_bits)
    if eve_intercept:
        eve_bases = [rng.randint(0, 1) for _ in range(n_qubits)]
        for i in range(n_qubits):
            if eve_bases[i] != alice_bases[i]:
                transmitted[i] = rng.randint(0, 1)

    bob_bits = [
        transmitted[i] if bob_bases[i] == alice_bases[i] else rng.randint(0, 1)
        for i in range(n_qubits)
    ]
    sifted = [(alice_bits[i], bob_bits[i]) for i in range(n_qubits) if alice_bases[i] == bob_bases[i]]
    errors = sum(1 for a, b in sifted if a != b)
    qber = round(errors / max(1, len(sifted)), 4)
    return {
        "n_qubits": n_qubits,
        "sifted_key_bits": len(sifted),
        "eve_intercept": eve_intercept,
        "qber": qber,
        "eavesdropper_detected": qber > 0.11,
    }


def emit_fips203_cargo_toml(crate_name: str = "pqc_migration_kit") -> str:
    return f"""[package]
name = "{crate_name}"
version = "0.1.0"
edition = "2021"

[dependencies]
# Production NIST FIPS 203 / 204 / Post-Grover symmetric stack:
ml-kem = "0.2"
ml-dsa = "0.1"
aes-gcm = "0.10"
sha3 = "0.10"
"""


def run_self_test() -> dict:
    sample = b"RSA_PublicKey_Verify AES-128 MD5 secp256r1"
    audit = audit_bytes(sample, "synthetic_binary")
    if audit["posture"] != "CRITICAL_SHOR_VULNERABLE":
        raise AssertionError(f"Expected CRITICAL_SHOR_VULNERABLE, got {audit}")

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        lwe_rs = td_p / "pqc_lwe_proto.rs"
        lwe_rs.write_text(emit_pure_rust_lwe_prototype(), encoding="utf-8")
        subprocess.run(["rustc", "--crate-type", "lib", str(lwe_rs), "-o", str(td_p / "lwe.rlib")], check=True)

        # Also compile and run a live roundtrip test binary verifying bit=0 and bit=1 LWE decrypt
        test_rs = td_p / "lwe_roundtrip.rs"
        test_exe = td_p / "lwe_roundtrip.exe"
        test_rs.write_text(
            emit_pure_rust_lwe_prototype()
            + """
fn main() {
    let a = [11, 23, 5, 7, 13, 19, 31, 41, 3, 17, 29, 37, 43, 47, 53, 59];
    let s = [1, 0, -1, 1, 0, 1, -1, 0, 1, 0, 1, -1, 0, 1, 0, -1];
    let e = [1, -1, 0, 1, 0, 0, -1, 1, 0, 1, 0, -1, 1, 0, 0, -1];
    let r = [0, 1, 1, 0, -1, 0, 1, 0, 1, -1, 0, 1, 0, 0, -1, 1];
    let e1 = [1, 0, -1, 0, 1, 0, 0, 1, -1, 0, 1, 0, 0, -1, 1, 0];
    let pk = lwe_keygen(&a, &s, &e);
    for bit in [0u8, 1u8] {
        let (u, v) = lwe_encrypt_bit(&a, &pk, &r, &e1, 1, bit);
        let dec = lwe_decrypt_bit(&s, &u, v);
        assert_eq!(dec, bit, "LWE roundtrip mismatch for bit={}", bit);
    }
    println!("LWE_ROUNDTRIP_OK");
}
""",
            encoding="utf-8",
        )
        subprocess.run(["rustc", str(test_rs), "-o", str(test_exe)], check=True)
        cp = subprocess.run([str(test_exe)], capture_output=True, text=True, check=True)
        if "LWE_ROUNDTRIP_OK" not in cp.stdout:
            raise AssertionError(f"Unexpected LWE test output: {cp.stdout}")

    bb84_clean = simulate_bb84_qkd(256, eve_intercept=False, seed=42)
    bb84_eve = simulate_bb84_qkd(256, eve_intercept=True, seed=42)
    if bb84_clean["qber"] != 0.0 or not bb84_eve["eavesdropper_detected"]:
        raise AssertionError(f"BB84 QBER check failed: clean={bb84_clean}, eve={bb84_eve}")

    return {
        "self_test": "PASSED",
        "audit_posture": audit["posture"],
        "shor_hits": audit["shor_vulnerable_hits"],
        "grover_hits": audit["grover_weakened_hits"],
        "bb84_clean_qber": bb84_clean["qber"],
        "bb84_eve_qber": bb84_eve["qber"],
        "lwe_roundtrip_verified": True,
        "rustc_compiled": True,
    }


def main():
    p = argparse.ArgumentParser(description="Post-Quantum Cryptography Auditor & Pure-Rust LWE Prototype")
    p.add_argument("--pe", help="Binary file (.exe/.dll) to audit for Shor/Grover quantum vulnerability")
    p.add_argument("--out", help="Output directory for PQC report & pure-Rust LWE prototype")
    p.add_argument("--self-test", action="store_true", help="Audit synthetic binary + compile & run Rust LWE roundtrip")
    args = p.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return

    if not args.pe:
        p.error("--pe is required unless --self-test is passed")
    pe_p = Path(args.pe)
    rep = audit_bytes(pe_p.read_bytes(), str(pe_p))
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "pqc_audit_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        (out_dir / "pqc_lwe_proto.rs").write_text(emit_pure_rust_lwe_prototype(), encoding="utf-8")
        (out_dir / "Cargo.toml").write_text(emit_fips203_cargo_toml(), encoding="utf-8")
    print(json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
