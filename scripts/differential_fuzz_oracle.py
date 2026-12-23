"""Differential Boundary & SplitMix64 Fuzzing Oracle (`differential_fuzz_oracle.py`).

Stress-tests equivalence between an original native DLL and its rebuilt Rust `cdylib`
across pathological Win64 ABI edge cases (0, -1, INT32/INT64 bounds, IEEE-754 bit
patterns) plus deterministic SplitMix64 PRNG vectors, emitting exact XOR counterexamples.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import tempfile
from pathlib import Path

from x86_64_cfg_rust_lifter import transpile_pe_to_cdylib


EDGE_CASES: list[int] = [
    0, 1, -1, 2, -2, 7, -7, 42, -42, 255, 256,
    0x7FFF_FFFF, -0x8000_0000,
    0x7FFF_FFFF_FFFF_FFFF, -0x8000_0000_0000_0000,
    0x3FF0_0000_0000_0000,  # 1.0f64
    0x4009_21FB_5444_2D18,  # PI f64
]


def _splitmix64(state: int) -> tuple[int, int]:
    state = (state + 0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF_FFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & 0xFFFF_FFFF_FFFF_FFFF
    z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & 0xFFFF_FFFF_FFFF_FFFF
    z = z ^ (z >> 31)
    if z >= (1 << 63):
        z -= (1 << 64)
    return state, z


def generate_fuzz_vectors(prng_count: int = 128, seed: int = 0xCAFE_BABE_1234_5678) -> list[tuple[int, int, int, int]]:
    vecs: list[tuple[int, int, int, int]] = []
    # 1. Structured edge-case diagonals and cross-pairs
    for e in EDGE_CASES:
        vecs.append((e, e, 0, 1))
        vecs.append((e, 1, -1, 0))
    # 2. Deterministic SplitMix64 corpus
    st = seed
    for _ in range(prng_count):
        st, a = _splitmix64(st)
        st, b = _splitmix64(st)
        st, c = _splitmix64(st)
        st, d = _splitmix64(st)
        vecs.append((a, b, c, d))
    return vecs


def fuzz_compare_dlls(
    orig_dll: Path,
    rebuilt_dll: Path,
    fn_pairs: list[tuple[str, str]],
    prng_count: int = 128,
) -> dict:
    d1 = ctypes.CDLL(str(orig_dll))
    d2 = ctypes.CDLL(str(rebuilt_dll))
    vecs = generate_fuzz_vectors(prng_count=prng_count)
    total_checks = 0
    counterexamples: list[dict] = []

    for orig_name, reb_name in fn_pairs:
        f1 = getattr(d1, orig_name)
        f2 = getattr(d2, reb_name)
        for fn in (f1, f2):
            fn.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
            fn.restype = ctypes.c_int64
        for v in vecs:
            r1 = f1(*v)
            r2 = f2(*v)
            total_checks += 1
            if r1 != r2:
                counterexamples.append({
                    "orig_fn": orig_name,
                    "rebuilt_fn": reb_name,
                    "input": list(v),
                    "orig_out": r1,
                    "rebuilt_out": r2,
                    "xor_delta": hex((r1 ^ r2) & 0xFFFF_FFFF_FFFF_FFFF),
                })
                break

    return {
        "functions_fuzzed": len(fn_pairs),
        "vectors_per_fn": len(vecs),
        "total_checks": total_checks,
        "counterexamples_count": len(counterexamples),
        "counterexamples": counterexamples,
        "oracle_status": "EQUIVALENT" if not counterexamples else "DIVERGED",
    }


def run_self_test(work_dir: Path) -> dict:
    import subprocess
    work_dir.mkdir(parents=True, exist_ok=True)
    orig_rs = work_dir / "fuzz_target.rs"
    orig_dll = work_dir / "fuzz_target.dll"
    orig_rs.write_text(
        """
#[no_mangle] pub extern "C" fn fn_mix(a: i64, b: i64, c: i64, d: i64) -> i64 {
    (a.wrapping_mul(3) ^ b.wrapping_add(0x55AA)).wrapping_sub(c & (d | 0xFF))
}
#[no_mangle] pub extern "C" fn fn_clamp_branch(a: i64, b: i64, _c: i64, _d: i64) -> i64 {
    if a > b { a.wrapping_sub(b) } else { b.wrapping_sub(a) }
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(orig_rs), "-o", str(orig_dll)], check=True)
    t_res = transpile_pe_to_cdylib(orig_dll, work_dir / "rebuilt_fuzz", max_exports=10)
    if not t_res["cdylib_compiled"]:
        raise AssertionError(f"Transpile failed: {t_res['rustc_stderr']}")
    f_res = fuzz_compare_dlls(
        orig_dll,
        Path(t_res["rebuilt_dll"]),
        [("fn_mix", "fn_mix_abi"), ("fn_clamp_branch", "fn_clamp_branch_abi")],
        prng_count=128,
    )
    if f_res["oracle_status"] != "EQUIVALENT" or f_res["total_checks"] < 300:
        raise AssertionError(f"Differential fuzz oracle failed: {f_res}")
    return {"self_test": "PASSED", **f_res}


def main() -> None:
    p = argparse.ArgumentParser(description="Differential Boundary & SplitMix64 Fuzzing Oracle")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--orig-dll", type=Path)
    p.add_argument("--rebuilt-dll", type=Path)
    p.add_argument("--fn", action="append", default=[], help="Pair orig_fn:rebuilt_fn")
    p.add_argument("--count", type=int, default=128)
    args = p.parse_args()

    if args.self_test:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return

    if not (args.orig_dll and args.rebuilt_dll and args.fn):
        p.error("--self-test or (--orig-dll, --rebuilt-dll, --fn) required")
    pairs = [tuple(x.split(":", 1)) if ":" in x else (x, f"{x}_abi") for x in args.fn]
    print(json.dumps(fuzz_compare_dlls(args.orig_dll, args.rebuilt_dll, pairs, prng_count=args.count), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
