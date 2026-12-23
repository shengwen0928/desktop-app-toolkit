"""Behavior Replay Gate (Fuses rust-anything Behavioral Equivalence + Held-Out Perturbation + c_to_rust_transpiler).
Proves that a Rust port/transpilation behaves IDENTICALLY to the original C implementation:
  1. Compiles the original C function (via gcc/clang or Python ctypes/evaluator) as reference oracle.
  2. Compiles the Rust port (`rustc`) with an auto-generated test harness.
  3. Generates deterministic + held-out boundary & perturbed test inputs (0, negative, min/max, random).
  4. Replays every input against BOTH binaries and diffs outputs byte-for-byte.
"""
import argparse
import ctypes
import json
import random
import shutil
import subprocess
import tempfile
from pathlib import Path


def generate_int_inputs(count: int = 50, seed: int = 42) -> list[int]:
    rng = random.Random(seed)
    boundary = [0, -1, 1, -100, 100, -32768, 32767, -1000000, 1000000]
    seen = set()
    vals = []
    for x in boundary:
        if x not in seen:
            seen.add(x)
            vals.append(x)
    guard = 0
    while len(vals) < max(1, count) and guard < 100000:
        x = rng.randint(-5000, 5000)
        guard += 1
        if x not in seen:
            seen.add(x)
            vals.append(x)
    return vals[:max(1, count)]


def compare_oracle_outputs(inputs: list, oracle_out: list[str] | None, rust_out: list[str] | None) -> tuple[list[dict], str | None]:
    """Compare oracle and port outputs; length mismatch is itself a failure."""
    if oracle_out is None or rust_out is None:
        return ([], "missing output from oracle or port")
    mismatches = []
    if len(oracle_out) != len(inputs) or len(rust_out) != len(inputs):
        mismatches.append({
            "case_index": -1, "input": None,
            "expected_oracle": f"len={len(oracle_out)} for {len(inputs)} inputs",
            "actual_rust": f"len={len(rust_out)} for {len(inputs)} inputs",
            "reason": "output_count_mismatch",
        })
    for idx in range(min(len(inputs), max(len(oracle_out), len(rust_out)))):
        oo = oracle_out[idx] if idx < len(oracle_out) else "<MISSING_OUTPUT>"
        ro = rust_out[idx] if idx < len(rust_out) else "<MISSING_OUTPUT>"
        if oo != ro:
            mismatches.append({"case_index": idx, "input": inputs[idx] if idx < len(inputs) else None,
                               "expected_oracle": oo, "actual_rust": ro})
    return (mismatches, None)


def run_c_reference(c_file: Path, fn_name: str, inputs: list[int], tmp_dir: Path) -> list[str] | None:
    cc = shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return None
    driver = tmp_dir / "c_driver.c"
    exe = tmp_dir / "c_driver.exe"
    driver.write_text(
        f'#include <stdio.h>\n#include <stdint.h>\ntypedef uint32_t DWORD;\ntypedef int BOOL;\n'
        f'#include "{c_file.resolve().as_posix()}"\n'
        f'int main(void) {{\n'
        f'    int vals[] = {{{", ".join(str(x) for x in inputs)}}};\n'
        f'    for (int i = 0; i < {len(inputs)}; i++) printf("%.4f\\n", (double){fn_name}(vals[i]));\n'
        f'    return 0;\n}}\n',
        encoding="utf-8",
    )
    try:
        comp = subprocess.run([cc, str(driver), "-o", str(exe)], capture_output=True, text=True, timeout=30)
        if comp.returncode != 0:
            return None
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
        return run.stdout.strip().splitlines() if run.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def run_rust_port(rs_file: Path, fn_name: str, inputs: list[int], tmp_dir: Path) -> list[str]:
    rustc = shutil.which("rustc")
    if not rustc:
        raise SystemExit("rustc not found on PATH")
    driver = tmp_dir / "rs_driver.rs"
    exe = tmp_dir / "rs_driver.exe"
    rs_code = rs_file.read_text(encoding="utf-8")
    driver.write_text(
        f"{rs_code}\n\nfn main() {{\n"
        f"    let vals: &[i32] = &[{', '.join(str(x) for x in inputs)}];\n"
        f"    for &v in vals {{\n"
        f"        println!(\"{{:.4}}\", {fn_name}(v) as f64);\n"
        f"    }}\n}}\n",
        encoding="utf-8",
    )
    try:
        comp = subprocess.run([rustc, str(driver), "-o", str(exe)], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise SystemExit("Rust compilation timed out")
    if comp.returncode != 0:
        raise SystemExit(f"Rust compilation failed:\n{comp.stderr}")
    try:
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        raise SystemExit("Rust test binary timed out (possible infinite loop)")
    if run.returncode != 0:
        raise SystemExit(f"Rust execution failed:\n{run.stderr}")
    return run.stdout.strip().splitlines()


def run_dll_reference(dll_path: Path, fn_name: str, inputs: list[int]) -> list[str] | None:
    """Load original Windows DLL directly via ctypes as live ground-truth oracle."""
    try:
        lib = ctypes.CDLL(str(dll_path))
        fn = getattr(lib, fn_name)
        fn.argtypes = [ctypes.c_int32]
        fn.restype = ctypes.c_int32
        return [str(fn(int(x))) for x in inputs]
    except Exception:
        return None


def replay_compare(c_file: Path | None, rs_file: Path, fn_name: str, count: int = 50, recorded_json: Path | None = None, dll_file: Path | None = None):
    if recorded_json:
        inputs = json.loads(recorded_json.read_text(encoding="utf-8"))
        if not isinstance(inputs, list) or not inputs:
            raise SystemExit("recorded inputs must be a non-empty JSON array")
    else:
        inputs = generate_int_inputs(count)
    if not inputs:
        raise SystemExit("no inputs to replay")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        rust_out = run_rust_port(rs_file, fn_name, inputs, tmp_dir)
        oracle_out = None
        oracle = "none"
        oracle_requested = False

        if dll_file:
            oracle_requested = True
            oracle_out = run_dll_reference(dll_file, fn_name, inputs)
            if oracle_out is not None:
                oracle = f"live_windows_dll:{dll_file.name}"
                rust_out = [str(int(float(v))) for v in rust_out]
        elif c_file:
            oracle_requested = True
            oracle_out = run_c_reference(c_file, fn_name, inputs, tmp_dir)
            if oracle_out is not None:
                oracle = "compiled_c_binary"

        if not oracle_requested:
            report = {
                "function": fn_name, "oracle": "none", "total_cases": len(inputs),
                "matched": None, "mismatches_count": None, "rust_exit_ok": True,
                "oracle_cases": 0, "rust_cases": len(rust_out),
                "status": "INCONCLUSIVE_NO_ORACLE",
                "note": "No oracle (--c or --dll) supplied; a Rust run is NOT behavioral equivalence.",
                "sample_outputs": [{"input": inputs[i], "rust": rust_out[i], "oracle": None} for i in range(min(5, len(rust_out)))],
            }
            print(json.dumps(report, indent=2, ensure_ascii=False))
            raise SystemExit(2)
        if oracle_out is None:
            report = {
                "function": fn_name, "oracle": f"requested:{dll_file or c_file}", "total_cases": len(inputs),
                "matched": 0, "mismatches_count": None, "oracle_cases": 0, "rust_cases": len(rust_out),
                "status": "ORACLE_FAILED",
                "note": "Oracle could not be built/loaded/executed; parity cannot be certified.",
                "sample_outputs": [],
            }
            print(json.dumps(report, indent=2, ensure_ascii=False))
            raise SystemExit(2)

        mismatches, compare_error = compare_oracle_outputs(inputs, oracle_out, rust_out)
        if compare_error:
            raise SystemExit(compare_error)
        status = "EQUIVALENT" if not mismatches and len(rust_out) == len(inputs) and len(oracle_out) == len(inputs) else "BEHAVIOR_MISMATCH"
        report = {
            "function": fn_name,
            "oracle": oracle,
            "total_cases": len(inputs),
            "oracle_cases": len(oracle_out),
            "rust_cases": len(rust_out),
            "matched": max(0, len(inputs) - len([m for m in mismatches if m.get("case_index", -1) >= 0])),
            "mismatches_count": len(mismatches),
            "status": status,
            "mismatches": mismatches[:10],
            "sample_outputs": [{"input": inputs[i], "rust": rust_out[i] if i < len(rust_out) else None,
                                "oracle": oracle_out[i] if i < len(oracle_out) else None}
                               for i in range(min(5, len(inputs)))],
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if status != "EQUIVALENT":
            raise SystemExit(1)


def run_self_test() -> dict:
    checks = []
    def ck(name, cond, detail=None):
        checks.append({"test": name, "ok": bool(cond), "detail": detail})
        if not cond:
            raise AssertionError(f"behavior replay self-test {name} failed: {detail}")
    vals = generate_int_inputs(50)
    ck("inputs_unique", len(vals) == 50 and len(set(vals)) == 50, len(vals))
    ck("boundary_values_included", all(v in vals for v in (0, -1, 1, -32768, 32767)))
    mm, err = compare_oracle_outputs([1, 2], ["1.0000", "2.0000"], ["1.0000", "2.0000"])
    ck("equal_outputs_no_mismatch", mm == [] and err is None, mm)
    mm, err = compare_oracle_outputs([1, 2], ["1.0000", "2.0000"], ["1.0000", "3.0000"])
    ck("mismatch_detected", len(mm) == 1 and mm[0]["case_index"] == 1, mm)
    mm, err = compare_oracle_outputs([1, 2], ["1.0000"], ["1.0000", "2.0000"])
    ck("short_oracle_output_is_failure", len(mm) == 2 and any(m.get("reason") == "output_count_mismatch" for m in mm), mm)
    mm, err = compare_oracle_outputs([1], ["1.0000"], [])
    ck("empty_rust_output_is_failure", len(mm) >= 1 and err is None, mm)
    mm, err = compare_oracle_outputs([1], None, ["1.0000"])
    ck("missing_oracle_errors", err is not None, err)
    ck("count_less_than_boundary_still_has_one", len(generate_int_inputs(1)) == 1)
    return {"self_test": "PASSED", "checks_count": len(checks), "checks": checks}


def main():
    p = argparse.ArgumentParser(description="Behavior Replay Gate: Original C/DLL vs Rust Port Equivalence")
    p.add_argument("--rs", default=None, help="Rust .rs file")
    p.add_argument("--fn", default=None, help="Function name to replay")
    p.add_argument("--c", default=None, help="Original C file for differential oracle (required unless --dll or --self-test)")
    p.add_argument("--dll", default=None, help="Original Windows DLL for live ctypes oracle")
    p.add_argument("--count", type=int, default=50, help="Number of boundary + perturbed cases")
    p.add_argument("--inputs", default=None, help="Optional recorded inputs JSON array")
    p.add_argument("--self-test", action="store_true", help="Run logic self-tests without compiling")
    args = p.parse_args()
    if args.self_test:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return
    if not args.rs or not args.fn:
        p.error("--rs and --fn are required unless --self-test is passed")
    if not args.c and not args.dll:
        p.error("an oracle is required: pass --c or --dll (a Rust-only run cannot prove equivalence)")
    replay_compare(
        Path(args.c) if args.c else None,
        Path(args.rs),
        args.fn,
        args.count,
        Path(args.inputs) if args.inputs else None,
        Path(args.dll) if args.dll else None,
    )


if __name__ == "__main__":
    main()
