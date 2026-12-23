"""Binary-to-Rust Bridge (`binary_to_rust_bridge.py`).
Directly inspects PE32+ (.dll/.exe/.arx) Export Address Table (EAT), extracts raw
x86-64 machine code bytes for exported procedures, decodes common pure/leaf x86-64
instruction patterns directly into safe Rust `pub extern "C" fn` implementations,
and records full RVA/byte provenance for deeper Ghidra/REA decompilation.
"""
import argparse
import json
import re
import struct
from pathlib import Path


def parse_pe_export_bodies(pe_path: Path, max_exports: int = 40) -> list[dict]:
    data = pe_path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"Not a PE file: {pe_path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    is_pe64 = (magic == 0x20B)
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz

    sections = []
    for i in range(num_sec):
        s = sec_off + i * 40
        vs, va, rs, rp = struct.unpack_from("<IIII", data, s + 8)
        sections.append((va, vs, rp, rs))

    def rva_to_raw(rva: int) -> int | None:
        for va, vs, rp, rs in sections:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    dd_off = pe_off + 24 + (112 if is_pe64 else 96)
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    if exp_rva == 0 or exp_sz == 0:
        return []
    exp_raw = rva_to_raw(exp_rva)
    if exp_raw is None:
        return []

    num_funcs, num_names = struct.unpack_from("<II", data, exp_raw + 20)
    addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from("<III", data, exp_raw + 28)
    af_raw = rva_to_raw(addr_funcs_rva)
    an_raw = rva_to_raw(addr_names_rva)
    ao_raw = rva_to_raw(addr_ords_rva)
    if af_raw is None or an_raw is None or ao_raw is None:
        return []

    exports = []
    for i in range(min(num_names, max_exports)):
        name_rva = struct.unpack_from("<I", data, an_raw + i * 4)[0]
        ord_idx = struct.unpack_from("<H", data, ao_raw + i * 2)[0]
        fn_rva = struct.unpack_from("<I", data, af_raw + ord_idx * 4)[0]
        name_raw = rva_to_raw(name_rva)
        fn_raw = rva_to_raw(fn_rva)
        if name_raw is None:
            continue
        end = data.find(b"\x00", name_raw, min(len(data), name_raw + 200))
        fname = data[name_raw:end].decode("ascii", errors="replace") if end > name_raw else f"ord_{ord_idx}"
        code_bytes = data[fn_raw:fn_raw + 32] if fn_raw is not None else b""
        exports.append({
            "name": fname,
            "rva": hex(fn_rva),
            "code_hex": code_bytes[:16].hex(" "),
            "raw_bytes": code_bytes,
        })
    return exports


def decode_x86_64_to_rust(fn_name: str, code: bytes) -> tuple[str, str]:
    """Decode common x86-64 leaf machine code patterns into compilable Rust."""
    safe_name = re.sub(r"[^A-Za-z0-9_]", "_", fn_name)
    if safe_name and safe_name[0].isdigit():
        safe_name = "fn_" + safe_name

    # Pattern 1: xor eax, eax; ret (33 c0 c3 or 31 c0 c3) -> returns 0
    if code[:3] in (b"\x33\xc0\xc3", b"\x31\xc0\xc3"):
        return "exact_x86_leaf_zero", f"pub extern \"C\" fn {safe_name}() -> i32 {{ 0 }}"

    # Pattern 2: mov eax, imm32; ret (b8 xx xx xx xx c3)
    if len(code) >= 6 and code[0] == 0xB8 and code[5] == 0xC3:
        imm = struct.unpack_from("<i", code, 1)[0]
        return "exact_x86_leaf_const", f"pub extern \"C\" fn {safe_name}() -> i32 {{ {imm} }}"

    # Pattern 3: mov eax, ecx; ret (8b c1 c3 or 89 c8 c3) -> identity(x)
    if code[:3] in (b"\x8b\xc1\xc3", b"\x89\xc8\xc3"):
        return "exact_x86_leaf_identity", f"pub extern \"C\" fn {safe_name}(x: i32) -> i32 {{ x }}"

    # Pattern 4: lea eax, [rcx + imm8]; ret (8d 41 xx c3)
    if len(code) >= 4 and code[:2] == b"\x8d\x41" and code[3] == 0xC3:
        imm8 = struct.unpack_from("<b", code, 2)[0]
        return "exact_x86_leaf_add_imm", f"pub extern \"C\" fn {safe_name}(x: i32) -> i32 {{ x.wrapping_add({imm8}) }}"

    # Pattern 5: lea eax, [rcx + rdx]; ret (8d 04 11 c3 or 03 ca c3 or 01 d1 8b c1 c3) -> add(a, b)
    if code[:4] == b"\x8d\x04\x11\xc3" or code[:3] == b"\x03\xc2\xc3":
        return "exact_x86_leaf_add2", f"pub extern \"C\" fn {safe_name}(a: i32, b: i32) -> i32 {{ a.wrapping_add(b) }}"

    # Pattern 6: mov eax, ecx; sub eax, edx; ret (8b c1 2b c2 c3)
    if code[:5] == b"\x8b\xc1\x2b\xc2\xc3":
        return "exact_x86_leaf_sub2", f"pub extern \"C\" fn {safe_name}(a: i32, b: i32) -> i32 {{ a.wrapping_sub(b) }}"

    # Pattern 7: imul ecx, edx; mov eax, ecx; ret (0f af ca 8b c1 c3)
    if code[:6] == b"\x0f\xaf\xca\x8b\xc1\xc3":
        return "exact_x86_leaf_mul2", f"pub extern \"C\" fn {safe_name}(a: i32, b: i32) -> i32 {{ a.wrapping_mul(b) }}"

    # Pattern 8: PE Export Forwarder string (ASCII module.symbol)
    if all(32 <= b <= 126 for b in code[:12]) and b"." in code[:24]:
        fwd = code.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        return "pe_export_forwarder", f"// Forwarded to `{fwd}`\npub const {safe_name.upper()}_FORWARDER: &str = \"{fwd}\";"

    # Fallback: emit RVA & machine code stub ready for `rea` Ghidra/IDA pseudocode lift
    return "needs_rea_decompile", (
        f"// Requires REA Ghidra/IDA lift for `{fn_name}` (bytes: {code[:12].hex(' ')})\n"
        f"pub extern \"C\" fn {safe_name}_stub(arg0: isize) -> isize {{ arg0 }}"
    )


def lift_pe_exports(pe_path: Path, out_rs: Path, max_exports: int = 40) -> dict:
    exports = parse_pe_export_bodies(pe_path, max_exports=max_exports)
    lines = [
        f"//! Auto-lifted PE Export Table & x86-64 leaf functions from: {pe_path.name}",
        "#![allow(dead_code, non_snake_case)]",
        "",
    ]
    exact_count = 0
    for e in exports:
        kind, rust_code = decode_x86_64_to_rust(e["name"], e["raw_bytes"])
        if kind.startswith("exact_"):
            exact_count += 1
        lines.append(f"// Export `{e['name']}` @ {e['rva']} [{kind}]")
        lines.append(rust_code)
        lines.append("")

    out_rs.parent.mkdir(parents=True, exist_ok=True)
    out_rs.write_text("\n".join(lines), encoding="utf-8")
    return {
        "pe_file": str(pe_path),
        "exports_inspected": len(exports),
        "exact_x86_decoded": exact_count,
        "output_rs": str(out_rs),
    }


def main():
    p = argparse.ArgumentParser(description="Binary PE Export x86-64 -> Rust Bridge")
    p.add_argument("--pe", required=True, help="Target .dll/.exe/.arx")
    p.add_argument("--out", required=True, help="Output .rs file")
    p.add_argument("--max", type=int, default=40)
    args = p.parse_args()
    print(json.dumps(lift_pe_exports(Path(args.pe), Path(args.out), args.max), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
