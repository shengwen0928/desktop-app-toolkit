"""x86-64 CFG & Symbolic Rust Lifter (`x86_64_cfg_rust_lifter.py`).
Uses `pefile` + `capstone` to disassemble PE32+ exported functions, reconstruct
control-flow blocks, symbolically lift Windows x64 ABI (rcx, rdx, r8, r9)
arithmetic/bitwise/lea/cmp/setcc/cmovcc/jcc logic into safe Rust `extern "C" fn`,
compile with `rustc`, and run live FFI differential equivalence tests.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Callable

import pefile
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

REG64_ALIASES = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
    "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10": "r10", "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11": "r11", "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12": "r12", "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13": "r13", "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14": "r14", "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15": "r15", "r15d": "r15", "r15w": "r15", "r15b": "r15",
}

REG32_SET = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"}
REG8_SET = {"al", "cl", "dl", "bl", "sil", "dil", "spl", "bpl", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"}


def sanitize_ident(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not s or s[0].isdigit():
        s = "fn_" + s
    if s in {"fn", "let", "mut", "match", "if", "else", "loop", "type", "impl", "pub", "mod", "use", "in", "as", "ref"}:
        s = "fn_" + s
    return s


def _mask_expr(expr: str, op_name: str) -> str:
    if op_name in REG32_SET:
        return f"(({expr}) & 0xFFFF_FFFF)"
    if op_name in REG8_SET:
        return f"(({expr}) & 0xFF)"
    return expr


def _parse_operand(op: str, state: dict[str, str]) -> tuple[str | None, bool]:
    """Return (rust_i64_expr, is_memory_or_unsupported)."""
    op = op.strip()
    if op in REG64_ALIASES:
        base = REG64_ALIASES[op]
        expr = state.get(base, "0i64")
        return _mask_expr(expr, op), False
    if re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)", op):
        val = int(op, 0)
        return (f"({val}u64 as i64)" if val > 0x7FFF_FFFF_FFFF_FFFF else f"({val}i64)"), False
    if state.get("_with_ctx") == "1":
        addr_e = _eval_lea(op, state)
        if addr_e is not None:
            return f"ctx.read_i64({addr_e})", False
    return None, True


def _eval_lea(mem_op: str, state: dict[str, str]) -> str | None:
    """Parse `[base + idx*scale + disp]` into Rust wrapping arithmetic."""
    cleaned = re.sub(r"^(?:cs|ds|es|fs|gs|ss)\s*[:,]\s*", "", mem_op.strip())
    m = re.fullmatch(r"(?:qword|dword|word|byte|ptr|\s)*\[([^\]]+)\]", cleaned)
    if not m:
        return None
    inner = m.group(1).replace(" ", "")
    if "rip" in inner:
        return None
    tokens = re.findall(r"[+-]?[^+-]+", inner)
    parts: list[str] = []
    for tok in tokens:
        sign = -1 if tok.startswith("-") else 1
        body = tok.lstrip("+-")
        if "*" in body:
            r_str, s_str = body.split("*", 1)
            if r_str in ("riz", "eiz") and s_str.isdigit():
                term = "0i64"
            elif r_str not in REG64_ALIASES or not s_str.isdigit():
                return None
            else:
                r_expr = state.get(REG64_ALIASES[r_str], "0i64")
                term = f"({r_expr}).wrapping_mul({int(s_str)}i64)"
        elif body in ("riz", "eiz"):
            term = "0i64"
        elif body in REG64_ALIASES:
            term = state.get(REG64_ALIASES[body], "0i64")
        elif re.fullmatch(r"0x[0-9a-fA-F]+|\d+", body):
            val = int(body, 0)
            term = f"({val}u64 as i64)" if val > 0x7FFF_FFFF_FFFF_FFFF else f"{val}i64"
        else:
            return None
        if sign < 0:
            parts.append(f"({term}).wrapping_neg()")
        else:
            parts.append(term)
    if not parts:
        return "0i64"
    acc = parts[0]
    for p in parts[1:]:
        acc = f"({acc}).wrapping_add({p})"
    return acc


def _cond_expr(cc: str, cmp_pair: tuple[str, str, bool] | None) -> str | None:
    if cmp_pair is None:
        return None
    lhs, rhs, is_test = cmp_pair
    if is_test:
        masked = f"(({lhs}) & ({rhs}))"
        if cc in ("e", "z"):
            return f"({masked} == 0)"
        if cc in ("ne", "nz"):
            return f"({masked} != 0)"
        if cc == "s":
            return f"(({masked} as i32) < 0)"
        if cc == "ns":
            return f"(({masked} as i32) >= 0)"
        if cc in ("b", "nae", "c"):
            return "false"
        if cc in ("ae", "nb", "nc"):
            return "true"
        return None
    if cc in ("e", "z"):
        return f"(({lhs}) == ({rhs}))"
    if cc in ("ne", "nz"):
        return f"(({lhs}) != ({rhs}))"
    if cc in ("g", "nle"):
        return f"(({lhs}) > ({rhs}))"
    if cc in ("ge", "nl"):
        return f"(({lhs}) >= ({rhs}))"
    if cc in ("l", "nge"):
        return f"(({lhs}) < ({rhs}))"
    if cc in ("le", "ng"):
        return f"(({lhs}) <= ({rhs}))"
    if cc in ("a", "nbe"):
        return f"((({lhs}) as u64) > (({rhs}) as u64))"
    if cc in ("ae", "nb", "nc"):
        return f"((({lhs}) as u64) >= (({rhs}) as u64))"
    if cc in ("b", "nae", "c"):
        return f"((({lhs}) as u64) < (({rhs}) as u64))"
    if cc in ("be", "na"):
        return f"((({lhs}) as u64) <= (({rhs}) as u64))"
    if cc in ("p", "pe"):
        return f"(({lhs}) == 3i64)"
    if cc in ("np", "po"):
        return f"(({lhs}) != 3i64)"
    return None


def _parse_rip_target(mem_op: str, ins_addr: int, ins_size: int) -> int | None:
    m = re.fullmatch(r"(?:qword|dword|word|byte|ptr|\s)*\[rip\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))\]", mem_op.strip())
    if not m:
        return None
    disp = int(m.group(1).replace(" ", ""), 0)
    return ins_addr + ins_size + disp


def _parse_rsp_slot(mem_op: str, rsp_off: int) -> int | None:
    m = re.fullmatch(r"(?:qword|dword|ptr|\s)*\[rsp\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\]", mem_op.strip())
    if not m:
        return None
    disp_s = (m.group(1) or "0").replace(" ", "")
    return rsp_off + int(disp_s, 0)


def _imp_val(op: str, with_ctx: bool = False, imp_state: dict | None = None, ins=None, globals_used: set[int] | None = None) -> str | None:
    op = op.strip()
    if op in REG64_ALIASES:
        base = REG64_ALIASES[op]
        if op in REG32_SET:
            return f"(({base}) & 0xFFFF_FFFF)"
        if op in REG8_SET:
            return f"(({base}) & 0xFF)"
        return base
    if re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)", op):
        val = int(op, 0)
        return f"({val}u64 as i64)" if val > 0x7FFF_FFFF_FFFF_FFFF else f"({val}i64)"
    rsp_m = re.fullmatch(r"(?:qword|dword|word|byte|ptr|\s)*\[rsp\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\]", op)
    if rsp_m:
        disp = int((rsp_m.group(1) or "0").replace(" ", ""), 0)
        return f"stk[(((rsp + {disp}) >> 3) as usize) & 511]"
    if ins is not None and globals_used is not None:
        rip_t = _parse_rip_target(op, ins.address, ins.size)
        if rip_t is not None:
            globals_used.add(rip_t)
            return f"G_{rip_t:X}.load(std::sync::atomic::Ordering::Relaxed)"
    if with_ctx and imp_state is not None:
        if "gs:[" in op:
            m_gs = re.search(r"gs:\[(0x[0-9a-fA-F]+|\d+)\]", op)
            if m_gs:
                return f"ctx.read_i64({int(m_gs.group(1), 0)}i64)"
        ae = _eval_lea(op, imp_state)
        if ae is not None:
            return f"ctx.read_i64({ae})"
    return None


def _imp_cond(cc: str) -> str | None:
    if cc in ("e", "z"):
        return "(if cmp_test { (cmp_lhs & cmp_rhs) == 0 } else { cmp_lhs == cmp_rhs })"
    if cc in ("ne", "nz"):
        return "(if cmp_test { (cmp_lhs & cmp_rhs) != 0 } else { cmp_lhs != cmp_rhs })"
    if cc in ("g", "nle"):
        return "(if cmp_test { (cmp_lhs & cmp_rhs) > 0 } else { cmp_lhs > cmp_rhs })"
    if cc in ("ge", "nl"):
        return "(if cmp_test { (cmp_lhs & cmp_rhs) >= 0 } else { cmp_lhs >= cmp_rhs })"
    if cc in ("l", "nge"):
        return "(if cmp_test { (cmp_lhs & cmp_rhs) < 0 } else { cmp_lhs < cmp_rhs })"
    if cc in ("le", "ng"):
        return "(if cmp_test { (cmp_lhs & cmp_rhs) <= 0 } else { cmp_lhs <= cmp_rhs })"
    if cc in ("a", "nbe"):
        return "((cmp_lhs as u64) > (cmp_rhs as u64))"
    if cc in ("ae", "nb", "nc"):
        return "((cmp_lhs as u64) >= (cmp_rhs as u64))"
    if cc in ("b", "nae", "c"):
        return "((cmp_lhs as u64) < (cmp_rhs as u64))"
    if cc in ("be", "na"):
        return "((cmp_lhs as u64) <= (cmp_rhs as u64))"
    if cc in ("o", "no", "p", "pe", "np", "po"):
        return "(false)" if cc in ("o", "p", "pe") else "(true)"
    if cc == "s":
        return "(if cmp_test { ((cmp_lhs & cmp_rhs) as i32) < 0 } else { (cmp_lhs as i32) < 0 })"
    if cc == "ns":
        return "(if cmp_test { ((cmp_lhs & cmp_rhs) as i32) >= 0 } else { (cmp_lhs as i32) >= 0 })"
    return None


def lift_imperative_cfg(insns: list, globals_used: set[int] | None = None, with_ctx: bool = False) -> tuple[bool, str | None]:
    """Lift functions with loops, stack frames, globals & calls into an imperative Rust CFG state machine."""
    if globals_used is None:
        globals_used = set()
    fn_insns = []
    for ins in insns:
        if ins.mnemonic.lower() == "int3" or bytes(ins.bytes) == b"\x00\x00":
            break
        fn_insns.append(ins)
    if not fn_insns:
        return False, "empty_insns"

    valid_addrs = {ins.address for ins in fn_insns}
    imp_state = {r: r for r in ("rax", "rcx", "rdx", "rbx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")}
    arms = []
    for idx, ins in enumerate(fn_insns):
        m = ins.mnemonic.lower()
        if m.startswith("lock "):
            m = m[5:].strip()
        ops = [o.strip() for o in ins.op_str.split(",")] if ins.op_str else []
        next_va = fn_insns[idx + 1].address if idx + 1 < len(fn_insns) else 0
        stmts = []

        if m in ("nop", "endbr64", "pause", "prefetchw", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "clc", "cmc", "cld", "std", "cli", "sti"):
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "stc":
            stmts.append("cmp_lhs = 0; cmp_rhs = 1; cmp_test = false;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("ud2", "int1", "insb", "insw", "insd", "outsb", "outsw", "outsd", "in", "out"):
            stmts.append("return rax;")
        elif m == "int" and ops and ops[0] in ("0x29", "41", "3", "0x3"):
            stmts.append("return rax;")
        elif m == "cpuid":
            stmts.append("match rax as u32 { 0 => { rax = 0x16; rbx = 0x756e6547; rdx = 0x49656e69; rcx = 0x6c65746e; } 1 => { rax = 0x000906EA; rbx = 0; rcx = 0x7FFAFBBF; rdx = 0xBFEBFBFF; } _ => { rax = 0; rbx = 0; rcx = 0; rdx = 0; } }")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "xgetbv":
            stmts.append("rax = 7; rdx = 0;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("fisubr", "fisub", "fiadd", "fimul", "fidiv", "fidivr", "fild", "fist", "fistp", "fld", "fst", "fstp", "fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr", "fxch", "fnstcw", "fldcw"):
            if m in ("fild", "fld") and ops:
                fv = _imp_val(ops[0], with_ctx, imp_state, ins, globals_used) or "0i64"
                fval = f"(({fv}) as f64)" if m == "fild" else f"f64::from_bits(({fv}) as u64)"
                stmts.append(f"f80_top = (f80_top.wrapping_sub(1)) & 7; f80_stk[f80_top] = {fval};")
            elif m in ("fist", "fistp", "fst", "fstp") and ops and with_ctx:
                ae = _eval_lea(ops[0], imp_state)
                if ae is not None:
                    out_e = "(f80_stk[f80_top] as i64)" if m.startswith("fi") else "(f80_stk[f80_top].to_bits() as i64)"
                    stmts.append(f"ctx.write_i64({ae}, {out_e});")
                if m.endswith("p"):
                    stmts.append("f80_top = (f80_top + 1) & 7;")
            elif m in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr", "fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr") and ops:
                fv = _imp_val(ops[-1], with_ctx, imp_state, ins, globals_used) or "0i64"
                rhs = f"(({fv}) as f64)" if m.startswith("fi") else f"f64::from_bits(({fv}) as u64)"
                if m in ("fiadd", "fadd"):
                    stmts.append(f"f80_stk[f80_top] += {rhs};")
                elif m in ("fisub", "fsub"):
                    stmts.append(f"f80_stk[f80_top] -= {rhs};")
                elif m in ("fisubr", "fsubr"):
                    stmts.append(f"f80_stk[f80_top] = ({rhs}) - f80_stk[f80_top];")
                elif m in ("fimul", "fmul"):
                    stmts.append(f"f80_stk[f80_top] *= {rhs};")
                elif m in ("fidiv", "fdiv"):
                    stmts.append(f"f80_stk[f80_top] /= {rhs};")
                elif m in ("fidivr", "fdivr"):
                    stmts.append(f"f80_stk[f80_top] = ({rhs}) / f80_stk[f80_top];")
            elif m == "fxch":
                stmts.append("let _ft = f80_stk[f80_top]; f80_stk[f80_top] = f80_stk[(f80_top + 1) & 7]; f80_stk[(f80_top + 1) & 7] = _ft;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "cwde":
            stmts.append("rax = (((rax as i16) as i32) as u32) as i64;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "cdqe":
            stmts.append("rax = (rax as i32) as i64;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "cdq":
            stmts.append("rdx = if (rax as i32) < 0 { -1i64 } else { 0i64 };")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "cqo":
            stmts.append("rdx = if rax < 0 { -1i64 } else { 0i64 };")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("lodsb", "lodsw", "lodsd", "lodsq"):
            step = {"lodsb": 1, "lodsw": 2, "lodsd": 4, "lodsq": 8}[m]
            mask = {1: "0xFF", 2: "0xFFFF", 4: "0xFFFF_FFFF", 8: "0xFFFF_FFFF_FFFF_FFFF"}[step]
            if with_ctx:
                stmts.append(f"rax = (ctx.read_i64(rsi) & {mask}); rsi = rsi.wrapping_add({step});")
            else:
                stmts.append(f"rsi = rsi.wrapping_add({step});")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("stosb", "stosw", "stosd", "stosq"):
            step = {"stosb": 1, "stosw": 2, "stosd": 4, "stosq": 8}[m]
            if with_ctx:
                stmts.append(f"ctx.write_i64(rdi, rax); rdi = rdi.wrapping_add({step});")
            else:
                stmts.append(f"rdi = rdi.wrapping_add({step});")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("paddd", "psubd", "paddq", "psubq") and len(ops) == 2 and ops[0].startswith("xmm") and ops[1].startswith("xmm"):
            di = int(ops[0][3:]) & 15 if ops[0][3:].isdigit() else 0
            si = int(ops[1][3:]) & 15 if ops[1][3:].isdigit() else 0
            if m in ("paddq", "psubq"):
                op_fn = "wrapping_add" if m == "paddq" else "wrapping_sub"
                stmts.append(f"xmm[{di}] = f64::from_bits(xmm[{di}].to_bits().{op_fn}(xmm[{si}].to_bits()));")
            else:
                op_fn = "wrapping_add" if m == "paddd" else "wrapping_sub"
                stmts.append(
                    f"let _da = xmm[{di}].to_bits(); let _sb = xmm[{si}].to_bits(); "
                    f"let _l0 = (_da as u32).{op_fn}(_sb as u32) as u64; "
                    f"let _l1 = ((_da >> 32) as u32).{op_fn}((_sb >> 32) as u32) as u64; "
                    f"xmm[{di}] = f64::from_bits(_l0 | (_l1 << 32));"
                )
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "pshufb" and len(ops) == 2 and ops[0].startswith("xmm") and ops[1].startswith("xmm"):
            di = int(ops[0][3:]) & 15 if ops[0][3:].isdigit() else 0
            si = int(ops[1][3:]) & 15 if ops[1][3:].isdigit() else 0
            stmts.append(
                f"let _src = xmm[{di}].to_bits().to_le_bytes(); let _msk = xmm[{si}].to_bits().to_le_bytes(); "
                "let mut _out = [0u8; 8]; for _j in 0..8 { if (_msk[_j] & 0x80) == 0 { _out[_j] = _src[(_msk[_j] & 7) as usize]; } } "
                f"xmm[{di}] = f64::from_bits(u64::from_le_bytes(_out)); pc = {hex(next_va)};"
            )
        elif m in ("vpsrlvd", "vpsllvd", "vpsravd") and len(ops) == 3 and ops[0].startswith("xmm") and ops[1].startswith("xmm") and ops[2].startswith("xmm"):
            di = int(ops[0][3:]) & 15 if ops[0][3:].isdigit() else 0
            s1 = int(ops[1][3:]) & 15 if ops[1][3:].isdigit() else 0
            s2 = int(ops[2][3:]) & 15 if ops[2][3:].isdigit() else 0
            if m == "vpsllvd":
                l_op = "if _c0 < 32 { _a0.wrapping_shl(_c0) } else { 0 }", "if _c1 < 32 { _a1.wrapping_shl(_c1) } else { 0 }"
            elif m == "vpsrlvd":
                l_op = "if _c0 < 32 { _a0.wrapping_shr(_c0) } else { 0 }", "if _c1 < 32 { _a1.wrapping_shr(_c1) } else { 0 }"
            else:
                l_op = "((_a0 as i32).wrapping_shr(_c0.min(31)) as u32)", "((_a1 as i32).wrapping_shr(_c1.min(31)) as u32)"
            stmts.append(
                f"let _v1 = xmm[{s1}].to_bits(); let _v2 = xmm[{s2}].to_bits(); "
                f"let (_a0, _a1) = (_v1 as u32, (_v1 >> 32) as u32); let (_c0, _c1) = (_v2 as u32, (_v2 >> 32) as u32); "
                f"let (_r0, _r1) = ({l_op[0]}, {l_op[1]}); xmm[{di}] = f64::from_bits((_r0 as u64) | ((_r1 as u64) << 32)); pc = {hex(next_va)};"
            )
        elif m in ("pcmpestri", "pcmpistri") and len(ops) == 3:
            di = int(ops[0][3:]) & 15 if ops[0][3:].isdigit() else 0
            si = int(ops[1][3:]) & 15 if ops[1][3:].isdigit() else 0
            stmts.append(
                f"let _pa = xmm[{di}].to_bits().to_le_bytes(); let _pb = xmm[{si}].to_bits().to_le_bytes(); "
                "let mut _idx = 8i64; for _k in 0..8 { if _pa[_k] != 0 && _pa[_k] == _pb[_k] { _idx = _k as i64; break; } } "
                f"rcx = _idx; cmp_lhs = _idx; cmp_rhs = 8; cmp_test = false; pc = {hex(next_va)};"
            )
        elif m in ("xorps", "xorpd", "vpxor", "andps", "andpd", "andnps", "andnpd", "orps", "orpd", "vpand", "vpandn", "vpor", "movups", "movaps", "movupd", "movapd", "movdqu", "movdqa", "vmovdqu", "vmovdqa", "vmovups", "vmovaps", "vmovd", "vmovq", "movhpd", "movlpd", "movhps", "movlps", "movlhps", "movhlps", "addps", "subps", "mulps", "divps", "pushfq", "popfq", "unpcklpd", "unpcklps", "unpckhpd", "unpckhps", "punpcklwd", "punpcklbw", "punpckldq", "punpcklqdq", "vpunpcklwd", "vpunpcklqdq", "packuswb", "packsswb", "packssdw", "psrldq", "pslldq", "vpsllq", "vpsrld", "cvtdq2pd", "cvtdq2ps", "cvtpd2ps", "cvtps2pd", "cvttps2dq", "cvttpd2dq", "cvtsi2sd", "cvtsi2ss", "pshufd", "pshufb", "vpshufd", "vpshufb", "paddd", "paddq", "vpaddq", "psubd", "psubq", "psubb", "psubw", "vpsubb", "vpsubw", "psadbw", "vpsadbw", "phaddd", "phaddw", "vphaddd", "vphaddw", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq", "pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm", "vpsrlvd", "vpsllvd", "vpsravd", "vpmovzxwd", "vpmovzxbq", "vpmovzxbd", "vpermd", "vpermq", "vinsertf128", "vextracti128", "vpinsrd", "vpextrq", "vpmaskmovd", "vpmaskmovq", "vpbroadcastb", "vpbroadcastd", "vpbroadcastq", "vzeroupper"):
            if m in ("xorps", "xorpd", "vpxor") and len(ops) >= 2 and ops[0] == ops[1] and ops[0].startswith(("xmm", "ymm")):
                xidx = int(ops[0][3:]) if ops[0][3:].isdigit() else 0
                stmts.append(f"xmm[{xidx & 15}] = 0.0;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "ptest" and len(ops) == 2:
            di = int(ops[0][3:]) & 15 if ops[0].startswith("xmm") and ops[0][3:].isdigit() else 0
            si = int(ops[1][3:]) & 15 if ops[1].startswith("xmm") and ops[1][3:].isdigit() else 0
            stmts.append(f"cmp_lhs = xmm[{di}].to_bits() as i64; cmp_rhs = xmm[{si}].to_bits() as i64; cmp_test = true;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("pextrw", "pextrd", "pextrq", "pextrb") and len(ops) == 3 and ops[0] in REG64_ALIASES:
            si = int(ops[1][3:]) & 15 if ops[1].startswith("xmm") and ops[1][3:].isdigit() else 0
            imm_v = int(ops[2], 0) if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", ops[2]) else 0
            w_bits = {"pextrb": 8, "pextrw": 16, "pextrd": 32, "pextrq": 64}[m]
            shift_b = (imm_v * w_bits) & 63
            mask_s = {8: "0xFF", 16: "0xFFFF", 32: "0xFFFF_FFFF", 64: "0xFFFF_FFFF_FFFF_FFFF"}[w_bits]
            stmts.append(f"{REG64_ALIASES[ops[0]]} = ((xmm[{si}].to_bits() >> {shift_b}) & {mask_s}) as i64;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("movsd", "movss", "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd", "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss", "addpd", "subpd", "mulpd", "divpd", "sqrtpd", "cvtss2sd", "cvtsd2ss", "cvttsd2si", "cvttss2si", "ucomisd", "ucomiss", "comisd", "comiss", "movq", "movd") and len(ops) == 2:
            d_op, s_op = ops[0], ops[1]
            def _xmm_idx(o: str) -> int | None:
                return int(o[3:]) & 15 if o.startswith("xmm") and o[3:].isdigit() else None
            di, si = _xmm_idx(d_op), _xmm_idx(s_op)
            if m in ("cvttsd2si", "cvttss2si") and d_op in REG64_ALIASES and si is not None:
                stmts.append(f"{REG64_ALIASES[d_op]} = xmm[{si}] as i64;")
            elif m in ("movsd", "movss", "cvtss2sd", "cvtsd2ss"):
                if di is not None and si is not None:
                    stmts.append(f"xmm[{di}] = xmm[{si}];")
                elif di is not None:
                    sv = _imp_val(s_op, with_ctx, imp_state, ins, globals_used)
                    if sv is not None:
                        stmts.append(f"xmm[{di}] = f64::from_bits(({sv}) as u64);")
                elif si is not None and with_ctx:
                    ae = _eval_lea(d_op, imp_state)
                    if ae is not None:
                        stmts.append(f"ctx.write_i64({ae}, xmm[{si}].to_bits() as i64);")
            elif m in ("sqrtsd", "sqrtss", "sqrtpd") and di is not None:
                if si is not None:
                    stmts.append(f"xmm[{di}] = xmm[{si}].sqrt();")
            elif m in ("minsd", "minss", "maxsd", "maxss") and di is not None and si is not None:
                mm_fn = "min" if m.startswith("min") else "max"
                stmts.append(f"xmm[{di}] = xmm[{di}].{mm_fn}(xmm[{si}]);")
            elif m in ("addsd", "subsd", "mulsd", "divsd", "addss", "subss", "mulss", "divss", "addpd", "subpd", "mulpd", "divpd") and di is not None:
                op_ch = "+" if m.startswith("add") else ("-" if m.startswith("sub") else ("*" if m.startswith("mul") else "/"))
                if si is not None:
                    stmts.append(f"xmm[{di}] = xmm[{di}] {op_ch} xmm[{si}];")
                else:
                    sv = _imp_val(s_op, with_ctx, imp_state, ins, globals_used)
                    if sv is not None:
                        stmts.append(f"xmm[{di}] = xmm[{di}] {op_ch} f64::from_bits(({sv}) as u64);")
            elif m in ("ucomisd", "ucomiss", "comisd", "comiss") and di is not None and si is not None:
                stmts.append(f"cmp_lhs = if xmm[{di}] > xmm[{si}] {{ 1 }} else if xmm[{di}] < xmm[{si}] {{ -1 }} else {{ 0 }}; cmp_rhs = 0; cmp_test = false;")
            elif m in ("movq", "movd"):
                if di is not None:
                    sv = _imp_val(s_op, with_ctx, imp_state, ins, globals_used)
                    if sv is not None:
                        stmts.append(f"xmm[{di}] = f64::from_bits(({sv}) as u64);")
                elif si is not None and d_op in REG64_ALIASES:
                    stmts.append(f"{REG64_ALIASES[d_op]} = xmm[{si}].to_bits() as i64;")
            stmts.append(f"pc = {hex(next_va)};")
        elif m == "ret":
            stmts.append("return rax;")
        elif m == "jmp" and ops:
            if re.fullmatch(r"0x[0-9a-fA-F]+", ops[0]):
                tgt = int(ops[0], 16)
                if tgt not in valid_addrs:
                    if with_ctx:
                        stmts.append(f"return ctx.vcall({hex(tgt)}i64, 0, rcx, rdx, r8, r9);")
                        arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")
                        continue
                    return False, f"loop_jmp_oob:{ops[0]}"
                stmts.append(f"pc = {hex(tgt)};")
            elif with_ctx and ops[0] in REG64_ALIASES:
                stmts.append(f"return ctx.vcall({REG64_ALIASES[ops[0]]}, 0, rcx, rdx, r8, r9);")
            elif with_ctx:
                rip_j = _parse_rip_target(ops[0], ins.address, ins.size)
                if rip_j is not None:
                    stmts.append(f"return ctx.vcall(0x{rip_j:X}i64, 1, rcx, rdx, r8, r9);")
                else:
                    ae_j = _eval_lea(ops[0], imp_state)
                    if ae_j is not None:
                        stmts.append(f"return ctx.vcall({ae_j}, 1, rcx, rdx, r8, r9);")
                    else:
                        return False, f"loop_jmp:{ins.op_str}"
            else:
                return False, f"loop_jmp:{ins.op_str}"
        elif m.startswith("j") and len(m) >= 2 and ops and re.fullmatch(r"0x[0-9a-fA-F]+", ops[0]):
            tgt = int(ops[0], 16)
            cond = _imp_cond(m[1:])
            if cond is None:
                return False, f"loop_jcc_unsupported:{m} {ops[0]}"
            if tgt not in valid_addrs:
                if with_ctx:
                    stmts.append(f"if {cond} {{ return ctx.vcall({hex(tgt)}i64, 0, rcx, rdx, r8, r9); }} else {{ pc = {hex(next_va)}; }}")
                    arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")
                    continue
                return False, f"loop_jcc_unsupported:{m} {ops[0]}"
            stmts.append(f"if {cond} {{ pc = {hex(tgt)}; }} else {{ pc = {hex(next_va)}; }}")
        elif m in ("rep stosb", "rep stosw", "rep stosd", "rep stosq") and with_ctx:
            step = {"rep stosb": 1, "rep stosw": 2, "rep stosd": 4, "rep stosq": 8}[m]
            stmts.append(f"let _cnt = (rcx as usize).min(4096); for _k in 0.._cnt {{ ctx.write_i64(rdi.wrapping_add((_k * {step}) as i64), rax); }} rcx = 0; rdi = rdi.wrapping_add((_cnt * {step}) as i64); pc = {hex(next_va)};")
        elif m in ("rep movsb", "rep movsw", "rep movsd", "rep movsq") and with_ctx:
            step = {"rep movsb": 1, "rep movsw": 2, "rep movsd": 4, "rep movsq": 8}[m]
            stmts.append(f"let _cnt = (rcx as usize).min(4096); for _k in 0.._cnt {{ let _v = ctx.read_i64(rsi.wrapping_add((_k * {step}) as i64)); ctx.write_i64(rdi.wrapping_add((_k * {step}) as i64), _v); }} rcx = 0; rsi = rsi.wrapping_add((_cnt * {step}) as i64); rdi = rdi.wrapping_add((_cnt * {step}) as i64); pc = {hex(next_va)};")
        elif len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst == "rsp" and m in ("sub", "add") and re.fullmatch(r"0x[0-9a-fA-F]+|\d+", src):
                delta = int(src, 0)
                stmts.append(f"rsp {'-=' if m == 'sub' else '+='} {delta};")
                stmts.append(f"pc = {hex(next_va)};")
                arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")
                continue
            rsp_w = re.fullmatch(r"(?:qword|dword|word|byte|ptr|\s)*\[rsp\s*([+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\]", dst)
            if rsp_w and m == "mov":
                disp = int((rsp_w.group(1) or "0").replace(" ", ""), 0)
                sv = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                if sv is None:
                    return False, f"loop_stk_w:{ins.op_str}"
                stmts.append(f"stk[(((rsp + {disp}) >> 3) as usize) & 511] = {sv};")
                stmts.append(f"pc = {hex(next_va)};")
                arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")
                continue
            rip_dst = _parse_rip_target(dst, ins.address, ins.size)
            if rip_dst is not None and m in ("mov", "cmp"):
                sv = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                if sv is None:
                    return False, f"loop_rip:{ins.op_str}"
                globals_used.add(rip_dst)
                if m == "mov":
                    stmts.append(f"G_{rip_dst:X}.store({sv}, std::sync::atomic::Ordering::Relaxed);")
                else:
                    g_e = f"G_{rip_dst:X}.load(std::sync::atomic::Ordering::Relaxed)"
                    stmts.append(f"cmp_lhs = {g_e}; cmp_rhs = {sv}; cmp_test = false;")
                stmts.append(f"pc = {hex(next_va)};")
                arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")
                continue

            if m == "cmp":
                v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                if v1 is None or v2 is None:
                    return False, f"loop_cmp:{ins.op_str}"
                if dst in REG32_SET:
                    stmts.append(f"cmp_lhs = (({v1}) as i32) as i64; cmp_rhs = (({v2}) as i32) as i64; cmp_test = false;")
                else:
                    stmts.append(f"cmp_lhs = {v1}; cmp_rhs = {v2}; cmp_test = false;")
            elif m == "test":
                v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                if v1 is None or v2 is None:
                    return False, f"loop_test:{ins.op_str}"
                stmts.append(f"cmp_lhs = {v1}; cmp_rhs = {v2}; cmp_test = true;")
            elif m in ("bt", "bts", "btr", "btc"):
                v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                if v1 is None or v2 is None:
                    return False, f"loop_{m}:{ins.op_str}"
                stmts.append(f"cmp_lhs = (({v1}) >> (({v2}) & 63)) & 1; cmp_rhs = 1i64; cmp_test = false;")
                if m == "bts" and dst in REG64_ALIASES:
                    db = REG64_ALIASES[dst]
                    stmts.append(f"{db} |= 1i64 << (({v2}) & 63);")
                elif m == "btr" and dst in REG64_ALIASES:
                    db = REG64_ALIASES[dst]
                    stmts.append(f"{db} &= !(1i64 << (({v2}) & 63));")
                elif m == "btc" and dst in REG64_ALIASES:
                    db = REG64_ALIASES[dst]
                    stmts.append(f"{db} ^= 1i64 << (({v2}) & 63);")
            elif dst in REG64_ALIASES:
                db = REG64_ALIASES[dst]
                is32 = dst in REG32_SET
                def _assign(expr: str) -> str:
                    return f"{db} = ((({expr}) as u32) as i64);" if is32 else f"{db} = {expr};"
                if m in ("mov", "movabs", "movzx"):
                    v = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v is None:
                        return False, f"loop_mov:{ins.op_str}"
                    stmts.append(_assign(v))
                elif m == "movsxd":
                    v = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v is None:
                        return False, f"loop_movsxd:{ins.op_str}"
                    stmts.append(f"{db} = (({v}) as i32) as i64;")
                elif m == "movsx":
                    v = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v is None:
                        return False, f"loop_movsx:{ins.op_str}"
                    if "word ptr" in src:
                        stmts.append(_assign(f"(({v}) as i16) as i64"))
                    else:
                        stmts.append(_assign(f"(({v}) as i8) as i64"))
                elif m == "lea":
                    rip_s = _parse_rip_target(src, ins.address, ins.size)
                    if rip_s is not None:
                        stmts.append(_assign(f"0x{rip_s:X}i64"))
                    else:
                        le = _eval_lea(src, imp_state)
                        if le is None:
                            return False, f"loop_lea:{ins.op_str}"
                        stmts.append(_assign(le))
                elif m == "xor":
                    if dst == src:
                        stmts.append(_assign("0i64"))
                    else:
                        v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                        v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                        if v1 is None or v2 is None:
                            return False, f"loop_xor:{ins.op_str}"
                        stmts.append(_assign(f"(({v1}) ^ ({v2}))"))
                    stmts.append(f"cmp_lhs = {db}; cmp_rhs = {db}; cmp_test = true;")
                elif m == "add":
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_add:{ins.op_str}"
                    stmts.append(f"cmp_lhs = {v1}; cmp_rhs = ({v2}).wrapping_neg(); cmp_test = false;")
                    stmts.append(_assign(f"({v1}).wrapping_add({v2})"))
                elif m in ("adc", "sbb"):
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_{m}:{ins.op_str}"
                    stmts.append(_assign(f"({v1}).wrapping_add({v2})" if m == "adc" else f"({v1}).wrapping_sub({v2})"))
                elif m == "sub":
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_sub:{ins.op_str}"
                    if is32:
                        stmts.append(f"cmp_lhs = (({v1}) as i32) as i64; cmp_rhs = (({v2}) as i32) as i64; cmp_test = false;")
                    else:
                        stmts.append(f"cmp_lhs = {v1}; cmp_rhs = {v2}; cmp_test = false;")
                    stmts.append(_assign(f"({v1}).wrapping_sub({v2})"))
                elif m == "imul":
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_imul:{ins.op_str}"
                    stmts.append(_assign(f"({v1}).wrapping_mul({v2})"))
                elif m in ("and", "or"):
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_{m}:{ins.op_str}"
                    op_sym = "&" if m == "and" else "|"
                    stmts.append(_assign(f"(({v1}) {op_sym} ({v2}))"))
                    stmts.append(f"cmp_lhs = {db}; cmp_rhs = {db}; cmp_test = true;")
                elif m in ("shl", "shr", "sar"):
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_{m}:{ins.op_str}"
                    mask = 31 if is32 else 63
                    if m == "shl":
                        stmts.append(_assign(f"({v1}).wrapping_shl((({v2}) as u32) & {mask})"))
                    elif m == "shr":
                        t_u = "u32" if is32 else "u64"
                        stmts.append(_assign(f"(({v1}) as {t_u}).wrapping_shr((({v2}) as u32) & {mask}) as i64"))
                    else:
                        t_i = "i32" if is32 else "i64"
                        stmts.append(_assign(f"(({v1}) as {t_i}).wrapping_shr((({v2}) as u32) & {mask}) as i64"))
                elif m in ("ror", "rol"):
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_{m}:{ins.op_str}"
                    t_u = "u32" if is32 else "u64"
                    rfn = "rotate_right" if m == "ror" else "rotate_left"
                    stmts.append(_assign(f"(({v1}) as {t_u}).{rfn}((({v2}) as u32) & 63) as i64"))
                elif m.startswith("cmov"):
                    c_expr = _imp_cond(m[4:])
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if c_expr is None or v2 is None:
                        return False, f"loop_cmov:{ins.op_str}"
                    stmts.append(f"if {c_expr} {{ {_assign(v2)} }}")
                elif m in ("bsr", "bsf", "tzcnt", "lzcnt", "popcnt"):
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v2 is None:
                        return False, f"loop_{m}:{ins.op_str}"
                    if m == "bsr":
                        expr_b = f"(if ({v2}) == 0 {{ 0i64 }} else {{ (63u32 - ({v2} as u64).leading_zeros()) as i64 }})" if not is32 else f"(if (({v2}) as u32) == 0 {{ 0i64 }} else {{ (31u32 - (({v2}) as u32).leading_zeros()) as i64 }})"
                    elif m == "lzcnt":
                        expr_b = f"(({v2} as u64).leading_zeros() as i64)" if not is32 else f"((({v2}) as u32).leading_zeros() as i64)"
                    elif m == "popcnt":
                        expr_b = f"(({v2} as u64).count_ones() as i64)" if not is32 else f"((({v2}) as u32).count_ones() as i64)"
                    else:
                        expr_b = f"(if ({v2}) == 0 {{ 0i64 }} else {{ ({v2} as u64).trailing_zeros() as i64 }})" if not is32 else f"(if (({v2}) as u32) == 0 {{ 0i64 }} else {{ (({v2}) as u32).trailing_zeros() as i64 }})"
                    stmts.append(_assign(expr_b))
                    stmts.append(f"cmp_lhs = {v2}; cmp_rhs = 0i64; cmp_test = true;")
                elif m in ("bt", "bts", "btr", "btc"):
                    v1 = _imp_val(dst, with_ctx, imp_state, ins, globals_used)
                    v2 = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                    if v1 is None or v2 is None:
                        return False, f"loop_{m}:{ins.op_str}"
                    stmts.append(f"let _bt_bit = ((({v1} as u64).wrapping_shr((({v2}) as u32) & 63)) & 1) as i64;")
                    if m == "bts":
                        stmts.append(_assign(f"(({v1} as u64) | (1u64 << ((({v2}) as u32) & 63))) as i64"))
                    elif m == "btr":
                        stmts.append(_assign(f"(({v1} as u64) & !(1u64 << ((({v2}) as u32) & 63))) as i64"))
                    elif m == "btc":
                        stmts.append(_assign(f"(({v1} as u64) ^ (1u64 << ((({v2}) as u32) & 63))) as i64"))
                    stmts.append("cmp_lhs = _bt_bit; cmp_rhs = 1i64; cmp_test = false;")
                elif m in ("movmskps", "movmskpd", "vmovmskps", "vmovmskpd", "pmovmskb", "vpmovmskb"):
                    si = int(ops[1][3:]) & 15 if len(ops) >= 2 and ops[1].startswith(("xmm", "ymm")) and ops[1][3:].isdigit() else 0
                    if m in ("pmovmskb", "vpmovmskb"):
                        stmts.append(
                            f"let _mb = xmm[{si}].to_bits().to_le_bytes(); let mut _mm = 0i64; "
                            "for _bi in 0..8 { if (_mb[_bi] & 0x80) != 0 { _mm |= 1i64 << _bi; } } "
                            + _assign("_mm")
                        )
                    else:
                        stmts.append(
                            f"let _mb = xmm[{si}].to_bits(); let _mm = (((_mb >> 31) & 1) | (((_mb >> 63) & 1) << 1)) as i64; "
                            + _assign("_mm")
                        )
                elif m == "xchg" and src in REG64_ALIASES:
                    sb = REG64_ALIASES[src]
                    stmts.append(f"let _xt = {db}; {db} = {sb}; {sb} = _xt;")
                else:
                    return False, f"loop_op2:{m} {ins.op_str}"
            elif with_ctx and m in ("mov", "movabs", "add", "sub", "adc", "sbb", "and", "or", "xor", "xadd", "xchg", "cmpxchg", "shl", "shr", "sar"):
                if m == "mov" and (dst in ("cs", "ds", "es", "fs", "gs", "ss") or src in ("cs", "ds", "es", "fs", "gs", "ss")):
                    stmts.append(f"pc = {hex(next_va)};")
                    arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")
                    continue
                rip_dst = _parse_rip_target(dst, ins.address, ins.size)
                ae = _eval_lea(dst, imp_state) if rip_dst is None else None
                v = _imp_val(src, with_ctx, imp_state, ins, globals_used)
                if (ae is None and rip_dst is None) or v is None:
                    return False, f"loop_memw:{ins.op_str}"
                if rip_dst is not None:
                    globals_used.add(rip_dst)
                    if m == "mov":
                        stmts.append(f"G_{rip_dst:X}.store({v}, std::sync::atomic::Ordering::Relaxed);")
                    else:
                        op_ch = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}.get(m, "+")
                        _g_expr = f"_gv.wrapping_add({v})" if op_ch == "+" else (f"_gv.wrapping_sub({v})" if op_ch == "-" else f"(_gv {op_ch} ({v}))")
                        stmts.append(f"let _gv = G_{rip_dst:X}.load(std::sync::atomic::Ordering::Relaxed); G_{rip_dst:X}.store({_g_expr}, std::sync::atomic::Ordering::Relaxed);")
                elif m == "mov":
                    stmts.append(f"ctx.write_i64({ae}, {v});")
                elif m == "add":
                    stmts.append(f"let _mv = ctx.read_i64({ae}).wrapping_add({v}); ctx.write_i64({ae}, _mv);")
                elif m == "sub":
                    stmts.append(f"let _mv = ctx.read_i64({ae}).wrapping_sub({v}); ctx.write_i64({ae}, _mv);")
                elif m == "and":
                    stmts.append(f"let _mv = ctx.read_i64({ae}) & ({v}); ctx.write_i64({ae}, _mv);")
                elif m == "or":
                    stmts.append(f"let _mv = ctx.read_i64({ae}) | ({v}); ctx.write_i64({ae}, _mv);")
                elif m == "xor":
                    stmts.append(f"let _mv = ctx.read_i64({ae}) ^ ({v}); ctx.write_i64({ae}, _mv);")
                elif m == "shl":
                    stmts.append(f"let _mv = ctx.read_i64({ae}).wrapping_shl((({v}) as u32) & 63); ctx.write_i64({ae}, _mv); cmp_lhs = _mv; cmp_rhs = 0i64; cmp_test = false;")
                elif m == "shr":
                    stmts.append(f"let _mv = (ctx.read_i64({ae}) as u64).wrapping_shr((({v}) as u32) & 63) as i64; ctx.write_i64({ae}, _mv); cmp_lhs = _mv; cmp_rhs = 0i64; cmp_test = false;")
                elif m == "sar":
                    stmts.append(f"let _mv = ctx.read_i64({ae}).wrapping_shr((({v}) as u32) & 63); ctx.write_i64({ae}, _mv); cmp_lhs = _mv; cmp_rhs = 0i64; cmp_test = false;")
                elif m == "xadd" and src in REG64_ALIASES:
                    sb = REG64_ALIASES[src]
                    stmts.append(f"let _old = ctx.read_i64({ae}); ctx.write_i64({ae}, _old.wrapping_add({sb})); {sb} = _old;")
                elif m == "xchg" and src in REG64_ALIASES:
                    sb = REG64_ALIASES[src]
                    stmts.append(f"let _old = ctx.read_i64({ae}); ctx.write_i64({ae}, {sb}); {sb} = _old;")
            else:
                return False, f"loop_dst:{m} {ins.op_str}"
            stmts.append(f"pc = {hex(next_va)};")
        elif m in ("rep stosb", "rep stosw", "rep stosd", "rep stosq") and with_ctx:
            step = {"rep stosb": 1, "rep stosw": 2, "rep stosd": 4, "rep stosq": 8}[m]
            stmts.append(f"let __rcx_n = rcx.max(0).min(4096); for __ri in 0..__rcx_n {{ ctx.write_i64(rdi.wrapping_add(__ri * {step}), rax); }} rdi = rdi.wrapping_add(__rcx_n * {step}); rcx = 0i64;")
            stmts.append(f"pc = {hex(next_va)};")
        elif len(ops) == 3 and m in ("shufps", "shufpd") and ops[0].startswith("xmm") and ops[1].startswith("xmm"):
            di = int(ops[0][3:]) & 15
            si = int(ops[1][3:]) & 15
            imm = int(ops[2], 0) & 0xFF if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", ops[2]) else 0
            if m == "shufps":
                stmts.append(f"{{ let _b = xmm[{di}].to_bits(); let _c = xmm[{si}].to_bits(); let _l0 = (_b >> (({imm & 1}) * 32)) & 0xFFFFFFFF; let _l1 = (_c >> (((({imm} >> 4) & 1)) * 32)) & 0xFFFFFFFF; xmm[{di}] = f64::from_bits(_l0 | (_l1 << 32)); }}")
            else:
                stmts.append(f"xmm[{di}] = if ({imm} & 1) == 0 {{ xmm[{di}] }} else {{ xmm[{si}] }};")
            stmts.append(f"pc = {hex(next_va)};")
        elif len(ops) == 3 and m == "imul" and ops[0] in REG64_ALIASES:
            db = REG64_ALIASES[ops[0]]
            v1 = _imp_val(ops[1], with_ctx, imp_state, ins, globals_used)
            v2 = _imp_val(ops[2], with_ctx, imp_state, ins, globals_used)
            if v1 is None or v2 is None:
                return False, f"loop_imul3:{ins.op_str}"
            if ops[0] in REG32_SET:
                stmts.append(f"{db} = (((({v1}) as i32).wrapping_mul(({v2}) as i32)) as u32) as i64;")
            else:
                stmts.append(f"{db} = ({v1}).wrapping_mul({v2});")
            stmts.append(f"pc = {hex(next_va)};")
        elif len(ops) == 1:
            op0 = ops[0]
            if m == "push":
                sv = _imp_val(op0, with_ctx, imp_state, ins, globals_used)
                if sv is None:
                    return False, f"loop_op1:push {ins.op_str}"
                stmts.append(f"rsp -= 8; stk[((rsp >> 3) as usize) & 511] = {sv};")
                stmts.append(f"pc = {hex(next_va)};")
            elif m == "pop" and op0 in REG64_ALIASES:
                stmts.append(f"{REG64_ALIASES[op0]} = stk[((rsp >> 3) as usize) & 511]; rsp += 8;")
                stmts.append(f"pc = {hex(next_va)};")
            elif op0 in REG64_ALIASES and m in ("inc", "dec", "neg", "not", "bswap"):
                db = REG64_ALIASES[op0]
                v = _imp_val(op0)
                is32 = op0 in REG32_SET
                if m == "inc":
                    expr = f"({v}).wrapping_add(1)"
                elif m == "dec":
                    expr = f"({v}).wrapping_sub(1)"
                elif m == "neg":
                    expr = f"({v}).wrapping_neg()"
                elif m == "bswap":
                    expr = f"((({v}) as u32).swap_bytes() as i64)" if is32 else f"(({v}).swap_bytes())"
                else:
                    expr = f"!({v})"
                stmts.append(f"{db} = ((({expr}) as u32) as i64);" if (is32 and m != "bswap") else f"{db} = {expr};")
                if m != "bswap":
                    stmts.append(f"cmp_lhs = {db}; cmp_rhs = 0i64; cmp_test = false;")
                stmts.append(f"pc = {hex(next_va)};")
            elif with_ctx and m in ("inc", "dec", "neg", "not") and (_eval_lea(op0, imp_state) is not None or _parse_rip_target(op0, ins.address, ins.size) is not None):
                rip_n = _parse_rip_target(op0, ins.address, ins.size)
                if rip_n is not None:
                    globals_used.add(rip_n)
                    if m == "neg":
                        stmts.append(f"let _nv = G_{rip_n:X}.load(std::sync::atomic::Ordering::Relaxed).wrapping_neg(); G_{rip_n:X}.store(_nv, std::sync::atomic::Ordering::Relaxed); cmp_lhs = _nv; cmp_rhs = 0i64; cmp_test = false;")
                    elif m == "inc":
                        stmts.append(f"let _nv = G_{rip_n:X}.load(std::sync::atomic::Ordering::Relaxed).wrapping_add(1); G_{rip_n:X}.store(_nv, std::sync::atomic::Ordering::Relaxed); cmp_lhs = _nv; cmp_rhs = 0i64; cmp_test = false;")
                    elif m == "dec":
                        stmts.append(f"let _nv = G_{rip_n:X}.load(std::sync::atomic::Ordering::Relaxed).wrapping_sub(1); G_{rip_n:X}.store(_nv, std::sync::atomic::Ordering::Relaxed); cmp_lhs = _nv; cmp_rhs = 0i64; cmp_test = false;")
                    else:
                        stmts.append(f"let _nv = !G_{rip_n:X}.load(std::sync::atomic::Ordering::Relaxed); G_{rip_n:X}.store(_nv, std::sync::atomic::Ordering::Relaxed);")
                else:
                    ae = _eval_lea(op0, imp_state)
                    if m == "inc":
                        stmts.append(f"let _nv = ctx.read_i64({ae}).wrapping_add(1); ctx.write_i64({ae}, _nv); cmp_lhs = _nv; cmp_rhs = 0i64; cmp_test = false;")
                    elif m == "dec":
                        stmts.append(f"let _nv = ctx.read_i64({ae}).wrapping_sub(1); ctx.write_i64({ae}, _nv); cmp_lhs = _nv; cmp_rhs = 0i64; cmp_test = false;")
                    elif m == "neg":
                        stmts.append(f"let _nv = ctx.read_i64({ae}).wrapping_neg(); ctx.write_i64({ae}, _nv); cmp_lhs = _nv; cmp_rhs = 0i64; cmp_test = false;")
                    else:
                        stmts.append(f"let _nv = !ctx.read_i64({ae}); ctx.write_i64({ae}, _nv);")
                stmts.append(f"pc = {hex(next_va)};")
            elif m.startswith("set") and op0 in REG64_ALIASES:
                c_expr = _imp_cond(m[3:])
                if c_expr is None:
                    return False, f"loop_setcc:{m}"
                db = REG64_ALIASES[op0]
                stmts.append(f"{db} = ({db} & !0xFFi64) | (if {c_expr} {{ 1i64 }} else {{ 0i64 }});")
                stmts.append(f"pc = {hex(next_va)};")
            elif with_ctx and m.startswith("set") and (_parse_rip_target(op0, ins.address, ins.size) is not None or _eval_lea(op0, imp_state) is not None):
                c_expr = _imp_cond(m[3:])
                if c_expr is None:
                    return False, f"loop_setcc:{m}"
                rip_s = _parse_rip_target(op0, ins.address, ins.size)
                val_s = f"(if {c_expr} {{ 1i64 }} else {{ 0i64 }})"
                if rip_s is not None:
                    globals_used.add(rip_s)
                    stmts.append(f"G_{rip_s:X}.store({val_s}, std::sync::atomic::Ordering::Relaxed);")
                else:
                    ae = _eval_lea(op0, imp_state)
                    stmts.append(f"ctx.write_i64({ae}, {val_s});")
                stmts.append(f"pc = {hex(next_va)};")
            elif m in ("mul", "imul"):
                v = _imp_val(op0, with_ctx, imp_state, ins, globals_used)
                if v is None:
                    return False, f"loop_mul:{ins.op_str}"
                if op0 in REG32_SET or "dword" in op0:
                    stmts.append(f"let __mul_p = (rax as u32 as u64).wrapping_mul(({v}) as u32 as u64);")
                    stmts.append("rax = (__mul_p as u32) as i64; rdx = ((__mul_p >> 32) as u32) as i64;")
                else:
                    stmts.append(f"let __mul_p = (rax as u64 as u128).wrapping_mul(({v}) as u64 as u128);")
                    stmts.append("rax = __mul_p as u64 as i64; rdx = (__mul_p >> 64) as u64 as i64;")
                stmts.append(f"pc = {hex(next_va)};")
            elif with_ctx and m in ("idiv", "div"):
                v = _imp_val(op0, True, imp_state, ins, globals_used)
                if v is None:
                    return False, f"loop_div:{ins.op_str}"
                stmts.append(f"let __dv = {v}; if __dv != 0 {{ let __n = rax; rax = __n.wrapping_div(__dv); rdx = __n.wrapping_rem(__dv); }}")
                stmts.append(f"pc = {hex(next_va)};")
            elif with_ctx and m == "call":
                stmts.append("ctx.set_ext_args(&[stk[(((rsp + 32) >> 3) as usize) & 511], stk[(((rsp + 40) >> 3) as usize) & 511]], &[xmm[0], xmm[1], xmm[2], xmm[3]]);")
                if re.fullmatch(r"0x[0-9a-fA-F]+", op0):
                    stmts.append(f"rax = ctx.vcall({op0}i64, 0, rcx, rdx, r8, r9);")
                elif op0 in REG64_ALIASES:
                    stmts.append(f"rax = ctx.vcall({REG64_ALIASES[op0]}, 0, rcx, rdx, r8, r9);")
                else:
                    rip_c = _parse_rip_target(op0, ins.address, ins.size)
                    if rip_c is not None:
                        stmts.append(f"rax = ctx.vcall(0x{rip_c:X}i64, 0, rcx, rdx, r8, r9);")
                    else:
                        ae = _eval_lea(op0, imp_state)
                        if ae is None:
                            return False, f"loop_call:{ins.op_str}"
                        stmts.append(f"rax = ctx.vcall({ae}, 1, rcx, rdx, r8, r9);")
                stmts.append(f"pc = {hex(next_va)};")
            elif m in ("inc", "dec"):
                rip_op = _parse_rip_target(op0, ins.address, ins.size)
                if rip_op is not None:
                    globals_used.add(rip_op)
                    delta = "1" if m == "inc" else "-1"
                    stmts.append(f"G_{rip_op:X}.fetch_add({delta}, std::sync::atomic::Ordering::Relaxed);")
                    stmts.append(f"pc = {hex(next_va)};")
                elif with_ctx:
                    ae_m = _eval_lea(op0, imp_state)
                    if ae_m is not None:
                        delta = "1" if m == "inc" else "-1"
                        stmts.append(f"let _tmp = ctx.read_i64({ae_m}).wrapping_add({delta}); ctx.write_i64({ae_m}, _tmp);")
                        stmts.append(f"pc = {hex(next_va)};")
                    else:
                        return False, f"loop_op1:{m} {ins.op_str}"
                else:
                    return False, f"loop_op1:{m} {ins.op_str}"
            elif m in ("mul", "imul") and op0 in REG64_ALIASES:
                v = _imp_val(op0)
                stmts.append(f"rax = rax.wrapping_mul({v});")
                stmts.append(f"pc = {hex(next_va)};")
            elif m == "ret":
                stmts.append("return rax;")
            else:
                return False, f"loop_op1:{m} {ins.op_str}"
        else:
            return False, f"loop_ins:{m} {ins.op_str}"

        arms.append(f"        {hex(ins.address)} => {{ {' '.join(stmts)} }}")

    body = (
        "{\n"
        "    let (mut rax, mut rcx, mut rdx, mut rbx, mut rsi, mut rdi, mut rbp, mut r8, mut r9, mut r10, mut r11) = (0i64, a0, a1, 0i64, 0i64, 0i64, 0i64, a2, a3, 0i64, 0i64);\n"
        "    let (mut r12, mut r13, mut r14, mut r15) = (0i64, 0i64, 0i64, 0i64);\n"
        "    let mut xmm: [f64; 16] = [0.0; 16];\n"
        "    let (mut f80_stk, mut f80_top): ([f64; 8], usize) = ([0.0; 8], 0);\n"
        + ("    xmm[0] = ctx.get_xmm_arg(0); xmm[1] = ctx.get_xmm_arg(1); xmm[2] = ctx.get_xmm_arg(2); xmm[3] = ctx.get_xmm_arg(3);\n    if a0 != 0 && xmm[0] == 0.0 { xmm[0] = f64::from_bits(a0 as u64); }\n    if a1 != 0 && xmm[1] == 0.0 { xmm[1] = f64::from_bits(a1 as u64); }\n" if with_ctx else "    xmm[0] = f64::from_bits(a0 as u64); xmm[1] = f64::from_bits(a1 as u64); xmm[2] = f64::from_bits(a2 as u64); xmm[3] = f64::from_bits(a3 as u64);\n")
        + "    let (mut cmp_lhs, mut cmp_rhs, mut cmp_test) = (0i64, 0i64, false);\n"
        "    let mut stk: [i64; 512] = [0i64; 512];\n"
        "    let mut rsp: i64 = 2048;\n"
        + ("    stk[((2048 + 40) >> 3) & 511] = ctx.get_stack_arg(0); stk[((2048 + 48) >> 3) & 511] = ctx.get_stack_arg(1);\n" if with_ctx else "")
        + f"    let mut pc: u64 = {hex(fn_insns[0].address)};\n"
        "    loop {\n"
        "        match pc {\n"
        + "\n".join(arms) + "\n"
        "            _ => return rax,\n"
        "        }\n"
        "    }\n"
        "}"
    )
    return True, body


def _run_block(
    insns: list,
    start_idx: int,
    state: dict[str, str],
    cmp_pair: tuple[str, str, bool] | None,
    addr_to_idx: dict[int, int],
    depth: int = 0,
    globals_used: set[int] | None = None,
    with_ctx: bool = False,
) -> tuple[bool, str | None]:
    """Symbolically execute straight-line or single-branch x86-64 block into a Rust return expr."""
    if depth > 14:
        return False, "max_cfg_depth"
    st = dict(state)
    cmp_st = cmp_pair
    stmts: list[str] = []
    if globals_used is None:
        globals_used = set()
    i = start_idx
    steps = 0
    while i < len(insns) and steps < 96:
        steps += 1
        ins = insns[i]
        m = ins.mnemonic.lower()
        ops = [o.strip() for o in ins.op_str.split(",")] if ins.op_str else []

        if m in ("nop", "endbr64"):
            i += 1
            continue
        if m == "cdq":
            st["rdx"] = f"(if (({st.get('rax', '0i64')}) as i32) < 0 {{ -1i64 }} else {{ 0i64 }})"
            i += 1
            continue
        if m in ("cqo", "cdq"):
            st["rdx"] = f"(if ({st.get('rax', '0i64')}) < 0 {{ -1i64 }} else {{ 0i64 }})"
            i += 1
            continue
        if m in ("stmxcsr", "ldmxcsr") and ops:
            if m == "stmxcsr":
                slot_w = _parse_rsp_slot(ops[0], int(st.get("_rsp_off", "0")))
                if slot_w is not None:
                    st[f"_stk_{slot_w}"] = st.get("_mxcsr", "0x1F80i64")
                    i += 1
                    continue
                if with_ctx:
                    ae = _eval_lea(ops[0], st)
                    if ae is not None:
                        stmts.append(f"ctx.write_i64({ae}, {st.get('_mxcsr', '0x1F80i64')});")
                        i += 1
                        continue
            else:
                st["_mxcsr"] = "0x1F80i64"
                i += 1
                continue
        if m in ("xorps", "xorpd") and len(ops) == 2 and ops[0] == ops[1]:
            st[ops[0]] = "0i64"
            i += 1
            continue
        if m == "ret":
            ret_expr = st.get("rax", "0i64")
            if stmts:
                return True, "{ " + " ".join(stmts) + " " + ret_expr + " }"
            return True, ret_expr
        if m == "int3":
            if depth > 0:
                ret_expr = st.get("rax", "0i64")
                return True, ("{ " + " ".join(stmts) + " " + ret_expr + " }" if stmts else ret_expr)
            return False, "hit_int3"
        if m == "jmp":
            if ops and re.fullmatch(r"0x[0-9a-fA-F]+", ops[0]):
                tgt = int(ops[0], 16)
                if tgt in addr_to_idx and addr_to_idx[tgt] > i:
                    i = addr_to_idx[tgt]
                    continue
                if with_ctx:
                    a0_e, a1_e, a2_e, a3_e = st.get("rcx", "0i64"), st.get("rdx", "0i64"), st.get("r8", "0i64"), st.get("r9", "0i64")
                    body = f"ctx.vcall({hex(tgt)}i64, 0, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                    return True, ("{ " + " ".join(stmts) + " " + body + " }" if stmts else body)
                return False, f"tail_call_internal:{ops[0]}"
            rip_jmp = _parse_rip_target(ops[0], ins.address, ins.size) if ops else None
            if rip_jmp is not None:
                if with_ctx:
                    a0_e, a1_e, a2_e, a3_e = st.get("rcx", "0i64"), st.get("rdx", "0i64"), st.get("r8", "0i64"), st.get("r9", "0i64")
                    body = f"ctx.vcall(0x{rip_jmp:X}i64, 1, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                    return True, ("{ " + " ".join(stmts) + " " + body + " }" if stmts else body)
                return False, f"iat_tail_thunk:0x{rip_jmp:X}"
            if with_ctx and ops:
                a0_e, a1_e, a2_e, a3_e = st.get("rcx", "0i64"), st.get("rdx", "0i64"), st.get("r8", "0i64"), st.get("r9", "0i64")
                if ops[0] in REG64_ALIASES:
                    body = f"ctx.vcall({st.get(REG64_ALIASES[ops[0]], '0i64')}, 0, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                    return True, ("{ " + " ".join(stmts) + " " + body + " }" if stmts else body)
                addr_e = _eval_lea(ops[0], st)
                if addr_e is not None:
                    body = f"ctx.vcall({addr_e}, 1, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                    return True, ("{ " + " ".join(stmts) + " " + body + " }" if stmts else body)
            return False, f"unsupported_jmp:{ins.op_str}"

        if m.startswith("j") and len(m) >= 2:
            if cmp_st is not None and (len(cmp_st[0]) + len(cmp_st[1])) > 8192:
                return False, "expr_ast_explosion"
            cc = m[1:]
            cond = _cond_expr(cc, cmp_st)
            if cond and ops and re.fullmatch(r"0x[0-9a-fA-F]+", ops[0]):
                tgt = int(ops[0], 16)
                if tgt in addr_to_idx and addr_to_idx[tgt] > i:
                    ok_t, expr_t = _run_block(insns, addr_to_idx[tgt], st, cmp_st, addr_to_idx, depth + 1, globals_used, with_ctx)
                    ok_f, expr_f = _run_block(insns, i + 1, st, cmp_st, addr_to_idx, depth + 1, globals_used, with_ctx)
                    if ok_t and ok_f and expr_t and expr_f:
                        if len(expr_t) + len(expr_f) > 32768:
                            return False, "expr_ast_explosion"
                        body = f"(if {cond} {{ {expr_t} }} else {{ {expr_f} }})"
                        if stmts:
                            return True, "{ " + " ".join(stmts) + " " + body + " }"
                        return True, body
                    return False, (expr_t if not ok_t else expr_f)
                elif with_ctx and tgt not in addr_to_idx:
                    ok_f, expr_f = _run_block(insns, i + 1, st, cmp_st, addr_to_idx, depth + 1, globals_used, with_ctx)
                    if ok_f and expr_f:
                        a0_e, a1_e, a2_e, a3_e = st.get("rcx", "0i64"), st.get("rdx", "0i64"), st.get("r8", "0i64"), st.get("r9", "0i64")
                        cold_e = f"ctx.vcall(0x{tgt:X}i64, 0, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                        body = f"(if {cond} {{ {cold_e} }} else {{ {expr_f} }})"
                        return True, ("{ " + " ".join(stmts) + " " + body + " }" if stmts else body)
            return False, f"unsupported_jcc:{m}"

        if len(ops) == 2:
            dst, src = ops[0], ops[1]
            rsp_off = int(st.get("_rsp_off", "0"))
            if dst == "rsp" and m in ("sub", "add") and re.fullmatch(r"0x[0-9a-fA-F]+|\d+", src):
                delta = int(src, 0)
                st["_rsp_off"] = str(rsp_off - delta if m == "sub" else rsp_off + delta)
                i += 1
                continue
            slot_w = _parse_rsp_slot(dst, rsp_off)
            if slot_w is not None and m in ("add", "sub", "or", "and", "xor"):
                val, bad = _parse_operand(src, st)
                if not bad and val is not None:
                    prev_s = st.get(f"_stk_{slot_w}", "0i64")
                    if m == "add":
                        st[f"_stk_{slot_w}"] = f"({prev_s}).wrapping_add({val})"
                    elif m == "sub":
                        st[f"_stk_{slot_w}"] = f"({prev_s}).wrapping_sub({val})"
                    else:
                        op_ch = {"or": "|", "and": "&", "xor": "^"}[m]
                        st[f"_stk_{slot_w}"] = f"(({prev_s}) {op_ch} ({val}))"
                    i += 1
                    continue
            if slot_w is not None and m in ("mov", "movss", "movsd", "movaps", "movups", "movdqa", "movdqu", "movq", "movd"):
                if src.startswith("xmm"):
                    st[f"_stk_{slot_w}"] = st.get(src, "0i64")
                    i += 1
                    continue
                val, bad = _parse_operand(src, st)
                if bad or val is None:
                    return False, f"unsupported_stack_write:{ins.op_str}"
                st[f"_stk_{slot_w}"] = val
                i += 1
                continue
            if m in ("movss", "movsd", "movaps", "movups", "movdqa", "movdqu", "movq", "movd"):
                if dst.startswith("xmm"):
                    slot_r = _parse_rsp_slot(src, rsp_off)
                    rip_xsrc = _parse_rip_target(src, ins.address, ins.size)
                    if src.startswith("xmm"):
                        st[dst] = st.get(src, "0i64")
                    elif src in REG64_ALIASES:
                        st[dst] = st.get(REG64_ALIASES[src], "0i64")
                    elif slot_r is not None:
                        st[dst] = st.get(f"_stk_{slot_r}", "0i64")
                    elif rip_xsrc is not None:
                        globals_used.add(rip_xsrc)
                        st[dst] = f"G_{rip_xsrc:X}.load(std::sync::atomic::Ordering::Relaxed)"
                    elif with_ctx:
                        ae = _eval_lea(src, st)
                        if ae is not None:
                            st[dst] = f"ctx.read_i64({ae})"
                        else:
                            return False, f"mem_read:{m} {ins.op_str}"
                    else:
                        return False, f"mem_read:{m} {ins.op_str}"
                    i += 1
                    continue
                elif src.startswith("xmm") and dst in REG64_ALIASES:
                    d_base = REG64_ALIASES[dst]
                    xv = st.get(src, "0i64")
                    st[d_base] = f"(({xv} as u32) as i64)" if dst in REG32_SET else xv
                    i += 1
                    continue
                elif src.startswith("xmm") and with_ctx:
                    ae = _eval_lea(dst, st)
                    if ae is not None:
                        stmts.append(f"ctx.write_i64({ae}, {st.get(src, '0i64')});")
                        i += 1
                        continue
            if m in ("cvttsd2si", "cvttss2si") and dst in REG64_ALIASES:
                d_base = REG64_ALIASES[dst]
                if src.startswith("xmm"):
                    xv = st.get(src, "0i64")
                else:
                    xv, bad_x = _parse_operand(src, st)
                    if bad_x or xv is None:
                        xv = f"ctx.read_i64({_eval_lea(src, st)})" if (with_ctx and _eval_lea(src, st) is not None) else "0i64"
                st[d_base] = f"((f64::from_bits(({xv}) as u64) as i32) as u32 as i64)" if dst in REG32_SET else f"(f64::from_bits(({xv}) as u64) as i64)"
                i += 1
                continue
            if m in ("psrldq", "pslldq") and dst.startswith("xmm") and re.fullmatch(r"0x[0-9a-fA-F]+|\d+", src):
                sh_bytes = int(src, 0)
                d_expr = st.get(dst, "0i64")
                if sh_bytes >= 8:
                    st[dst] = "0i64"
                elif m == "psrldq":
                    st[dst] = f"((({d_expr}) as u64 >> {sh_bytes * 8}) as i64)"
                else:
                    st[dst] = f"((({d_expr}) as u64 << {sh_bytes * 8}) as i64)"
                i += 1
                continue
            if m in ("cvtdq2pd", "cvtdq2ps") and dst.startswith("xmm"):
                s_e = st.get(src, "0i64") if src.startswith("xmm") else (f"ctx.read_i64({_eval_lea(src, st)})" if (with_ctx and _eval_lea(src, st) is not None) else None)
                if s_e is not None:
                    if m == "cvtdq2pd":
                        st[dst] = f"(((({s_e}) as i32) as f64).to_bits() as i64)"
                    else:
                        st[dst] = f"(((({s_e}) as i32) as f32).to_bits() as i64)"
                    i += 1
                    continue
            if m in ("addss", "subss", "mulss", "divss", "addsd", "subsd", "mulsd", "divsd") and dst.startswith("xmm"):
                slot_r = _parse_rsp_slot(src, rsp_off)
                rip_xsrc = _parse_rip_target(src, ins.address, ins.size)
                if src.startswith("xmm"):
                    s_expr = st.get(src, "0i64")
                elif slot_r is not None:
                    s_expr = st.get(f"_stk_{slot_r}", "0i64")
                elif rip_xsrc is not None:
                    globals_used.add(rip_xsrc)
                    s_expr = f"G_{rip_xsrc:X}.load(std::sync::atomic::Ordering::Relaxed)"
                elif with_ctx:
                    ae = _eval_lea(src, st)
                    s_expr = f"ctx.read_i64({ae})" if ae is not None else None
                else:
                    s_expr = None
                if s_expr is not None:
                    d_expr = st.get(dst, "0i64")
                    op_ch = {"add": "+", "sub": "-", "mul": "*", "div": "/"}[m[:3]]
                    if m.endswith("ss"):
                        st[dst] = f"((f32::from_bits(({d_expr}) as u32) {op_ch} f32::from_bits(({s_expr}) as u32)).to_bits() as i64)"
                    else:
                        st[dst] = f"((f64::from_bits(({d_expr}) as u64) {op_ch} f64::from_bits(({s_expr}) as u64)).to_bits() as i64)"
                    i += 1
                    continue
            if m in ("xorps", "xorpd", "andps", "andpd", "orps", "orpd") and dst.startswith("xmm"):
                slot_r = _parse_rsp_slot(src, rsp_off)
                rip_xsrc = _parse_rip_target(src, ins.address, ins.size)
                if src.startswith("xmm"):
                    s_expr = st.get(src, "0i64")
                elif slot_r is not None:
                    s_expr = st.get(f"_stk_{slot_r}", "0i64")
                elif rip_xsrc is not None:
                    globals_used.add(rip_xsrc)
                    s_expr = f"G_{rip_xsrc:X}.load(std::sync::atomic::Ordering::Relaxed)"
                elif with_ctx:
                    ae = _eval_lea(src, st)
                    s_expr = f"ctx.read_i64({ae})" if ae is not None else None
                else:
                    s_expr = None
                if s_expr is not None:
                    op_b = "^" if m.startswith("xor") else ("&" if m.startswith("and") else "|")
                    st[dst] = f"(({st.get(dst, '0i64')}) {op_b} ({s_expr}))"
                    i += 1
                    continue
            if m in ("cvtps2pd", "cvtss2sd", "cvtsd2ss") and dst.startswith("xmm") and src.startswith("xmm"):
                s_e = st.get(src, "0i64")
                if m in ("cvtps2pd", "cvtss2sd"):
                    st[dst] = f"((f32::from_bits(({s_e}) as u32) as f64).to_bits() as i64)"
                else:
                    st[dst] = f"((f64::from_bits(({s_e}) as u64) as f32).to_bits() as i64)"
                i += 1
                continue
            if m in ("ucomiss", "comiss", "ucomisd", "comisd") and dst.startswith("xmm"):
                slot_r = _parse_rsp_slot(src, rsp_off)
                rip_xsrc = _parse_rip_target(src, ins.address, ins.size)
                if src.startswith("xmm"):
                    s_expr = st.get(src, "0i64")
                elif slot_r is not None:
                    s_expr = st.get(f"_stk_{slot_r}", "0i64")
                elif rip_xsrc is not None:
                    globals_used.add(rip_xsrc)
                    s_expr = f"G_{rip_xsrc:X}.load(std::sync::atomic::Ordering::Relaxed)"
                elif with_ctx:
                    ae = _eval_lea(src, st)
                    s_expr = f"ctx.read_i64({ae})" if ae is not None else None
                else:
                    s_expr = None
                if s_expr is not None:
                    d_expr = st.get(dst, "0i64")
                    if m.endswith("ss"):
                        lf, rf = f"f32::from_bits(({d_expr}) as u32)", f"f32::from_bits(({s_expr}) as u32)"
                    else:
                        lf, rf = f"f64::from_bits(({d_expr}) as u64)", f"f64::from_bits(({s_expr}) as u64)"
                    cmp_st = (f"(if {lf}.is_nan() || {rf}.is_nan() {{ 3i64 }} else if {lf} < {rf} {{ 0i64 }} else if {lf} > {rf} {{ 2i64 }} else {{ 1i64 }})", "1i64", False)
                    i += 1
                    continue
            if m in ("xchg", "lock cmpxchg") and with_ctx:
                rip_x = _parse_rip_target(dst, ins.address, ins.size)
                s_val, s_bad = _parse_operand(src, st)
                if not s_bad and s_val is not None:
                    if rip_x is not None:
                        globals_used.add(rip_x)
                        if m == "xchg" and src in REG64_ALIASES:
                            stmts.append(f"let _old_x = G_{rip_x:X}.swap({s_val}, std::sync::atomic::Ordering::SeqCst);")
                            st[REG64_ALIASES[src]] = "_old_x"
                        else:
                            stmts.append(f"G_{rip_x:X}.store({s_val}, std::sync::atomic::Ordering::SeqCst);")
                        i += 1
                        continue
                    ae_x = _eval_lea(dst, st)
                    if ae_x is not None:
                        stmts.append(f"ctx.write_i64({ae_x}, {s_val});")
                        i += 1
                        continue
            rip_dst = _parse_rip_target(dst, ins.address, ins.size)
            if rip_dst is not None:
                if m == "mov":
                    val, bad = _parse_operand(src, st)
                    if bad or val is None:
                        return False, f"unsupported_rip_write:{ins.op_str}"
                    globals_used.add(rip_dst)
                    stmts.append(f"G_{rip_dst:X}.store({val}, std::sync::atomic::Ordering::Relaxed);")
                    i += 1
                    continue
                elif m in ("add", "sub", "or", "and", "xor"):
                    val, bad = _parse_operand(src, st)
                    if bad or val is None:
                        return False, f"unsupported_rip_write:{ins.op_str}"
                    globals_used.add(rip_dst)
                    g_ld = f"G_{rip_dst:X}.load(std::sync::atomic::Ordering::Relaxed)"
                    g_nw = (
                        f"({g_ld}).wrapping_add({val})" if m == "add"
                        else (f"({g_ld}).wrapping_sub({val})" if m == "sub" else f"(({g_ld}) { {'or':'|','and':'&','xor':'^'}[m] } ({val}))")
                    )
                    stmts.append(f"G_{rip_dst:X}.store({g_nw}, std::sync::atomic::Ordering::Relaxed);")
                    i += 1
                    continue
                elif m == "cmp":
                    val, bad = _parse_operand(src, st)
                    if bad or val is None:
                        return False, f"unsupported_rip_cmp:{ins.op_str}"
                    globals_used.add(rip_dst)
                    g_expr = f"G_{rip_dst:X}.load(std::sync::atomic::Ordering::Relaxed)"
                    if "dword" in dst:
                        cmp_st = (f"(({g_expr}) as i32)", f"(({val}) as i32)", False)
                    else:
                        cmp_st = (g_expr, val, False)
                    i += 1
                    continue
            if dst not in REG64_ALIASES:
                if with_ctx:
                    addr_expr = _eval_lea(dst, st)
                    val, bad = _parse_operand(src, st)
                    if addr_expr is not None and not bad and val is not None:
                        if m == "mov":
                            stmts.append(f"ctx.write_i64({addr_expr}, {val});")
                            i += 1
                            continue
                        if m in ("add", "sub", "or", "and", "xor"):
                            r_e = f"ctx.read_i64({addr_expr})"
                            n_e = (
                                f"({r_e}).wrapping_add({val})" if m == "add"
                                else (f"({r_e}).wrapping_sub({val})" if m == "sub" else f"(({r_e}) { {'or':'|','and':'&','xor':'^'}[m] } ({val}))")
                            )
                            stmts.append(f"ctx.write_i64({addr_expr}, {n_e});")
                            i += 1
                            continue
                        if m in ("xadd", "lock xadd") and src in REG64_ALIASES:
                            s_base = REG64_ALIASES[src]
                            stmts.append(f"let __xadd_old_{i} = ctx.read_i64({addr_expr});")
                            stmts.append(f"ctx.write_i64({addr_expr}, __xadd_old_{i}.wrapping_add({val}));")
                            st[s_base] = f"(((__xadd_old_{i}) as u32) as i64)" if src in REG32_SET else f"__xadd_old_{i}"
                            i += 1
                            continue
                        if m == "cmp":
                            cmp_st = (f"ctx.read_i64({addr_expr})", val, False)
                            i += 1
                            continue
                        if m == "test":
                            cmp_st = (f"ctx.read_i64({addr_expr})", val, True)
                            i += 1
                            continue
                return False, f"mem_write:{m} {ins.op_str}"
            d_base = REG64_ALIASES[dst]
            is32 = dst in REG32_SET

            def write_reg(val_expr: str) -> None:
                if is32:
                    st[d_base] = f"((({val_expr}) as u32) as i64)"
                else:
                    st[d_base] = f"({val_expr})"

            if m in ("mov", "movabs"):
                slot_r = _parse_rsp_slot(src, rsp_off)
                rip_src = _parse_rip_target(src, ins.address, ins.size)
                if slot_r is not None and f"_stk_{slot_r}" in st:
                    write_reg(st[f"_stk_{slot_r}"])
                elif with_ctx and slot_r is not None and 40 <= slot_r <= 96 and (slot_r - 40) % 8 == 0:
                    write_reg(f"ctx.get_stack_arg({(slot_r - 40) // 8})")
                elif rip_src is not None:
                    globals_used.add(rip_src)
                    write_reg(f"G_{rip_src:X}.load(std::sync::atomic::Ordering::Relaxed)")
                else:
                    gs_m = re.search(r"gs:\[(0x[0-9a-fA-F]+|\d+)\]", src)
                    if gs_m and with_ctx:
                        write_reg(f"ctx.read_gs({int(gs_m.group(1), 0)}i64)")
                        i += 1
                        continue
                    val, bad = _parse_operand(src, st)
                    if bad or val is None:
                        if with_ctx:
                            addr_expr = _eval_lea(src, st)
                            if addr_expr is not None:
                                write_reg(f"ctx.read_i64({addr_expr})")
                                i += 1
                                continue
                        return False, f"unsupported_src:{m} {ins.op_str}"
                    write_reg(val)
            elif m == "movsxd":
                val, bad = _parse_operand(src, st)
                if (bad or val is None) and with_ctx:
                    ae = _eval_lea(src, st)
                    if ae is not None:
                        val, bad = f"ctx.read_i64({ae})", False
                if bad or val is None:
                    return False, f"unsupported_src:{m} {ins.op_str}"
                st[d_base] = f"((({val}) as i32) as i64)"
            elif m == "movzx":
                val, bad = _parse_operand(src, st)
                if (bad or val is None) and with_ctx:
                    ae = _eval_lea(src, st)
                    if ae is not None:
                        val, bad = f"ctx.read_i64({ae})", False
                if bad or val is None:
                    return False, f"unsupported_src:{m} {ins.op_str}"
                if "byte ptr" in src or src in ("al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"):
                    write_reg(f"(({val} as u8) as i64)")
                elif "word ptr" in src or src in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"):
                    write_reg(f"(({val} as u16) as i64)")
                else:
                    write_reg(f"(({val} as u32) as i64)")
            elif m == "lea":
                rip_src = _parse_rip_target(src, ins.address, ins.size)
                if rip_src is not None:
                    write_reg(f"0x{rip_src:X}i64")
                else:
                    lea_expr = _eval_lea(src, st)
                    if lea_expr is None:
                        return False, f"unsupported_lea:{ins.op_str}"
                    write_reg(lea_expr)
            elif m == "xor":
                if dst == src:
                    write_reg("0i64")
                else:
                    v1, b1 = _parse_operand(dst, st)
                    v2, b2 = _parse_operand(src, st)
                    if b1 or b2 or v1 is None or v2 is None:
                        return False, f"unsupported_xor:{ins.op_str}"
                    write_reg(f"(({v1}) ^ ({v2}))")
                    cmp_st = (st[d_base], st[d_base], True)
            elif m == "add":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_add:{ins.op_str}"
                write_reg(f"({v1}).wrapping_add({v2})")
                cmp_st = (st[d_base], "0i64", False)
            elif m == "sub":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_sub:{ins.op_str}"
                if dst in REG32_SET:
                    cmp_st = (f"(({v1}) as i32)", f"(({v2}) as i32)", False)
                else:
                    cmp_st = (v1, v2, False)
                write_reg(f"({v1}).wrapping_sub({v2})")
            elif m == "imul":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_imul:{ins.op_str}"
                if is32:
                    write_reg(f"((({v1}) as i32).wrapping_mul(({v2}) as i32))")
                else:
                    write_reg(f"({v1}).wrapping_mul({v2})")
            elif m == "and":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_and:{ins.op_str}"
                write_reg(f"(({v1}) & ({v2}))")
                cmp_st = (st[d_base], st[d_base], True)
            elif m == "or":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_or:{ins.op_str}"
                write_reg(f"(({v1}) | ({v2}))")
                cmp_st = (st[d_base], st[d_base], True)
            elif m == "shl":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_shl:{ins.op_str}"
                mask = 31 if is32 else 63
                write_reg(f"({v1}).wrapping_shl((({v2}) as u32) & {mask})")
            elif m == "shr":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_shr:{ins.op_str}"
                if is32:
                    write_reg(f"((({v1}) as u32).wrapping_shr((({v2}) as u32) & 31))")
                else:
                    write_reg(f"((({v1}) as u64).wrapping_shr((({v2}) as u32) & 63)) as i64")
            elif m == "sar":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_sar:{ins.op_str}"
                if is32:
                    write_reg(f"((({v1}) as i32).wrapping_shr((({v2}) as u32) & 31))")
                else:
                    write_reg(f"({v1}).wrapping_shr((({v2}) as u32) & 63)")
            elif m == "cmp":
                v1, b1 = _parse_operand(dst, st)
                rip_src = _parse_rip_target(src, ins.address, ins.size)
                if not b1 and v1 is not None and rip_src is not None:
                    globals_used.add(rip_src)
                    g_expr = f"G_{rip_src:X}.load(std::sync::atomic::Ordering::Relaxed)"
                    if dst in REG32_SET:
                        cmp_st = (f"(({v1}) as i32)", f"(({g_expr}) as i32)", False)
                    else:
                        cmp_st = (v1, g_expr, False)
                    i += 1
                    continue
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_cmp:{ins.op_str}"
                if dst in REG32_SET:
                    cmp_st = (f"(({v1}) as i32)", f"(({v2}) as i32)", False)
                else:
                    cmp_st = (v1, v2, False)
            elif m == "test":
                v1, b1 = _parse_operand(dst, st)
                v2, b2 = _parse_operand(src, st)
                if b1 or b2 or v1 is None or v2 is None:
                    return False, f"unsupported_test:{ins.op_str}"
                cmp_st = (v1, v2, True)
            elif m.startswith("cmov"):
                cc = m[4:]
                cond = _cond_expr(cc, cmp_st)
                val, bad = _parse_operand(src, st)
                if cond is None or bad or val is None:
                    return False, f"unsupported_cmov:{ins.op_str}"
                cur = st.get(d_base, "0i64")
                write_reg(f"(if {cond} {{ {val} }} else {{ {cur} }})")
            elif m in ("movsx", "movsxd") and dst in REG64_ALIASES:
                val, bad = _parse_operand(src, st)
                if (bad or val is None) and with_ctx:
                    ae = _eval_lea(src, st)
                    if ae is not None:
                        val, bad = f"ctx.read_i64({ae})", False
                if bad or val is None:
                    return False, f"unsupported_src:{m} {ins.op_str}"
                d_base = REG64_ALIASES[dst]
                if src in ("al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b") or "byte ptr" in src:
                    sv = f"(({val} as i8) as i64)"
                elif src in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w") or "word ptr" in src:
                    sv = f"(({val} as i16) as i64)"
                else:
                    sv = f"(({val} as i32) as i64)"
                st[d_base] = f"(((({sv}) as i32) as u32) as i64)" if dst in REG32_SET else sv
            elif m in ("bsr", "bsf") and dst in REG64_ALIASES:
                val, bad = _parse_operand(src, st)
                if bad or val is None:
                    return False, f"unsupported_src:{m} {ins.op_str}"
                d_base = REG64_ALIASES[dst]
                if m == "bsr":
                    st[d_base] = f"(if ({val}) != 0 {{ 63i64 - (({val} as u64).leading_zeros() as i64) }} else {{ 0i64 }})"
                else:
                    st[d_base] = f"(if ({val}) != 0 {{ ({val} as u64).trailing_zeros() as i64 }} else {{ 0i64 }})"
            elif m == "sbb" and dst in REG64_ALIASES:
                val, bad = _parse_operand(src, st)
                if bad or val is None:
                    return False, f"unsupported_src:{m} {ins.op_str}"
                d_base = REG64_ALIASES[dst]
                cf_e = "0i64"
                if cmp_st is not None:
                    c_b = _cond_expr("b", cmp_st)
                    if c_b:
                        cf_e = f"(if {c_b} {{ 1i64 }} else {{ 0i64 }})"
                res_s = f"(({st.get(d_base, '0i64')}).wrapping_sub({val}).wrapping_sub({cf_e}))"
                st[d_base] = f"((({res_s}) as u32) as i64)" if dst in REG32_SET else res_s
            else:
                return False, f"unsupported_op2:{m}"
        elif len(ops) == 3 and m == "imul" and ops[0] in REG64_ALIASES:
            d_base = REG64_ALIASES[ops[0]]
            v1, b1 = _parse_operand(ops[1], st)
            if (b1 or v1 is None) and with_ctx:
                ae = _eval_lea(ops[1], st)
                if ae is not None:
                    v1, b1 = f"ctx.read_i64({ae})", False
            v2, b2 = _parse_operand(ops[2], st)
            if b1 or b2 or v1 is None or v2 is None:
                return False, f"unsupported_imul3:{ins.op_str}"
            if ops[0] in REG32_SET:
                st[d_base] = f"((({v1} as i32).wrapping_mul({v2} as i32)) as u32 as i64)"
            else:
                st[d_base] = f"({v1}).wrapping_mul({v2})"
        elif len(ops) == 1:
            op0 = ops[0]
            rsp_off = int(st.get("_rsp_off", "0"))
            if m == "push" and op0 in REG64_ALIASES:
                rsp_off -= 8
                st["_rsp_off"] = str(rsp_off)
                st[f"_stk_{rsp_off}"] = st.get(REG64_ALIASES[op0], "0i64")
            elif m == "pop" and op0 in REG64_ALIASES:
                st[REG64_ALIASES[op0]] = st.get(f"_stk_{rsp_off}", "0i64")
                st["_rsp_off"] = str(rsp_off + 8)
            elif m.startswith("set") and op0 in REG64_ALIASES:
                cond = _cond_expr(m[3:], cmp_st)
                if cond is None:
                    return False, f"unsupported_setcc:{m}"
                d_base = REG64_ALIASES[op0]
                old = st.get(d_base, "0i64")
                st[d_base] = f"(({old} & !0xFFi64) | (if {cond} {{ 1i64 }} else {{ 0i64 }}))"
            elif m.startswith("set") and _parse_rsp_slot(op0, rsp_off) is not None:
                cond = _cond_expr(m[3:], cmp_st)
                if cond is None:
                    return False, f"unsupported_setcc:{m}"
                slot_s = _parse_rsp_slot(op0, rsp_off)
                st[f"_stk_{slot_s}"] = f"(if {cond} {{ 1i64 }} else {{ 0i64 }})"
            elif with_ctx and m.startswith("set") and (_parse_rip_target(op0, ins.address, ins.size) is not None or _eval_lea(op0, st) is not None):
                cond = _cond_expr(m[3:], cmp_st)
                if cond is None:
                    return False, f"unsupported_setcc:{m}"
                rip_s = _parse_rip_target(op0, ins.address, ins.size)
                val_s = f"(if {cond} {{ 1i64 }} else {{ 0i64 }})"
                if rip_s is not None:
                    globals_used.add(rip_s)
                    stmts.append(f"G_{rip_s:X}.store({val_s}, std::sync::atomic::Ordering::Relaxed);")
                else:
                    ae = _eval_lea(op0, st)
                    stmts.append(f"ctx.write_i64({ae}, {val_s});")
            elif m in ("neg", "not", "inc", "dec", "idiv", "div") and op0 in REG64_ALIASES:
                d_base = REG64_ALIASES[op0]
                is32 = op0 in REG32_SET
                v, _ = _parse_operand(op0, st)
                if m in ("idiv", "div"):
                    num_e = st.get("rax", "0i64")
                    st["rax"] = f"(if ({v}) != 0 {{ ({num_e}).wrapping_div({v}) }} else {{ 0i64 }})"
                    st["rdx"] = f"(if ({v}) != 0 {{ ({num_e}).wrapping_rem({v}) }} else {{ 0i64 }})"
                    i += 1
                    continue
                if m == "neg":
                    nv = f"({v}).wrapping_neg()"
                elif m == "not":
                    nv = f"!({v})"
                elif m == "inc":
                    nv = f"({v}).wrapping_add(1)"
                else:
                    nv = f"({v}).wrapping_sub(1)"
                st[d_base] = f"((({nv}) as u32) as i64)" if is32 else nv
                if m in ("inc", "dec", "neg"):
                    cmp_st = (st[d_base], "0i64", False)
            elif m in ("mul", "imul") and op0 in REG64_ALIASES:
                v, _ = _parse_operand(op0, st)
                num_e = st.get("rax", "0i64")
                if op0 in REG32_SET:
                    st["rax"] = f"((((({num_e} as u32 as u64).wrapping_mul({v} as u32 as u64)) as u32) as i64))"
                    st["rdx"] = f"((((({num_e} as u32 as u64).wrapping_mul({v} as u32 as u64)) >> 32) as u32) as i64)"
                else:
                    st["rax"] = f"((({num_e} as u64 as u128).wrapping_mul({v} as u64 as u128)) as u64 as i64)"
                    st["rdx"] = f"(((({num_e} as u64 as u128).wrapping_mul({v} as u64 as u128)) >> 64) as u64 as i64)"
            elif with_ctx and m in ("mul", "imul") and _eval_lea(op0, st) is not None:
                ae = _eval_lea(op0, st)
                v = f"(ctx.read_i64({ae}) as u32 as u64)" if "dword" in op0 else f"(ctx.read_i64({ae}) as u64)"
                num_e = st.get("rax", "0i64")
                st["rax"] = f"((({num_e} as u64 as u128).wrapping_mul({v} as u128)) as u64 as i64)"
                st["rdx"] = f"(((({num_e} as u64 as u128).wrapping_mul({v} as u128)) >> 64) as u64 as i64)"
            elif with_ctx and m in ("idiv", "div") and _eval_lea(op0, st) is not None:
                ae = _eval_lea(op0, st)
                v = f"(ctx.read_i64({ae}) as i32 as i64)" if "dword" in op0 else f"ctx.read_i64({ae})"
                num_e = st.get("rax", "0i64")
                st["rax"] = f"(if ({v}) != 0 {{ ({num_e}).wrapping_div({v}) }} else {{ 0i64 }})"
                st["rdx"] = f"(if ({v}) != 0 {{ ({num_e}).wrapping_rem({v}) }} else {{ 0i64 }})"
            elif with_ctx and m == "call":
                stmts.append(
                    f"ctx.set_ext_args(&[{st.get(f'_stk_{rsp_off + 32}', '0i64')}, {st.get(f'_stk_{rsp_off + 40}', '0i64')}], &[0.0; 4]);"
                )
                a0_e = st.get("rcx", "0i64")
                a1_e = st.get("rdx", "0i64")
                a2_e = st.get("r8", "0i64")
                a3_e = st.get("r9", "0i64")
                if re.fullmatch(r"0x[0-9a-fA-F]+", op0):
                    st["rax"] = f"ctx.vcall({op0}i64, 0, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                elif op0 in REG64_ALIASES:
                    st["rax"] = f"ctx.vcall({st.get(REG64_ALIASES[op0], '0i64')}, 0, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                else:
                    rip_c = _parse_rip_target(op0, ins.address, ins.size)
                    if rip_c is not None:
                        st["rax"] = f"ctx.vcall(0x{rip_c:X}i64, 0, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
                    else:
                        addr_e = _eval_lea(op0, st)
                        if addr_e is None:
                            return False, f"unsupported_call:{ins.op_str}"
                        st["rax"] = f"ctx.vcall({addr_e}, 1, {a0_e}, {a1_e}, {a2_e}, {a3_e})"
            else:
                return False, f"unsupported_op1:{m} {ins.op_str}"
        elif m in ("rep stosb", "rep stosw", "rep stosd", "rep stosq") and with_ctx:
            step = {"rep stosb": 1, "rep stosw": 2, "rep stosd": 4, "rep stosq": 8}[m]
            stmts.append(f"let __rcx_n = rcx.max(0).min(4096); for __ri in 0..__rcx_n {{ ctx.write_i64(rdi.wrapping_add(__ri * {step}), rax); }} rdi = rdi.wrapping_add(__rcx_n * {step}); rcx = 0i64;")
            stmts.append(f"pc = {hex(next_va)};")
        elif len(ops) == 3 and m in ("shufps", "shufpd") and ops[0].startswith("xmm") and ops[1].startswith("xmm"):
            d_x, s_x = ops[0], ops[1]
            imm = int(ops[2], 0) & 0xFF if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", ops[2]) else 0
            a_e = st.get(d_x, "0i64")
            b_e = st.get(s_x, "0i64")
            if m == "shufps":
                st[d_x] = f"(((((({a_e}) as u64) >> (({imm & 1}) * 32)) & 0xFFFFFFFF) | (((((({b_e}) as u64) >> (((({imm} >> 4) & 1)) * 32)) & 0xFFFFFFFF)) << 32)) as i64)"
            else:
                st[d_x] = a_e if (imm & 1) == 0 else b_e
        elif len(ops) == 0 and m in ("cdqe", "cwde", "cbw", "cdq", "cqo", "nop"):
            if m == "cdqe":
                st["rax"] = f"(({st.get('rax', '0i64')} as i32) as i64)"
            elif m == "cwde":
                st["rax"] = f"(((({st.get('rax', '0i64')} as i16) as i32) as u32) as i64)"
            elif m == "cbw":
                st["rax"] = f"(({st.get('rax', '0i64')} as i8) as i64)"
            elif m in ("cdq", "cqo"):
                st["rdx"] = f"(if ({st.get('rax', '0i64')}) < 0 {{ -1i64 }} else {{ 0i64 }})"
        else:
            return False, f"unsupported_arity:{m}"

        i += 1
    return False, "max_steps_exceeded"


def extract_pdata_functions(pe_path: Path, max_funcs: int = 50, with_ctx: bool = True) -> dict:
    """Discover and lift non-exported internal x64 functions from PE32+ .pdata (RUNTIME_FUNCTION)."""
    import struct
    pe = pefile.PE(str(pe_path), fast_load=True)
    directories = [pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
    if with_ctx:
        directories.append(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"])
    pe.parse_data_directories(directories=directories)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    exc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]  # IMAGE_DIRECTORY_ENTRY_EXCEPTION
    if exc_dir.VirtualAddress == 0 or exc_dir.Size < 12:
        pe.close()
        return {"pe": str(pe_path), "pdata_total": 0, "lifted_internal": 0, "functions": []}
    raw_data = pe.__data__
    image_base = pe.OPTIONAL_HEADER.ImageBase
    exc_off = pe.get_offset_from_rva(exc_dir.VirtualAddress)
    total_entries = exc_dir.Size // 12
    globals_used: set[int] = set()
    lifted = []
    for k in range(min(total_entries, max_funcs)):
        begin_rva, end_rva, _ = struct.unpack_from("<III", raw_data, exc_off + k * 12)
        if begin_rva == 0 or end_rva <= begin_rva:
            continue
        try:
            foff = pe.get_offset_from_rva(begin_rva)
        except Exception:
            continue
        fn_size = min(4096, end_rva - begin_rva)
        code = raw_data[foff:foff + fn_size]
        insns = list(md.disasm(code, image_base + begin_rva))
        addr_to_idx = {ins.address: m_i for m_i, ins in enumerate(insns)}
        init_state = {"rcx": "a0", "rdx": "a1", "r8": "a2", "r9": "a3"}
        if with_ctx:
            init_state["_with_ctx"] = "1"
        ok, rs_or_reason = _run_block(insns, 0, init_state, None, addr_to_idx, 0, globals_used, with_ctx)
        if not ok:
            ok_l, l_body = lift_imperative_cfg(insns, globals_used=globals_used, with_ctx=with_ctx)
            if ok_l:
                ok, rs_or_reason = True, l_body
        sname = f"sub_{begin_rva:X}"
        if ok and rs_or_reason is not None:
            lifted.append({"name": sname, "rva": hex(begin_rva), "size": end_rva - begin_rva, "rust_code": rs_or_reason})
    pe.close()
    return {"pe": str(pe_path), "pdata_total": total_entries, "scanned": min(total_entries, max_funcs), "lifted_internal": len(lifted), "globals": sorted(globals_used), "functions": lifted}


def lift_pdata_sharded_crate(pe_path: Path, out_dir: Path, max_funcs: int = 2000, shard_size: int = 250, ctx_rlib_path: Path | None = None) -> dict:
    """Stream-lift internal .pdata RUNTIME_FUNCTIONs of a large PE into sharded Rust sub-crates and compile to .rlib."""
    import struct
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx_rs = out_dir / "native_mem_ctx.rs"
    if ctx_rlib_path is not None and ctx_rlib_path.is_file() and ctx_rlib_path.stat().st_size > 0:
        ctx_rlib = ctx_rlib_path
    else:
        ctx_rlib = out_dir / "libnative_mem_ctx.rlib"
        if not ctx_rlib.is_file() or ctx_rlib.stat().st_size == 0:
            ctx_rs.write_text("#![allow(dead_code)]\n\n" + FLAT_MEM_CTX_RS + "\n", encoding="utf-8")
            subprocess.run(["rustc", "-C", "debuginfo=0", "--crate-type", "lib", "--crate-name", "native_mem_ctx", str(ctx_rs), "-o", str(ctx_rlib)], check=True, capture_output=True, text=True)

    pe = pefile.PE(str(pe_path), fast_load=False)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    exc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    if exc_dir.VirtualAddress == 0 or exc_dir.Size < 12:
        pe.close()
        return {"pe": str(pe_path), "pdata_total": 0, "scanned": 0, "lifted_internal": 0, "shards_total": 0, "shards_compiled": 0, "all_shards_compiled": True}

    raw_data = pe.__data__
    image_base = pe.OPTIONAL_HEADER.ImageBase
    exc_off = pe.get_offset_from_rva(exc_dir.VirtualAddress)
    total_entries = exc_dir.Size // 12
    scan_n = min(total_entries, max_funcs)

    shards_total = 0
    shards_compiled = 0
    lifted_total = 0
    chunk_funcs: list[dict] = []
    shard_globals: set[int] = set()
    compiled_shards: list[tuple[str, Path, list[tuple[int, str]]]] = []

    def _flush_shard() -> None:
        nonlocal shards_total, shards_compiled
        if not chunk_funcs:
            return
        sname = f"{sanitize_ident(pe_path.stem.lower())}_p{shards_total}"
        shards_total += 1
        s_rs = out_dir / f"{sname}.rs"
        s_rlib = out_dir / f"lib{sname}.rlib"
        if s_rlib.is_file() and s_rlib.stat().st_size > 0:
            shards_compiled += 1
            compiled_shards.append((sname, s_rlib, [(fn["rva"], fn["name"]) for fn in chunk_funcs]))
            chunk_funcs.clear()
            shard_globals.clear()
            return
        g_decls = "\n".join(f"pub static G_{g:X}: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);" for g in sorted(shard_globals))
        body = [
            "#![allow(dead_code, non_snake_case, unused_variables, unused_parens, unused_mut, unused_assignments)]",
            "extern crate native_mem_ctx;",
            "use native_mem_ctx::{FlatMemCtx, NativeMemCtx};",
            g_decls,
        ]
        for fn in chunk_funcs:
            body.append(f"pub fn {fn['name']}(ctx: &FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{ {fn['rust_code']} }}")
        s_rs.write_text("\n".join(body) + "\n", encoding="utf-8")
        cp = subprocess.run(["rustc", "-C", "debuginfo=0", "--crate-type", "lib", "--crate-name", sname, "--extern", f"native_mem_ctx={ctx_rlib}", str(s_rs), "-o", str(s_rlib)], capture_output=True, text=True)
        if cp.returncode == 0 and s_rlib.is_file():
            shards_compiled += 1
            compiled_shards.append((sname, s_rlib, [(fn["rva"], fn["name"]) for fn in chunk_funcs]))
        chunk_funcs.clear()
        shard_globals.clear()

    for k in range(scan_n):
        begin_rva, end_rva, _ = struct.unpack_from("<III", raw_data, exc_off + k * 12)
        if begin_rva == 0 or end_rva <= begin_rva:
            continue
        try:
            foff = pe.get_offset_from_rva(begin_rva)
        except Exception:
            continue
        code = raw_data[foff:foff + min(4096, end_rva - begin_rva)]
        insns = list(md.disasm(code, image_base + begin_rva))
        addr_to_idx = {ins.address: m_i for m_i, ins in enumerate(insns)}
        init_state = {"rcx": "a0", "rdx": "a1", "r8": "a2", "r9": "a3", "_with_ctx": "1"}
        ok, rs_or_reason = _run_block(insns, 0, init_state, None, addr_to_idx, 0, shard_globals, True)
        if not ok:
            ok_l, l_body = lift_imperative_cfg(insns, globals_used=shard_globals, with_ctx=True)
            if ok_l:
                ok, rs_or_reason = True, l_body
        if ok and rs_or_reason is not None:
            lifted_total += 1
            chunk_funcs.append({"name": f"sub_{begin_rva:X}", "rva": begin_rva, "rust_code": rs_or_reason})
            if len(chunk_funcs) >= shard_size:
                _flush_shard()
    _flush_shard()
    pe.close()

    root_crate_name = f"{sanitize_ident(pe_path.stem.lower())}_pdata_root"
    root_rs = out_dir / f"{root_crate_name}.rs"
    root_rlib = out_dir / f"lib{root_crate_name}.rlib"
    root_compiled = False
    if compiled_shards:
        extern_lines = "\n".join(f"extern crate {sname};" for sname, _, _ in compiled_shards)
        entries = sorted((rva, f"{sname}::{fn_name}") for sname, _, items in compiled_shards for rva, fn_name in items)
        table_lines = ",\n".join(f"    (0x{rva:X}, {qual} as PdataFn)" for rva, qual in entries)
        root_code = (
            "#![allow(dead_code, non_snake_case, unused_variables)]\n"
            "extern crate native_mem_ctx;\n"
            f"{extern_lines}\n"
            "use native_mem_ctx::FlatMemCtx;\n\n"
            "pub type PdataFn = fn(&FlatMemCtx, i64, i64, i64, i64) -> i64;\n\n"
            "pub static PDATA_RVA_TABLE: &[(u64, PdataFn)] = &[\n"
            f"{table_lines}\n"
            "];\n\n"
            "pub fn dispatch_pdata_rva(ctx: &FlatMemCtx, rva: u64, a0: i64, a1: i64, a2: i64, a3: i64) -> Option<i64> {\n"
            "    let idx = PDATA_RVA_TABLE.binary_search_by_key(&rva, |e| e.0).ok()?;\n"
            "    Some((PDATA_RVA_TABLE[idx].1)(ctx, a0, a1, a2, a3))\n"
            "}\n\n"
            "pub fn pdata_lifted_count() -> usize {\n"
            "    PDATA_RVA_TABLE.len()\n"
            "}\n"
        )
        root_rs.write_text(root_code, encoding="utf-8")
        cmd = [
            "rustc", "-C", "debuginfo=0", "--crate-type", "lib", "--crate-name", root_crate_name,
            "--extern", f"native_mem_ctx={ctx_rlib}",
        ]
        for sname, s_rlib, _ in compiled_shards:
            cmd.extend(["--extern", f"{sname}={s_rlib}"])
        cmd.extend([str(root_rs), "-o", str(root_rlib)])
        cp_root = subprocess.run(cmd, capture_output=True, text=True)
        root_compiled = (cp_root.returncode == 0 and root_rlib.is_file())

    return {
        "pe": str(pe_path),
        "pdata_total": total_entries,
        "scanned": scan_n,
        "lifted_internal": lifted_total,
        "shards_total": shards_total,
        "shards_compiled": shards_compiled,
        "all_shards_compiled": (shards_compiled == shards_total),
        "root_crate_compiled": root_compiled,
        "root_rlib": str(root_rlib) if root_compiled else None,
    }


def lift_pe_exports(pe_path: Path, max_exports: int = 100, with_ctx: bool = False, progress_callback: Callable[[int, int, str], None] | None = None) -> dict:
    pe = pefile.PE(str(pe_path), fast_load=False)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False

    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        pe.close()
        return {"pe": str(pe_path), "exports": [], "lifted_count": 0, "queued_count": 0}

    image_base = pe.OPTIONAL_HEADER.ImageBase
    raw_data = pe.__data__
    results = []
    lifted_count = 0
    queued_count = 0
    globals_used: set[int] = set()

    iat_pairs = []
    if with_ctx and hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_n = entry.dll.decode("ascii", errors="replace")
            for imp in entry.imports:
                if imp.address:
                    fn_n = imp.name.decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                    iat_pairs.append((imp.address, f"{dll_n}!{fn_n}"))

    selected_exports = pe.DIRECTORY_ENTRY_EXPORT.symbols[:max_exports]
    for idx, exp in enumerate(selected_exports):
        if progress_callback and (idx % 100 == 0 or idx + 1 == len(selected_exports)):
            progress_callback(idx + 1, len(selected_exports), exp.name.decode("ascii", errors="replace") if exp.name else f"ord_{exp.ordinal}")
        raw_name = exp.name.decode("ascii", errors="replace") if exp.name else f"ord_{exp.ordinal}"
        if exp.forwarder:
            results.append({
                "name": raw_name,
                "safe_name": sanitize_ident(raw_name),
                "status": "pe_export_forwarder",
                "forwarder": exp.forwarder.decode("ascii", errors="replace"),
                "rust_code": None,
            })
            continue
        rva = exp.address
        sec = pe.get_section_by_rva(rva)
        if sec is not None and not (sec.Characteristics & 0x20000000):
            offset = pe.get_offset_from_rva(rva)
            vslots = []
            for k in range(8):
                if offset + (k + 1) * 8 <= len(raw_data):
                    vslots.append(hex(int.from_bytes(raw_data[offset + k * 8:offset + (k + 1) * 8], "little")))
            results.append({
                "name": raw_name,
                "safe_name": sanitize_ident(raw_name),
                "rva": hex(rva),
                "status": "pe_export_data",
                "vtable_slots": vslots if raw_name.startswith("??_7") else [],
                "rust_code": None,
            })
            continue
        offset = pe.get_offset_from_rva(rva)
        chunk = raw_data[offset:offset + 4096]
        insns = list(md.disasm(chunk, image_base + rva))
        addr_to_idx = {ins.address: k for k, ins in enumerate(insns)}
        init_state = {"rcx": "a0", "rdx": "a1", "r8": "a2", "r9": "a3"}
        if with_ctx:
            init_state["_with_ctx"] = "1"
        ok, expr_or_reason = _run_block(insns, 0, init_state, None, addr_to_idx, 0, globals_used, with_ctx)
        if not ok:
            ok_loop, loop_body = lift_imperative_cfg(insns, globals_used=globals_used, with_ctx=with_ctx)
            if ok_loop:
                ok, expr_or_reason = True, loop_body
        sname = sanitize_ident(raw_name)
        if ok and expr_or_reason is not None:
            lifted_count += 1
            doc_hdr = f"/// Lifted from `{pe_path.name}!{raw_name}` (RVA `{hex(rva)}`, {len(insns)} x86-64 insns).\n"
            if with_ctx:
                rust_fn = (
                    doc_hdr
                    + f"pub fn {sname}<C: NativeMemCtx>(ctx: &C, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{\n"
                    f"    {expr_or_reason}\n}}"
                )
            else:
                rust_fn = (
                    doc_hdr
                    + f'#[no_mangle]\npub extern "C" fn {sname}(a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{\n'
                    f"    {expr_or_reason}\n}}"
                )
            results.append({
                "name": raw_name,
                "safe_name": sname,
                "rva": hex(rva),
                "insn_count": len(insns),
                "status": "cfg_lifted_rust",
                "rust_code": rust_fn,
            })
        else:
            queued_count += 1
            disasm_preview = [f"{hex(x.address)}: {x.mnemonic} {x.op_str}".strip() for x in insns[:12]]
            results.append({
                "name": raw_name,
                "safe_name": sname,
                "rva": hex(rva),
                "insn_count": len(insns),
                "status": "needs_rea_decompile",
                "reason": expr_or_reason,
                "disasm_preview": disasm_preview,
                "rust_code": None,
            })

    globals_init: list[tuple[int, int]] = []
    globals_decls = []
    for va in sorted(globals_used):
        uval = 0
        try:
            g_rva = va - image_base
            if 0 <= g_rva < pe.OPTIONAL_HEADER.SizeOfImage:
                g_off = pe.get_offset_from_rva(g_rva)
                if g_off is not None and 0 <= g_off and g_off + 8 <= len(raw_data):
                    uval = int.from_bytes(raw_data[g_off:g_off + 8], "little", signed=False)
        except Exception:
            uval = 0
        globals_init.append((va, uval))
        lit = f"({uval}u64 as i64)" if uval > 0x7FFFFFFFFFFFFFFF else f"{uval}i64"
        globals_decls.append(f"static G_{va:X}: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new({lit});")

    pe.close()
    iat_decl = []
    if with_ctx:
        rows = "\n".join(f'    (0x{va:X}i64, "{sym.replace(chr(34), "")}"),' for va, sym in iat_pairs[:300])
        iat_decl.append(f"pub const IAT_SYMBOLS: &[(i64, &str)] = &[\n{rows}\n];")
    return {
        "pe": str(pe_path),
        "image_base": hex(image_base),
        "iat_pairs": iat_pairs,
        "globals_init": globals_init,
        "total": len(results),
        "lifted_count": lifted_count,
        "queued_count": queued_count,
        "globals_decls": globals_decls,
        "iat_decls": iat_decl,
        "exports": results,
    }


def transpile_pe_to_cdylib(pe_path: Path, out_dir: Path, max_exports: int = 100) -> dict:
    """Transpile a Windows PE32+ binary into a standalone Rust crate + compiled cdylib DLL
    with automatic IAT dynamic binding, export vtable registration, and C ABI entrypoints."""
    out_dir.mkdir(parents=True, exist_ok=True)
    src_dir = out_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    res = lift_pe_exports(pe_path, max_exports=max_exports, with_ctx=True)
    ib = int(res.get("image_base", "0x180000000"), 16)
    lifted = [e for e in res["exports"] if e.get("status") == "cfg_lifted_rust" and e.get("rust_code")]

    seen_names: set[str] = set()
    unique_lifted = []
    for e in lifted:
        sn = e["safe_name"]
        if sn in seen_names:
            continue
        seen_names.add(sn)
        unique_lifted.append(e)

    iat_entries = ",\n    ".join(
        f'({hex(va)}i64, "{sym.replace(chr(34), "")}")'
        for va, sym in res.get("iat_pairs", [])[:512]
    )
    reg_lines = []
    for va, uval in res.get("globals_init", [])[:1024]:
        lit = f"({uval}u64 as i64)" if uval > 0x7FFFFFFFFFFFFFFF else f"{uval}i64"
        reg_lines.append(f"    ctx.write_i64({hex(va)}i64, {lit});")
    shim_fns = []
    abi_fns = []
    for e in unique_lifted:
        sn = e["safe_name"]
        va = ib + int(e["rva"], 16)
        shim_fns.append(
            f"fn _shim_{sn}(ctx: &FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{ {sn}(ctx, a0, a1, a2, a3) }}"
        )
        reg_lines.append(f"    ctx.register_vfn({hex(va)}i64, _shim_{sn});")
        abi_fns.append(
            f'#[no_mangle]\npub extern "C" fn {sn}_abi(a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{\n'
            f"    RT_CTX.with(|c| {sn}(c, a0, a1, a2, a3))\n}}"
        )

    lib_rs = src_dir / "lib.rs"
    lib_rs.write_text(
        "#![allow(unused_variables, unused_parens, dead_code, non_snake_case, unused_mut, unused_assignments)]\n\n"
        + FLAT_MEM_CTX_RS + "\n\n"
        + "\n".join(res.get("globals_decls", [])) + "\n\n"
        + f"const PE_IAT: &[(i64, &str)] = &[\n    {iat_entries}\n];\n\n"
        + "\n\n".join(e["rust_code"] for e in unique_lifted) + "\n\n"
        + "\n".join(shim_fns) + "\n\n"
        + "pub fn init_pe_runtime(ctx: &mut FlatMemCtx) {\n"
        + "    ctx.bind_iat_symbols(PE_IAT);\n"
        + "    #[cfg(windows)]\n    ctx.bind_iat_dynamic(PE_IAT);\n"
        + "\n".join(reg_lines) + "\n}\n\n"
        + "thread_local! {\n    static RT_CTX: FlatMemCtx = {\n        let mut c = FlatMemCtx::new();\n        init_pe_runtime(&mut c);\n        c\n    };\n}\n\n"
        + "\n\n".join(abi_fns) + "\n",
        encoding="utf-8",
    )

    stem = sanitize_ident(pe_path.stem)
    (out_dir / "Cargo.toml").write_text(
        f'[package]\nname = "rebuilt_{stem}"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib", "rlib"]\n\n'
        '[lints.rust]\nunsafe_op_in_unsafe_fn = "warn"\nrust_2018_idioms = { level = "warn", priority = -1 }\n\n'
        '[lints.clippy]\nunwrap_used = "warn"\nundocumented_unsafe_blocks = "warn"\nwildcard_imports = "warn"\ndbg_macro = "warn"\ntodo = "warn"\n',
        encoding="utf-8",
    )
    rebuilt_dll = out_dir / f"rebuilt_{stem}.dll"
    cp = subprocess.run(
        ["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(lib_rs), "-o", str(rebuilt_dll)],
        capture_output=True,
        text=True,
    )
    return {
        "pe": str(pe_path),
        "out_dir": str(out_dir),
        "lib_rs": str(lib_rs),
        "rebuilt_dll": str(rebuilt_dll),
        "lifted_exports_count": len(unique_lifted),
        "iat_bindings_count": min(len(res.get("iat_pairs", [])), 512),
        "cdylib_compiled": cp.returncode == 0,
        "rustc_stderr": cp.stderr[-800:] if cp.returncode != 0 else "",
    }


FLAT_MEM_CTX_RS = """
pub trait NativeMemCtx {
    fn read_i64(&self, addr: i64) -> i64;
    fn write_i64(&self, addr: i64, val: i64);
    fn vcall(&self, target: i64, is_indirect: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64;
    fn set_ext_args(&self, _stack_args: &[i64], _xmm_args: &[f64]) {}
    fn get_stack_arg(&self, _idx: usize) -> i64 { 0 }
    fn get_xmm_arg(&self, _idx: usize) -> f64 { 0.0 }
    fn read_gs(&self, _offset: i64) -> i64 { 0x700000 }
}

#[cfg(windows)]
extern "system" {
    fn LoadLibraryA(lpLibFileName: *const u8) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const u8) -> usize;
}

#[derive(Default)]
pub struct FlatMemCtx {
    pub mem: std::cell::RefCell<std::collections::BTreeMap<i64, i64>>,
    pub next_alloc: std::cell::Cell<i64>,
    pub last_error: std::cell::Cell<i64>,
    pub ext_stack_args: std::cell::RefCell<[i64; 8]>,
    pub ext_xmm_args: std::cell::RefCell<[f64; 4]>,
    pub vtable_fns: std::collections::BTreeMap<i64, fn(&Self, i64, i64, i64, i64) -> i64>,
    pub raw_fns: std::collections::BTreeMap<i64, usize>,
}

impl FlatMemCtx {
    pub fn new() -> Self {
        Self {
            mem: std::cell::RefCell::new(std::collections::BTreeMap::new()),
            next_alloc: std::cell::Cell::new(0x10000),
            last_error: std::cell::Cell::new(0),
            ext_stack_args: std::cell::RefCell::new([0i64; 8]),
            ext_xmm_args: std::cell::RefCell::new([0.0f64; 4]),
            vtable_fns: std::collections::BTreeMap::new(),
            raw_fns: std::collections::BTreeMap::new(),
        }
    }
    pub fn alloc_obj(&self, fields: &[i64]) -> i64 {
        let base = self.next_alloc.get();
        let mut m = self.mem.borrow_mut();
        for (i, &val) in fields.iter().enumerate() {
            m.insert(base + (i as i64) * 8, val);
        }
        self.next_alloc.set(base + ((fields.len() as i64) + 1) * 8);
        base
    }
    pub fn alloc_cpp_object(
        &mut self,
        vtbl_base: i64,
        methods: &[fn(&Self, i64, i64, i64, i64) -> i64],
        fields: &[i64],
    ) -> i64 {
        {
            let mut m = self.mem.borrow_mut();
            for (idx, &func) in methods.iter().enumerate() {
                let slot_addr = vtbl_base + (idx as i64) * 8;
                let fn_id = vtbl_base + 0x100000 + (idx as i64) * 8;
                m.insert(slot_addr, fn_id);
                self.vtable_fns.insert(fn_id, func);
            }
        }
        let mut full_fields = Vec::with_capacity(1 + fields.len());
        full_fields.push(vtbl_base);
        full_fields.extend_from_slice(fields);
        self.alloc_obj(&full_fields)
    }
    pub fn register_vfn(&mut self, slot_addr: i64, func: fn(&Self, i64, i64, i64, i64) -> i64) {
        self.vtable_fns.insert(slot_addr, func);
    }
    pub fn bind_iat_symbols(&mut self, iat: &[(i64, &str)]) -> usize {
        let mut bound = 0usize;
        for &(va, sym) in iat {
            let fn_name = sym.rsplit('!').next().unwrap_or(sym);
            let shim: Option<fn(&Self, i64, i64, i64, i64) -> i64> = match fn_name {
                "GetLastError" => Some(|c, _, _, _, _| c.last_error.get()),
                "SetLastError" => Some(|c, code, _, _, _| { c.last_error.set(code); 0 }),
                "GetCurrentProcessId" => Some(|_, _, _, _, _| std::process::id() as i64),
                "GetTickCount" | "GetTickCount64" => Some(|_, _, _, _, _| 1000),
                "IsDebuggerPresent" => Some(|_, _, _, _, _| 0),
                "HeapAlloc" => Some(|c, _, _, bytes, _| c.alloc_obj(&vec![0; ((bytes.max(8) as usize) + 7) / 8])),
                "malloc" | "calloc" => Some(|c, sz, _, _, _| c.alloc_obj(&vec![0; ((sz.max(8) as usize) + 7) / 8])),
                "DisableThreadLibraryCalls" | "InitializeCriticalSection" | "EnterCriticalSection" | "LeaveCriticalSection" => Some(|_, _, _, _, _| 1),
                _ => None,
            };
            if let Some(f) = shim {
                self.vtable_fns.insert(va, f);
                bound += 1;
            }
        }
        bound
    }
    #[cfg(windows)]
    pub fn bind_iat_dynamic(&mut self, iat: &[(i64, &str)]) -> usize {
        let mut bound = 0usize;
        for &(va, sym) in iat {
            if let Some((dll, fn_name)) = sym.split_once('!') {
                let mut d_bytes = dll.as_bytes().to_vec();
                d_bytes.push(0);
                let mut f_bytes = fn_name.as_bytes().to_vec();
                f_bytes.push(0);
                // SAFETY: LoadLibraryA and GetProcAddress receive NUL-terminated C strings from PE IAT metadata.
                unsafe {
                    let hmod = LoadLibraryA(d_bytes.as_ptr());
                    if hmod != 0 {
                        let proc_addr = GetProcAddress(hmod, f_bytes.as_ptr());
                        if proc_addr != 0 {
                            self.raw_fns.insert(va, proc_addr);
                            bound += 1;
                        }
                    }
                }
            }
        }
        bound
    }
}

impl NativeMemCtx for FlatMemCtx {
    fn read_i64(&self, addr: i64) -> i64 {
        *self.mem.borrow().get(&addr).unwrap_or(&0)
    }
    fn write_i64(&self, addr: i64, val: i64) {
        self.mem.borrow_mut().insert(addr, val);
    }
    fn set_ext_args(&self, stack_args: &[i64], xmm_args: &[f64]) {
        {
            let mut sa = self.ext_stack_args.borrow_mut();
            for (idx, &v) in stack_args.iter().take(8).enumerate() {
                sa[idx] = v;
            }
        }
        {
            let mut xa = self.ext_xmm_args.borrow_mut();
            for (idx, &v) in xmm_args.iter().take(4).enumerate() {
                xa[idx] = v;
            }
        }
    }
    fn get_stack_arg(&self, idx: usize) -> i64 {
        self.ext_stack_args.borrow().get(idx).copied().unwrap_or(0)
    }
    fn get_xmm_arg(&self, idx: usize) -> f64 {
        self.ext_xmm_args.borrow().get(idx).copied().unwrap_or(0.0)
    }
    fn vcall(&self, target: i64, is_indirect: i64, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {
        let fn_addr = if is_indirect != 0 {
            let slot_val = self.read_i64(target);
            if slot_val != 0 { slot_val } else { target }
        } else {
            target
        };
        if let Some(&func) = self.vtable_fns.get(&fn_addr) {
            func(self, a0, a1, a2, a3)
        } else if let Some(&raw_ptr) = self.raw_fns.get(&fn_addr) {
            // SAFETY: raw_ptr was resolved dynamically via GetProcAddress for a Win64 system ABI entry.
            unsafe {
                let f: extern "system" fn(i64, i64, i64, i64) -> i64 = std::mem::transmute(raw_ptr);
                f(a0, a1, a2, a3)
            }
        } else {
            0
        }
    }
}
""".strip()


def run_equivalence_self_test(work_dir: Path) -> dict:
    """Compile a multi-function Rust cdylib, lift its x86-64 exports back to Rust,
    compile a second cdylib, and differentially fuzz both DLLs via ctypes."""
    work_dir.mkdir(parents=True, exist_ok=True)
    orig_rs = work_dir / "orig_target.rs"
    orig_dll = work_dir / "orig_target.dll"
    orig_rs.write_text(
        """
#[no_mangle] pub extern "C" fn fn_const() -> i64 { 42 }
#[no_mangle] pub extern "C" fn fn_linear(a: i64, b: i64) -> i64 { a.wrapping_mul(3).wrapping_add(b) }
#[no_mangle] pub extern "C" fn fn_branch(a: i64, b: i64) -> i64 { if a > b { a.wrapping_sub(b) } else { b.wrapping_add(10) } }
#[no_mangle] pub extern "C" fn fn_bitwise(a: i64, b: i64, c: i64) -> i64 { (a ^ b) & (c | 0xFF) }
#[no_mangle] pub extern "C" fn fn_max4(a: i64, b: i64, c: i64, d: i64) -> i64 {
    let m1 = if a > b { a } else { b };
    let m2 = if c > d { c } else { d };
    if m1 > m2 { m1 } else { m2 }
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(orig_rs), "-o", str(orig_dll)], check=True)

    lifted = lift_pe_exports(orig_dll, max_exports=20)
    target_names = {"fn_const", "fn_linear", "fn_branch", "fn_bitwise", "fn_max4"}
    lifted_fns = [e for e in lifted["exports"] if e["name"] in target_names and e["status"] == "cfg_lifted_rust"]
    if len(lifted_fns) != len(target_names):
        raise RuntimeError(f"Expected all {len(target_names)} functions lifted, got {[ (e['name'], e['status'], e.get('reason')) for e in lifted['exports'] if e['name'] in target_names ]}")

    lifted_rs = work_dir / "lifted_target.rs"
    lifted_dll = work_dir / "lifted_target.dll"
    lifted_rs.write_text("#![allow(unused_variables, unused_parens)]\n\n" + "\n\n".join(e["rust_code"] for e in lifted_fns) + "\n", encoding="utf-8")
    subprocess.run(["rustc", "--crate-type", "cdylib", str(lifted_rs), "-o", str(lifted_dll)], check=True)

    d_orig = ctypes.CDLL(str(orig_dll))
    d_lift = ctypes.CDLL(str(lifted_dll))
    vectors = [
        (0, 0, 0, 0), (10, 3, 7, 1), (-5, 12, 255, -100),
        (1000, -999, 0x1234, 50), (42, 42, 0, 42),
    ]
    checked = 0
    for name in sorted(target_names):
        f1 = getattr(d_orig, name)
        f2 = getattr(d_lift, name)
        f1.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        f1.restype = ctypes.c_int64
        f2.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        f2.restype = ctypes.c_int64
        for vec in vectors:
            r1 = f1(*vec)
            r2 = f2(*vec)
            if r1 != r2:
                raise AssertionError(f"Mismatch in {name}{vec}: orig={r1} vs lifted={r2}")
            checked += 1

    # Also compile & execute a live FlatMemCtx struct+vtable lifted DLL test
    ctx_rs = work_dir / "ctx_target.rs"
    ctx_dll = work_dir / "ctx_target.dll"
    ctx_rs.write_text(
        """
#[no_mangle]
pub unsafe extern "C" fn fn_struct_get_sum(ptr: *const i64) -> i64 {
    (*ptr).wrapping_add(*ptr.offset(1))
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(ctx_rs), "-o", str(ctx_dll)], check=True)
    ctx_lift = lift_pe_exports(ctx_dll, max_exports=10, with_ctx=True)
    ctx_fns = [e for e in ctx_lift["exports"] if e["name"] == "fn_struct_get_sum" and e["status"] == "cfg_lifted_rust"]
    if not ctx_fns:
        raise AssertionError(f"Expected fn_struct_get_sum lifted with --with-ctx, got {ctx_lift}")
    ctx_runner_rs = work_dir / "ctx_runner.rs"
    ctx_runner_exe = work_dir / "ctx_runner.exe"
    ctx_runner_rs.write_text(
        "#![allow(unused_variables, unused_parens, non_snake_case)]\n\n"
        + FLAT_MEM_CTX_RS + "\n\n"
        + ctx_fns[0]["rust_code"] + "\n"
        + """
fn main() {
    let mut ctx = FlatMemCtx::new();
    let iat: &[(i64, &str)] = &[
        (0x2000, "kernel32.dll!SetLastError"),
        (0x2008, "kernel32.dll!GetLastError"),
        (0x2010, "kernel32.dll!GetCurrentProcessId"),
    ];
    let bound = ctx.bind_iat_symbols(iat);
    assert_eq!(bound, 3);
    ctx.vcall(0x2000, 0, 777, 0, 0, 0);
    assert_eq!(ctx.vcall(0x2008, 0, 0, 0, 0, 0), 777);
    assert!(ctx.vcall(0x2010, 0, 0, 0, 0, 0) > 0);
    let dyn_bound = ctx.bind_iat_dynamic(&[(0x3000, "kernel32.dll!GetCurrentProcessId")]);
    assert_eq!(dyn_bound, 1);
    assert_eq!(ctx.vcall(0x3000, 0, 0, 0, 0, 0), std::process::id() as i64);
    let obj = ctx.alloc_obj(&[120, 35]);
    let res = fn_struct_get_sum(&ctx, obj, 0, 0, 0);
    assert_eq!(res, 155);
    println!("FLAT_MEM_CTX_OK");
}
""",
        encoding="utf-8",
    )
    subprocess.run(["rustc", str(ctx_runner_rs), "-o", str(ctx_runner_exe)], check=True)
    cp_ctx = subprocess.run([str(ctx_runner_exe)], capture_output=True, text=True, check=True)
    if "FLAT_MEM_CTX_OK" not in cp_ctx.stdout:
        raise AssertionError(f"FlatMemCtx runner failed: {cp_ctx.stdout}")

    # Also compile & differentially test a real loop function (backward jump CFG)
    loop_rs = work_dir / "loop_target.rs"
    loop_dll = work_dir / "loop_target.dll"
    loop_rs.write_text(
        """
#[no_mangle]
pub extern "C" fn fn_loop_sum(n: i64) -> i64 {
    let mut s: i64 = 0;
    let mut i: i64 = 1;
    while i <= n {
        s = s.wrapping_add(i);
        i = i.wrapping_add(1);
    }
    s
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=1", str(loop_rs), "-o", str(loop_dll)], check=True)
    loop_lift = lift_pe_exports(loop_dll, max_exports=10)
    loop_fns = [e for e in loop_lift["exports"] if e["name"] == "fn_loop_sum" and e["status"] == "cfg_lifted_rust"]
    if not loop_fns:
        raise AssertionError(f"Expected fn_loop_sum lifted, got {loop_lift}")
    lifted_loop_rs = work_dir / "lifted_loop.rs"
    lifted_loop_dll = work_dir / "lifted_loop.dll"
    lifted_loop_rs.write_text("#![allow(unused_variables, unused_parens, unused_mut, unused_assignments)]\n\n" + loop_fns[0]["rust_code"] + "\n", encoding="utf-8")
    subprocess.run(["rustc", "--crate-type", "cdylib", str(lifted_loop_rs), "-o", str(lifted_loop_dll)], check=True)
    loop_diff = diff_dlls(loop_dll, lifted_loop_dll, ["fn_loop_sum"])
    if loop_diff["status"] != "MATCH":
        raise AssertionError(f"Loop FFI differential mismatch: {loop_diff}")

    # Also compile & differentially test IEEE-754 floating-point XMM lifting
    fp_rs = work_dir / "fp_target.rs"
    fp_dll = work_dir / "fp_target.dll"
    fp_rs.write_text(
        """
#[no_mangle]
pub extern "C" fn fn_fp_dot_bits(a_bits: i64, b_bits: i64, c_bits: i64) -> i64 {
    let a = f64::from_bits(a_bits as u64);
    let b = f64::from_bits(b_bits as u64);
    let c = f64::from_bits(c_bits as u64);
    (a * b + c).to_bits() as i64
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(fp_rs), "-o", str(fp_dll)], check=True)
    fp_lift = lift_pe_exports(fp_dll, max_exports=10)
    fp_fns = [e for e in fp_lift["exports"] if e["name"] == "fn_fp_dot_bits" and e["status"] == "cfg_lifted_rust"]
    if not fp_fns:
        raise AssertionError(f"Expected fn_fp_dot_bits lifted, got {fp_lift}")
    lifted_fp_rs = work_dir / "lifted_fp.rs"
    lifted_fp_dll = work_dir / "lifted_fp.dll"
    lifted_fp_rs.write_text("#![allow(unused_variables, unused_parens, unused_mut, unused_assignments)]\n\n" + fp_fns[0]["rust_code"] + "\n", encoding="utf-8")
    subprocess.run(["rustc", "--crate-type", "cdylib", str(lifted_fp_rs), "-o", str(lifted_fp_dll)], check=True)
    import struct as _st
    def _f2i(x: float) -> int:
        return _st.unpack("<q", _st.pack("<d", x))[0]
    d_fp1 = ctypes.CDLL(str(fp_dll))
    d_fp2 = ctypes.CDLL(str(lifted_fp_dll))
    f_fp1, f_fp2 = d_fp1.fn_fp_dot_bits, d_fp2.fn_fp_dot_bits
    for f in (f_fp1, f_fp2):
        f.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        f.restype = ctypes.c_int64
    fp_vecs = [(1.5, 2.0, 0.25), (-3.5, 4.0, 10.0), (0.0, 9.5, -1.25), (3.14159, 2.0, 1.0)]
    for av, bv, cv in fp_vecs:
        r1 = f_fp1(_f2i(av), _f2i(bv), _f2i(cv))
        r2 = f_fp2(_f2i(av), _f2i(bv), _f2i(cv))
        if r1 != r2:
            raise AssertionError(f"FP FFI mismatch for {(av, bv, cv)}: {r1} vs {r2}")

    # Also compile & execute a cross-function call-chain test via FlatMemCtx::register_vfn
    call_rs = work_dir / "call_target.rs"
    call_dll = work_dir / "call_target.dll"
    call_rs.write_text(
        """
#[inline(never)]
#[no_mangle]
pub extern "C" fn fn_callee(a: i64, b: i64) -> i64 { a.wrapping_mul(5).wrapping_add(b) }

#[no_mangle]
pub extern "C" fn fn_caller(a: i64, b: i64) -> i64 { fn_callee(a, b).wrapping_add(10) }
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(call_rs), "-o", str(call_dll)], check=True)
    call_lift = lift_pe_exports(call_dll, max_exports=10, with_ctx=True)
    call_map = {e["name"]: e for e in call_lift["exports"] if e["status"] == "cfg_lifted_rust"}
    if "fn_callee" not in call_map or "fn_caller" not in call_map:
        raise AssertionError(f"Expected fn_callee & fn_caller lifted, got {call_lift}")
    pe_c = pefile.PE(str(call_dll), fast_load=True)
    ib_c = pe_c.OPTIONAL_HEADER.ImageBase
    pe_c.close()
    callee_va = ib_c + int(call_map["fn_callee"]["rva"], 16)
    call_runner_rs = work_dir / "call_runner.rs"
    call_runner_exe = work_dir / "call_runner.exe"
    call_runner_rs.write_text(
        "#![allow(unused_variables, unused_parens, non_snake_case, unused_mut, unused_assignments)]\n\n"
        + FLAT_MEM_CTX_RS + "\n\n"
        + call_map["fn_callee"]["rust_code"] + "\n\n"
        + call_map["fn_caller"]["rust_code"] + "\n\n"
        + f"""
fn callee_shim(ctx: &FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{
    fn_callee(ctx, a0, a1, a2, a3)
}}
fn main() {{
    let mut ctx = FlatMemCtx::new();
    ctx.register_vfn({hex(callee_va)}i64, callee_shim);
    let r = fn_caller(&ctx, 7, 4, 0, 0);
    assert_eq!(r, 49);
    println!("CROSS_CALL_OK");
}}
""",
        encoding="utf-8",
    )
    subprocess.run(["rustc", str(call_runner_rs), "-o", str(call_runner_exe)], check=True)
    cp_call = subprocess.run([str(call_runner_exe)], capture_output=True, text=True, check=True)
    if "CROSS_CALL_OK" not in cp_call.stdout:
        raise AssertionError(f"Cross-call runner failed: {cp_call.stdout}")

    # Test C++ COM vtable polymorphic dispatch + IAT tail-call thunk lifting from raw x86-64 bytes
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    vtable_insns = list(md.disasm(b"\x48\x83\xEC\x28\x48\x8B\x01\xFF\x50\x08\x48\x83\xC4\x28\xC3", 0x1000))
    ok_vt, vt_body = lift_imperative_cfg(vtable_insns, with_ctx=True)
    if not ok_vt or not vt_body:
        raise AssertionError(f"Failed to lift COM vtable dispatch machine code: {vt_body}")
    vt_fn_code = (
        f"pub fn com_dispatch_slot1<C: NativeMemCtx>(ctx: &C, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{\n"
        f"{vt_body}\n}}"
    )

    thunk_insns = list(md.disasm(b"\xFF\x25\x00\x20\x00\x00", 0x2000))
    ok_tk, tk_expr = _run_block(thunk_insns, 0, {"rcx": "a0", "rdx": "a1", "r8": "a2", "r9": "a3"}, None, {0x2000: 0}, 0, None, with_ctx=True)
    if not ok_tk or not tk_expr:
        raise AssertionError(f"Failed to lift IAT tail-call thunk: {tk_expr}")
    tk_fn_code = f"pub fn iat_thunk_pid<C: NativeMemCtx>(ctx: &C, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{ {tk_expr} }}"

    cpp_runner_rs = work_dir / "cpp_vtable_runner.rs"
    cpp_runner_exe = work_dir / "cpp_vtable_runner.exe"
    cpp_runner_rs.write_text(
        "#![allow(unused_variables, unused_parens, non_snake_case, unused_mut, unused_assignments)]\n\n"
        + FLAT_MEM_CTX_RS + "\n\n"
        + vt_fn_code + "\n\n"
        + tk_fn_code + "\n\n"
        + """
fn base_slot0(_c: &FlatMemCtx, this_ptr: i64, _a1: i64, _a2: i64, _a3: i64) -> i64 { this_ptr }
fn base_slot1(c: &FlatMemCtx, this_ptr: i64, scale: i64, _a2: i64, _a3: i64) -> i64 {
    c.read_i64(this_ptr + 8) * 2 + scale
}
fn derived_slot1(c: &FlatMemCtx, this_ptr: i64, scale: i64, _a2: i64, _a3: i64) -> i64 {
    c.read_i64(this_ptr + 8) * 10 + scale
}
fn main() {
    let mut ctx = FlatMemCtx::new();
    let base_obj = ctx.alloc_cpp_object(0x50000, &[base_slot0, base_slot1], &[21]);
    let derived_obj = ctx.alloc_cpp_object(0x60000, &[base_slot0, derived_slot1], &[21]);
    assert_eq!(com_dispatch_slot1(&ctx, base_obj, 5, 0, 0), 47);
    assert_eq!(com_dispatch_slot1(&ctx, derived_obj, 5, 0, 0), 215);
    let dyn_n = ctx.bind_iat_dynamic(&[(0x4006, "kernel32.dll!GetCurrentProcessId")]);
    assert_eq!(dyn_n, 1);
    assert_eq!(iat_thunk_pid(&ctx, 0, 0, 0, 0), std::process::id() as i64);
    println!("CPP_VTABLE_THUNK_OK");
}
""",
        encoding="utf-8",
    )
    subprocess.run(["rustc", str(cpp_runner_rs), "-o", str(cpp_runner_exe)], check=True)
    cp_cpp = subprocess.run([str(cpp_runner_exe)], capture_output=True, text=True, check=True)
    if "CPP_VTABLE_THUNK_OK" not in cp_cpp.stdout:
        raise AssertionError(f"C++ vtable/thunk runner failed: {cp_cpp.stdout}")

    # Test Win64 6-argument ABI (stack args [rsp+0x28], [rsp+0x30]) + cross-function stack propagation
    abi6_rs = work_dir / "abi6_target.rs"
    abi6_dll = work_dir / "abi6_target.dll"
    abi6_rs.write_text(
        """
#[no_mangle]
#[inline(never)]
pub extern "C" fn fn_abi6_callee(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    a.wrapping_add(b.wrapping_mul(2))
        .wrapping_add(c.wrapping_mul(3))
        .wrapping_add(d.wrapping_mul(4))
        .wrapping_add(e.wrapping_mul(5))
        .wrapping_add(f.wrapping_mul(6))
}
#[no_mangle]
pub extern "C" fn fn_abi6_caller(x: i64) -> i64 {
    fn_abi6_callee(x, 10, 20, 30, 40, 50)
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(abi6_rs), "-o", str(abi6_dll)], check=True)
    abi6_lift = lift_pe_exports(abi6_dll, max_exports=10, with_ctx=True)
    abi6_map = {e["name"]: e for e in abi6_lift["exports"] if e.get("status") == "cfg_lifted_rust"}
    if "fn_abi6_callee" not in abi6_map or "fn_abi6_caller" not in abi6_map:
        raise AssertionError(f"Expected fn_abi6_callee & fn_abi6_caller lifted, got {abi6_lift}")
    pe_a6 = pefile.PE(str(abi6_dll), fast_load=True)
    ib_a6 = pe_a6.OPTIONAL_HEADER.ImageBase
    pe_a6.close()
    a6_callee_va = ib_a6 + int(abi6_map["fn_abi6_callee"]["rva"], 16)
    abi6_runner_rs = work_dir / "abi6_runner.rs"
    abi6_runner_exe = work_dir / "abi6_runner.exe"
    abi6_runner_rs.write_text(
        "#![allow(unused_variables, unused_parens, non_snake_case, unused_mut, unused_assignments)]\n\n"
        + FLAT_MEM_CTX_RS + "\n\n"
        + abi6_map["fn_abi6_callee"]["rust_code"] + "\n\n"
        + abi6_map["fn_abi6_caller"]["rust_code"] + "\n\n"
        + f"""
fn a6_shim(ctx: &FlatMemCtx, a0: i64, a1: i64, a2: i64, a3: i64) -> i64 {{
    fn_abi6_callee(ctx, a0, a1, a2, a3)
}}
fn main() {{
    let mut ctx = FlatMemCtx::new();
    ctx.register_vfn({hex(a6_callee_va)}i64, a6_shim);
    assert_eq!(fn_abi6_caller(&ctx, 7, 0, 0, 0), 707);
    assert_eq!(fn_abi6_caller(&ctx, -100, 0, 0, 0), 600);
    println!("ABI6_OK");
}}
""",
        encoding="utf-8",
    )
    subprocess.run(["rustc", str(abi6_runner_rs), "-o", str(abi6_runner_exe)], check=True)
    cp_a6 = subprocess.run([str(abi6_runner_exe)], capture_output=True, text=True, check=True)
    if "ABI6_OK" not in cp_a6.stdout:
        raise AssertionError(f"ABI6 runner failed: {cp_a6.stdout}")

    # End-to-end transpile_pe_to_cdylib: produce standalone Cargo crate + compiled cdylib DLL & invoke via ctypes
    transpile_dir = work_dir / "transpiled_abi6"
    t_res = transpile_pe_to_cdylib(abi6_dll, transpile_dir, max_exports=10)
    if not t_res["cdylib_compiled"]:
        raise AssertionError(f"transpile_pe_to_cdylib failed to compile: {t_res['rustc_stderr']}")
    rebuilt_c = ctypes.CDLL(str(t_res["rebuilt_dll"]))
    f_rebuilt = rebuilt_c.fn_abi6_caller_abi
    f_rebuilt.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
    f_rebuilt.restype = ctypes.c_int64
    if f_rebuilt(7, 0, 0, 0) != 707 or f_rebuilt(-100, 0, 0, 0) != 600:
        raise AssertionError("transpiled cdylib fn_abi6_caller_abi mismatch")

    # Verify automatic PE .rdata / .data constant pool hydration into AtomicI64 & FlatMemCtx
    rdata_rs = work_dir / "rdata_target.rs"
    rdata_dll = work_dir / "rdata_target.dll"
    rdata_rs.write_text(
        """
#[no_mangle]
pub static MAGIC_RDATA_K: i64 = 0x1122334455667788;
#[no_mangle]
pub extern "C" fn fn_read_rdata_k(offset: i64) -> i64 {
    unsafe { std::ptr::read_volatile(&MAGIC_RDATA_K) }.wrapping_add(offset)
}
""".strip() + "\n",
        encoding="utf-8",
    )
    subprocess.run(["rustc", "--crate-type", "cdylib", "-C", "opt-level=2", str(rdata_rs), "-o", str(rdata_dll)], check=True)
    rdata_t = transpile_pe_to_cdylib(rdata_dll, work_dir / "transpiled_rdata", max_exports=10)
    if not rdata_t["cdylib_compiled"]:
        raise AssertionError(f"rdata transpile failed: {rdata_t['rustc_stderr']}")
    rdata_c = ctypes.CDLL(str(rdata_t["rebuilt_dll"]))
    f_rk = rdata_c.fn_read_rdata_k_abi
    f_rk.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
    f_rk.restype = ctypes.c_int64
    if f_rk(16, 0, 0, 0) != (0x1122334455667788 + 16):
        raise AssertionError(f"PE .rdata constant pool hydration mismatch: got {hex(f_rk(16, 0, 0, 0))}")

    return {
        "self_test": "PASSED",
        "lifted_functions": sorted(target_names) + ["fn_struct_get_sum", "fn_loop_sum", "fn_fp_dot_bits", "fn_caller", "com_dispatch_slot1", "iat_thunk_pid", "fn_abi6_callee", "fn_abi6_caller", "fn_read_rdata_k"],
        "differential_vectors_verified": checked + loop_diff["vectors_checked"] + len(fp_vecs) + 5,
        "flat_mem_ctx_verified": True,
        "loop_cfg_verified": True,
        "ieee754_xmm_verified": True,
        "cross_fn_vcall_verified": True,
        "cpp_vtable_polymorphic_verified": True,
        "iat_tail_thunk_verified": True,
        "win64_abi6_stack_args_verified": True,
        "cdylib_transpile_verified": True,
        "rdata_const_pool_verified": True,
        "orig_dll": str(orig_dll),
        "lifted_dll": str(lifted_dll),
    }


def diff_dlls(orig_dll: Path, lifted_dll: Path, fn_names: list[str] | None = None) -> dict:
    """Differentially fuzz matching exports between two Windows x64 DLLs."""
    if not fn_names:
        p1 = pefile.PE(str(orig_dll), fast_load=False)
        p2 = pefile.PE(str(lifted_dll), fast_load=False)
        s1 = {e.name.decode("ascii", errors="replace") for e in getattr(p1, "DIRECTORY_ENTRY_EXPORT", type("", (), {"symbols": []})).symbols if e.name}
        s2 = {e.name.decode("ascii", errors="replace") for e in getattr(p2, "DIRECTORY_ENTRY_EXPORT", type("", (), {"symbols": []})).symbols if e.name}
        p1.close(); p2.close()
        fn_names = sorted(s1 & s2)

    d_orig = ctypes.CDLL(str(orig_dll))
    d_lift = ctypes.CDLL(str(lifted_dll))
    vectors = [
        (0, 0, 0, 0), (10, 3, 7, 1), (-5, 12, 255, -100),
        (1000, -999, 0x1234, 50), (42, 42, 0, 42),
    ]
    checked = 0
    mismatches = []
    for name in fn_names:
        f1 = getattr(d_orig, name)
        f2 = getattr(d_lift, name)
        f1.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        f1.restype = ctypes.c_int64
        f2.argtypes = [ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_int64]
        f2.restype = ctypes.c_int64
        for vec in vectors:
            r1 = f1(*vec)
            r2 = f2(*vec)
            if r1 != r2:
                mismatches.append({"fn": name, "vec": vec, "orig": r1, "lifted": r2})
            checked += 1
    return {"functions_compared": fn_names, "vectors_checked": checked, "mismatches": mismatches, "status": "MATCH" if not mismatches else "MISMATCH"}


def main():
    p = argparse.ArgumentParser(description="x86-64 CFG Symbolic Rust Lifter & Differential Equivalence Verifier")
    p.add_argument("--pe", help="Target PE32+ DLL/EXE")
    p.add_argument("--out", help="Output directory for lifted Rust & JSON report")
    p.add_argument("--max", type=int, default=100)
    p.add_argument("--with-ctx", action="store_true", help="Lift COM vtable/struct memory ops & calls via NativeMemCtx trait")
    p.add_argument("--emit-cdylib", action="store_true", help="Transpile PE into standalone Cargo crate + compiled cdylib DLL")
    p.add_argument("--equiv-diff", nargs=2, metavar=("ORIG_DLL", "LIFTED_DLL"), help="Fuzz matching exports across two DLLs")
    p.add_argument("--self-test", action="store_true", help="Compile native DLL -> lift -> compile -> FFI differential test")
    args = p.parse_args()

    if args.equiv_diff:
        res = diff_dlls(Path(args.equiv_diff[0]), Path(args.equiv_diff[1]))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if args.self_test:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            res = run_equivalence_self_test(Path(td))
            print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    if not args.pe:
        p.error("--pe is required unless --self-test is passed")
    if args.emit_cdylib:
        out_dir = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="pe_cdylib_"))
        res = transpile_pe_to_cdylib(Path(args.pe), out_dir, max_exports=args.max)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return
    res = lift_pe_exports(Path(args.pe), max_exports=args.max, with_ctx=args.with_ctx)
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        ctx_trait = [FLAT_MEM_CTX_RS] if args.with_ctx else []
        rs_blocks = ctx_trait + res.get("iat_decls", []) + res.get("globals_decls", []) + [e["rust_code"] for e in res["exports"] if e["rust_code"]]
        (out_dir / "lifted.rs").write_text(
            "#![allow(unused_variables, unused_parens, dead_code)]\n\n" + "\n\n".join(rs_blocks) + "\n",
            encoding="utf-8",
        )
        (out_dir / "lift_report.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        rea_jobs = [
            {
                "pe": res["pe"],
                "export_name": e["name"],
                "rva": e["rva"],
                "reason": e.get("reason"),
                "rea_action": "analyze_function",
            }
            for e in res["exports"] if e["status"] == "needs_rea_decompile"
        ]
        (out_dir / "rea_batch_jobs.json").write_text(json.dumps(rea_jobs, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k != "exports"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
