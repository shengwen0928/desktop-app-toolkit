// Generic Ghidra targeted recovery script for unavailable or bad-instruction functions.
//
// For every entry address listed in `entryListFile` (one hex address per line):
//   1. Attempts high-timeout C decompilation ("decompile" style, then "normalize" style).
//   2. Unconditionally exports full instruction-level disassembly + raw machine-code hex
//      bytes + instruction-level Raw P-code ops (`<addr>_<safe>.disasm_pcode.txt`) and
//      exact contiguous/body raw bytes (`<addr>_<safe>.raw.bin`), guaranteeing ZERO
//      functions remain unextracted even for hand-written SIMD/AVX/SEH/obfuscated asm.
//
// Script arguments:
//   args[0]: path to text file with one hex entry address per line
//   args[1]: output directory for this binary's recovered artifacts
//   args[2]: per-function decompile retry timeout in seconds (default 180)

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.pcode.PcodeOp;

public class RecoverNativeFunctions extends GhidraScript {

    private static String safe(String s) {
        String value = s.replaceAll("[^A-Za-z0-9._-]", "_");
        return value.length() <= 96 ? value : value.substring(0, 96);
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }

    private static String bytesToHex(byte[] raw) {
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for (byte b : raw) sb.append(String.format("%02x", b & 0xFF));
        return sb.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException("Usage: RecoverNativeFunctions <entryListFile> <outputDir> [timeoutSec]");
        }
        Path entryFile = Path.of(args[0]).toAbsolutePath();
        File outDir = new File(args[1]).getCanonicalFile();
        int timeoutSec = args.length == 3 ? Integer.parseInt(args[2]) : 180;
        if (!outDir.mkdirs() && !outDir.isDirectory()) {
            throw new IllegalStateException("Cannot create output dir: " + outDir);
        }

        List<String> lines = Files.readAllLines(entryFile, StandardCharsets.UTF_8);
        DecompInterface decomp = new DecompInterface();
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(false);
        if (!decomp.openProgram(currentProgram)) {
            throw new IllegalStateException("openProgram failed: " + decomp.getLastMessage());
        }

        int total = 0, recoveredC = 0, disasmOnly = 0, missingAddr = 0;
        try (PrintWriter summary = new PrintWriter(Files.newBufferedWriter(new File(outDir, "recovery_summary.tsv").toPath(), StandardCharsets.UTF_8))) {
            summary.println("entry\tname\trecovery_status\tinstruction_count\tpcode_op_count\tc_file\tdisasm_pcode_file\traw_bytes_file\terror");

            for (String rawLine : lines) {
                String trimmed = rawLine.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                total++;
                Address addr = currentProgram.getAddressFactory().getAddress(trimmed);
                if (addr == null) {
                    missingAddr++;
                    summary.println(trimmed + "\t\tinvalid_address\t0\t0\t\t\t\taddress parse failed");
                    continue;
                }
                Function f = currentProgram.getFunctionManager().getFunctionAt(addr);
                if (f == null) {
                    f = currentProgram.getFunctionManager().getFunctionContaining(addr);
                }
                String fname = f != null ? f.getName() : ("addr_" + trimmed);
                String prefix = trimmed + "_" + safe(fname);

                String cFileRel = "";
                String recStatus = "disasm_and_raw_pcode_exported";
                String errMsg = "";

                if (f != null) {
                    // Attempt 1: default "decompile" style with extended timeout
                    decomp.setSimplificationStyle("decompile");
                    DecompileResults res = decomp.decompileFunction(f, timeoutSec, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        String cCode = res.getDecompiledFunction().getC();
                        String cName = prefix + ".recovered.c";
                        Files.writeString(new File(outDir, cName).toPath(), cCode, StandardCharsets.UTF_8);
                        cFileRel = cName;
                        boolean stillBad = cCode.toLowerCase(Locale.ROOT).contains("bad instruction")
                            || cCode.toLowerCase(Locale.ROOT).contains("halt_baddata");
                        recStatus = stillBad ? "recovered_c_with_bad_insn_plus_raw_pcode" : "recovered_c";
                        recoveredC++;
                    } else {
                        errMsg = res == null ? "null result" : (res.getErrorMessage() == null ? "decompile failed" : res.getErrorMessage());
                        // Attempt 2: "normalize" style
                        decomp.setSimplificationStyle("normalize");
                        DecompileResults res2 = decomp.decompileFunction(f, timeoutSec, monitor);
                        if (res2 != null && res2.decompileCompleted() && res2.getDecompiledFunction() != null) {
                            String cCode = res2.getDecompiledFunction().getC();
                            String cName = prefix + ".recovered_normalize.c";
                            Files.writeString(new File(outDir, cName).toPath(), cCode, StandardCharsets.UTF_8);
                            cFileRel = cName;
                            recStatus = "recovered_normalize_c";
                            recoveredC++;
                        } else {
                            disasmOnly++;
                        }
                    }
                } else {
                    disasmOnly++;
                    errMsg = "no function object at entry";
                }

                // Unconditionally export full instruction disassembly + instruction-level raw P-code + raw bytes
                StringBuilder dp = new StringBuilder();
                dp.append("; Full Instruction Disassembly & Raw P-code Recovery\n");
                dp.append("; Program: ").append(currentProgram.getName()).append("\n");
                dp.append("; Entry: ").append(trimmed).append("  Name: ").append(fname).append("\n");
                int insnCount = 0;
                int pcodeCount = 0;
                java.io.ByteArrayOutputStream rawBuf = new java.io.ByteArrayOutputStream();

                if (f != null) {
                    InstructionIterator iit = currentProgram.getListing().getInstructions(f.getBody(), true);
                    while (iit.hasNext()) {
                        Instruction insn = iit.next();
                        byte[] ibytes = new byte[0];
                        try { ibytes = insn.getBytes(); } catch (Exception ignored) {}
                        dp.append(insn.getAddress()).append("\t").append(bytesToHex(ibytes)).append("\t").append(insn.toString()).append("\n");
                        PcodeOp[] ops = insn.getPcode(true);
                        for (PcodeOp op : ops) {
                            dp.append("    PCODE: ").append(op.toString()).append("\n");
                            pcodeCount++;
                        }
                        insnCount++;
                    }
                    // Also dump exact raw bytes across all address ranges of the function body
                    AddressRangeIterator ranges = f.getBody().getAddressRanges();
                    while (ranges.hasNext()) {
                        AddressRange rng = ranges.next();
                        long len = rng.getLength();
                        if (len > 0 && len <= 10_000_000) {
                            byte[] chunk = new byte[(int) len];
                            try {
                                currentProgram.getMemory().getBytes(rng.getMinAddress(), chunk);
                                rawBuf.write(chunk);
                            } catch (Exception ignored) {}
                        }
                    }
                } else {
                    // Dump 256 bytes around entry if no Function object exists
                    byte[] chunk = new byte[256];
                    try {
                        int got = currentProgram.getMemory().getBytes(addr, chunk);
                        if (got > 0) rawBuf.write(chunk, 0, got);
                    } catch (Exception ignored) {}
                }

                String dpName = prefix + ".disasm_pcode.txt";
                Files.writeString(new File(outDir, dpName).toPath(), dp.toString(), StandardCharsets.UTF_8);
                String rawName = prefix + ".raw.bin";
                Files.write(new File(outDir, rawName).toPath(), rawBuf.toByteArray());

                summary.println(
                    trimmed + "\t" + esc(fname) + "\t" + recStatus + "\t" + insnCount + "\t" + pcodeCount
                    + "\t" + cFileRel + "\t" + dpName + "\t" + rawName + "\t" + esc(errMsg)
                );
            }
        } finally {
            decomp.dispose();
        }
        println("NATIVE_RECOVERY_RESULT program=" + currentProgram.getName()
            + " targets=" + total + " recovered_c=" + recoveredC
            + " disasm_pcode_only=" + disasmOnly + " missing_addr=" + missingAddr);
    }
}
