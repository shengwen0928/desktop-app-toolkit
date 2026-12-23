// High-throughput, low-memory, crash-safe multi-threaded streaming Ghidra exporter.
//
// Features:
//   - Single-JVM shared Program + N-thread DecompInterface worker pool (no multi-JVM RAM multiplication).
//   - Periodic DecompInterface recycle every `recycleEvery` functions to prevent native decompiler heap bloat.
//   - 256-bucket NTFS-friendly output layout (`functions/<hh>/<addr>_<safe>.c`) to avoid single-folder slowdown.
//   - Crash-safe resume: reuses already-written `.c` files without re-decompiling.
//   - Inline fallback: whenever C decompilation is unavailable, automatically writes full disassembly +
//     raw instruction hex bytes (`<addr>_<safe>.fallback.asm`) so zero functions remain blank.
//   - Line-by-line streaming to `functions.tsv` and `strings.tsv` (no giant in-memory List<String>).
//
// Script arguments:
//   args[0]: output directory
//   args[1]: per-function decompile timeout in seconds (1..3600, default 30)
//   args[2]: worker thread count (1..32, default 6)
//   args[3]: recycle DecompInterface every N functions per worker (default 1500)

import java.io.BufferedWriter;
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.TaskMonitor;

public class ExportNativeAuditStreaming extends GhidraScript {

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }

    private static String safe(String s) {
        String value = s.replaceAll("[^A-Za-z0-9._-]", "_");
        return value.length() <= 96 ? value : value.substring(0, 96);
    }

    private static String bucketFor(String addrHex) {
        String clean = addrHex.replaceAll("[^0-9A-Fa-f]", "");
        if (clean.length() >= 2) {
            return clean.substring(clean.length() - 2).toLowerCase(Locale.ROOT);
        }
        return "00";
    }

    private static String bytesToHex(byte[] raw) {
        StringBuilder sb = new StringBuilder(raw.length * 2);
        for (byte b : raw) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private String buildFallbackAssembly(Function f) {
        StringBuilder sb = new StringBuilder();
        sb.append("; Fallback instruction listing for ").append(f.getName())
          .append(" @ ").append(f.getEntryPoint()).append("\n");
        sb.append("; Body address count: ").append(f.getBody().getNumAddresses()).append("\n");
        InstructionIterator iit = currentProgram.getListing().getInstructions(f.getBody(), true);
        int insnCount = 0;
        while (iit.hasNext()) {
            Instruction insn = iit.next();
            String hex = "";
            try {
                hex = bytesToHex(insn.getBytes());
            } catch (Exception ignored) {
                hex = "??";
            }
            sb.append(insn.getAddress()).append("\t").append(hex).append("\t").append(insn.toString()).append("\n");
            insnCount++;
        }
        sb.append("; Total instructions: ").append(insnCount).append("\n");
        return sb.toString();
    }

    private String buildCallRefs(Function f) {
        StringBuilder refs = new StringBuilder();
        ReferenceIterator rit = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        int count = 0;
        while (rit.hasNext()) {
            Reference ref = rit.next();
            if (ref.getReferenceType().isCall()) {
                if (refs.length() > 0) refs.append(";");
                refs.append(ref.getFromAddress()).append(":").append(ref.getReferenceType().getName());
                count++;
                if (count >= 128) {
                    refs.append(";TRUNCATED");
                    break;
                }
            }
        }
        return refs.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 4) {
            throw new IllegalArgumentException("Usage: ExportNativeAuditStreaming <outDir> [timeoutSec] [threads] [recycleEvery]");
        }
        int timeoutSec = args.length >= 2 ? Integer.parseInt(args[1]) : 30;
        int threads = args.length >= 3 ? Integer.parseInt(args[2]) : 6;
        int recycleEvery = args.length >= 4 ? Integer.parseInt(args[3]) : 1500;
        if (timeoutSec < 1 || timeoutSec > 3600) throw new IllegalArgumentException("timeoutSec out of range");
        if (threads < 1 || threads > 32) throw new IllegalArgumentException("threads out of range");
        if (recycleEvery < 50) throw new IllegalArgumentException("recycleEvery too small");

        File out = new File(args[0]).getCanonicalFile();
        if (!out.mkdirs() && !out.isDirectory()) {
            throw new IllegalStateException("Cannot create output directory: " + out);
        }
        File bodyDir = new File(out, "functions");
        if (!bodyDir.mkdirs() && !bodyDir.isDirectory()) {
            throw new IllegalStateException("Cannot create functions directory: " + bodyDir);
        }
        // Pre-create 256 hex bucket subdirectories
        for (int b = 0; b < 256; b++) {
            File sub = new File(bodyDir, String.format("%02x", b));
            if (!sub.isDirectory() && !sub.mkdir()) {
                throw new IllegalStateException("Cannot create bucket directory: " + sub);
            }
        }

        // Export strings.tsv first if not already exported
        File stringsFile = new File(out, "strings.tsv");
        if (!stringsFile.isFile()) {
            long strCount = 0;
            try (PrintWriter sw = new PrintWriter(Files.newBufferedWriter(stringsFile.toPath(), StandardCharsets.UTF_8))) {
                sw.println("address\tlength\tvalue");
                DataIterator dataIt = currentProgram.getListing().getDefinedData(true);
                while (dataIt.hasNext()) {
                    monitor.checkCancelled();
                    Data d = dataIt.next();
                    if (d.hasStringValue()) {
                        Object val = d.getValue();
                        if (val != null) {
                            sw.println(d.getAddress() + "\t" + d.getLength() + "\t" + esc(val.toString()));
                            strCount++;
                        }
                    }
                }
            }
            println("STREAMING_STRINGS_EXPORTED count=" + strCount + " file=" + stringsFile);
        }

        // Collect all function entry points (lightweight Address list)
        ConcurrentLinkedQueue<Address> queue = new ConcurrentLinkedQueue<>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        int totalCount = 0;
        while (fit.hasNext()) {
            queue.add(fit.next().getEntryPoint());
            totalCount++;
        }
        final int totalFunctions = totalCount;
        println("STREAMING_DECOMPILE_START program=" + currentProgram.getName()
            + " total_functions=" + totalFunctions
            + " threads=" + threads
            + " timeout_sec=" + timeoutSec
            + " recycle_every=" + recycleEvery);

        AtomicInteger processed = new AtomicInteger(0);
        AtomicInteger completeCount = new AtomicInteger(0);
        AtomicInteger reusedCount = new AtomicInteger(0);
        AtomicInteger fallbackCount = new AtomicInteger(0);
        AtomicInteger managedMarkerCount = new AtomicInteger(0);
        AtomicInteger badInsnMarkerCount = new AtomicInteger(0);

        final Object writeLock = new Object();
        Path tsvPath = new File(out, "functions.tsv").toPath();
        long startMs = System.currentTimeMillis();

        try (BufferedWriter bw = Files.newBufferedWriter(tsvPath, StandardCharsets.UTF_8);
             PrintWriter writer = new PrintWriter(bw)) {
            writer.println("entry\tname\tbody_address_count\tdecompile_status\terror\tdecompile_file\tcontains_managed_clr_marker\tcontains_bad_instruction_marker\tcall_references_to_function");
            writer.flush();

            ExecutorService pool = Executors.newFixedThreadPool(threads);
            List<Future<?>> futures = new ArrayList<>();

            for (int w = 0; w < threads; w++) {
                final int workerId = w;
                futures.add(pool.submit(() -> {
                    DecompInterface decomp = null;
                    int sinceRecycle = 0;
                    List<String> localBatch = new ArrayList<>(64);
                    try {
                        while (true) {
                            Address entry = queue.poll();
                            if (entry == null) break;
                            if (monitor.isCancelled()) break;

                            Function f = currentProgram.getFunctionManager().getFunctionAt(entry);
                            if (f == null) continue;

                            String address = entry.toString();
                            String bucket = bucketFor(address);
                            String baseName = address + "_" + safe(f.getName());
                            String relCPath = bucket + "/" + baseName + ".c";
                            Path targetC = bodyDir.toPath().resolve(bucket).resolve(baseName + ".c");

                            String status;
                            String error = "";
                            String outRelFile = relCPath;
                            boolean containsManaged = false;
                            boolean containsBadInsn = false;

                            if (Files.isRegularFile(targetC) && Files.size(targetC) > 0) {
                                String existing = Files.readString(targetC, StandardCharsets.UTF_8);
                                String low = existing.toLowerCase(Locale.ROOT);
                                containsManaged = existing.contains(".NET CLR Managed Code");
                                containsBadInsn = low.contains("bad instruction") || low.contains("halt_baddata");
                                status = "complete";
                                completeCount.incrementAndGet();
                                reusedCount.incrementAndGet();
                            } else {
                                if (decomp == null || sinceRecycle >= recycleEvery) {
                                    if (decomp != null) {
                                        try { decomp.dispose(); } catch (Exception ignored) {}
                                    }
                                    decomp = new DecompInterface();
                                    decomp.toggleCCode(true);
                                    decomp.toggleSyntaxTree(false);
                                    if (!decomp.openProgram(currentProgram)) {
                                        throw new IllegalStateException("Worker " + workerId + " openProgram failed: " + decomp.getLastMessage());
                                    }
                                    sinceRecycle = 0;
                                }

                                DecompileResults res = null;
                                try {
                                    res = decomp.decompileFunction(f, timeoutSec, TaskMonitor.DUMMY);
                                } catch (Exception ex) {
                                    error = "exception: " + ex.getMessage();
                                }
                                sinceRecycle++;

                                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                                    String cCode = res.getDecompiledFunction().getC();
                                    String low = cCode.toLowerCase(Locale.ROOT);
                                    containsManaged = cCode.contains(".NET CLR Managed Code");
                                    containsBadInsn = low.contains("bad instruction") || low.contains("halt_baddata");
                                    Files.writeString(targetC, cCode, StandardCharsets.UTF_8);
                                    status = "complete";
                                    error = res.getErrorMessage() == null ? "" : res.getErrorMessage();
                                    completeCount.incrementAndGet();
                                } else {
                                    status = "unavailable";
                                    if (error.isEmpty()) {
                                        error = res == null ? "null result" : (res.getErrorMessage() == null ? "decompile failed" : res.getErrorMessage());
                                    }
                                    // Write fallback disassembly so zero functions remain empty
                                    String fallbackRel = bucket + "/" + baseName + ".fallback.asm";
                                    Path targetAsm = bodyDir.toPath().resolve(bucket).resolve(baseName + ".fallback.asm");
                                    Files.writeString(targetAsm, buildFallbackAssembly(f), StandardCharsets.UTF_8);
                                    outRelFile = fallbackRel;
                                    fallbackCount.incrementAndGet();
                                }
                            }

                            if (containsManaged) managedMarkerCount.incrementAndGet();
                            if (containsBadInsn) badInsnMarkerCount.incrementAndGet();

                            String refs = buildCallRefs(f);
                            localBatch.add(
                                address + "\t" + esc(f.getName()) + "\t" + f.getBody().getNumAddresses()
                                + "\t" + status + "\t" + esc(error) + "\t" + outRelFile
                                + "\t" + containsManaged + "\t" + containsBadInsn + "\t" + esc(refs)
                            );

                            int done = processed.incrementAndGet();
                            if (localBatch.size() >= 64) {
                                synchronized (writeLock) {
                                    for (String row : localBatch) writer.println(row);
                                    writer.flush();
                                }
                                localBatch.clear();
                            }
                            if ((done % 2000) == 0) {
                                double elapsedSec = Math.max(0.001, (System.currentTimeMillis() - startMs) / 1000.0);
                                double rate = done / elapsedSec;
                                println(String.format(
                                    "STREAMING_PROGRESS done=%d/%d (%.2f%%) complete=%d reused=%d fallback_asm=%d rate=%.1f/s",
                                    done, totalFunctions, (100.0 * done) / Math.max(1, totalFunctions),
                                    completeCount.get(), reusedCount.get(), fallbackCount.get(), rate
                                ));
                            }
                        }
                        if (!localBatch.isEmpty()) {
                            synchronized (writeLock) {
                                for (String row : localBatch) writer.println(row);
                                writer.flush();
                            }
                            localBatch.clear();
                        }
                    } catch (Exception e) {
                        throw new RuntimeException("Worker " + workerId + " failed: " + e.getMessage(), e);
                    } finally {
                        if (decomp != null) {
                            try { decomp.dispose(); } catch (Exception ignored) {}
                        }
                    }
                }));
            }

            pool.shutdown();
            for (Future<?> fut : futures) {
                fut.get();
            }
        }

        println("NATIVE_AUDIT_STREAMING_RESULT program=" + currentProgram.getName()
            + " functions=" + processed.get()
            + " decompiled=" + completeCount.get()
            + " reused=" + reusedCount.get()
            + " fallback_asm=" + fallbackCount.get()
            + " decompile_timeout_seconds=" + timeoutSec
            + " managed_clr_marker=" + managedMarkerCount.get()
            + " bad_instruction_marker=" + badInsnMarkerCount.get()
            + " output=" + out);
    }
}
