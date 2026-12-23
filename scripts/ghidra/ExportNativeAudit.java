import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.RefType;

public class ExportNativeAudit extends GhidraScript {
    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }
    private static String safe(String s) {
        String value = s.replaceAll("[^A-Za-z0-9._-]", "_");
        // Keep generated paths below Windows component limits. The entry address
        // is already prefixed by the caller, so truncating the descriptive name
        // does not remove the per-function uniqueness key.
        return value.length() <= 96 ? value : value.substring(0, 96);
    }
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 2) throw new IllegalArgumentException("Expected an output directory and optional decompile timeout in seconds");
        int decompileTimeoutSeconds = args.length == 2 ? Integer.parseInt(args[1]) : 60;
        if (decompileTimeoutSeconds < 1 || decompileTimeoutSeconds > 3600) {
            throw new IllegalArgumentException("Decompile timeout must be between 1 and 3600 seconds");
        }
        File out = new File(args[0]).getCanonicalFile();
        if (!out.mkdirs() && !out.isDirectory()) throw new IllegalStateException("Cannot create output directory: " + out);
        File bodyDir = new File(out, "functions");
        if (!bodyDir.mkdir() && !bodyDir.isDirectory()) throw new IllegalStateException("Cannot create functions directory");
        DecompInterface decomp = new DecompInterface();
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(false);
        if (!decomp.openProgram(currentProgram)) throw new IllegalStateException("Decompiler openProgram failed: " + decomp.getLastMessage());
        int count = 0, complete = 0, failed = 0, managedMarker = 0, badInstructionMarker = 0;
        List<String> records = new ArrayList<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Function f = it.next();
            String address = f.getEntryPoint().toString();
            String fileName = address + "_" + safe(f.getName()) + ".c";
            DecompileResults result = decomp.decompileFunction(f, decompileTimeoutSeconds, monitor);
            String status = result != null && result.decompileCompleted() && result.getDecompiledFunction() != null ? "complete" : "unavailable";
            String error = result == null ? "null result" : result.getErrorMessage();
            boolean containsManagedMarker = false;
            boolean containsBadInstructionMarker = false;
            if ("complete".equals(status)) {
                String cCode = result.getDecompiledFunction().getC();
                String lowerCode = cCode.toLowerCase(java.util.Locale.ROOT);
                containsManagedMarker = cCode.contains(".NET CLR Managed Code");
                containsBadInstructionMarker = lowerCode.contains("bad instruction") || lowerCode.contains("halt_baddata");
                Files.writeString(new File(bodyDir, fileName).toPath(), cCode, StandardCharsets.UTF_8);
                if (containsManagedMarker) managedMarker++;
                if (containsBadInstructionMarker) badInstructionMarker++;
                complete++;
            } else {
                failed++;
            }
            StringBuilder refs = new StringBuilder();
            ReferenceIterator rit = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
            while (rit.hasNext()) {
                Reference ref = rit.next();
                if (ref.getReferenceType().isCall()) {
                    if (refs.length() > 0) refs.append(";");
                    refs.append(ref.getFromAddress()).append(":").append(ref.getReferenceType().getName());
                }
            }
            records.add(address + "\t" + esc(f.getName()) + "\t" + f.getBody().getNumAddresses() + "\t" + status + "\t" + esc(error) + "\t" + fileName + "\t" + containsManagedMarker + "\t" + containsBadInstructionMarker + "\t" + esc(refs.toString()));
            count++;
            if ((count % 50) == 0) println("Decompiled functions: " + count + " / complete=" + complete + " / unavailable=" + failed);
        }
        try (PrintWriter writer = new PrintWriter(Files.newBufferedWriter(new File(out, "functions.tsv").toPath(), StandardCharsets.UTF_8))) {
            writer.println("entry\tname\tbody_address_count\tdecompile_status\terror\tdecompile_file\tcontains_managed_clr_marker\tcontains_bad_instruction_marker\tcall_references_to_function");
            for (String record : records) writer.println(record);
        }
        try (PrintWriter writer = new PrintWriter(Files.newBufferedWriter(new File(out, "strings.tsv").toPath(), StandardCharsets.UTF_8))) {
            writer.println("address\tlength\tvalue");
            var data = currentProgram.getListing().getDefinedData(true);
            while (data.hasNext()) {
                monitor.checkCancelled();
                var d = data.next();
                if (d.hasStringValue()) writer.println(d.getAddress() + "\t" + d.getLength() + "\t" + esc(d.getValue().toString()));
            }
        }
        decomp.dispose();
        println("NATIVE_AUDIT_RESULT program=" + currentProgram.getName() + " functions=" + count + " decompiled=" + complete + " unavailable=" + failed + " decompile_timeout_seconds=" + decompileTimeoutSeconds + " managed_clr_marker=" + managedMarker + " bad_instruction_marker=" + badInstructionMarker + " output=" + out);
    }
}
