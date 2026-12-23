import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;

public class ExportNativeNormalizedPcode extends GhidraScript {
    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) throw new IllegalArgumentException("Expected output directory, function entry address, and timeout seconds");
        int timeout = Integer.parseInt(args[2]);
        if (timeout < 1 || timeout > 3600) throw new IllegalArgumentException("Timeout must be between 1 and 3600 seconds");
        File out = new File(args[0]).getCanonicalFile();
        if (!out.mkdirs() && !out.isDirectory()) throw new IllegalStateException("Cannot create output directory: " + out);
        var entry = currentProgram.getAddressFactory().getAddress(args[1]);
        if (entry == null) throw new IllegalArgumentException("Invalid function entry address: " + args[1]);
        Function function = currentProgram.getFunctionManager().getFunctionAt(entry);
        if (function == null) throw new IllegalArgumentException("No function begins at " + entry);

        DecompInterface decomp = new DecompInterface();
        decomp.toggleCCode(false);
        decomp.toggleSyntaxTree(true);
        decomp.setSimplificationStyle("normalize");
        if (!decomp.openProgram(currentProgram)) throw new IllegalStateException("Decompiler openProgram failed: " + decomp.getLastMessage());
        DecompileResults result = decomp.decompileFunction(function, timeout, monitor);
        boolean complete = result != null && result.decompileCompleted() && result.getHighFunction() != null;
        int operations = 0;
        try (PrintWriter writer = new PrintWriter(Files.newBufferedWriter(new File(out, "pcode.tsv").toPath(), StandardCharsets.UTF_8))) {
            writer.println("function_entry\tfunction_name\toperation_index\tsequence_address\tpcode");
            if (complete) {
                HighFunction high = result.getHighFunction();
                var iterator = high.getPcodeOps();
                while (iterator.hasNext()) {
                    monitor.checkCancelled();
                    PcodeOpAST op = iterator.next();
                    writer.println(entry + "\t" + esc(function.getName()) + "\t" + operations + "\t" + op.getSeqnum().getTarget() + "\t" + esc(op.toString()));
                    operations++;
                }
            }
        }
        String error = result == null ? "null result" : result.getErrorMessage();
        println("NATIVE_NORMALIZED_PCODE_RESULT program=" + currentProgram.getName() + " function=" + entry + " complete=" + complete + " operations=" + operations + " timeout_seconds=" + timeout + " error=" + esc(error));
        decomp.dispose();
    }
}
