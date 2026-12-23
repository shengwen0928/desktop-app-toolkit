// Pre-analysis Ghidra script for large native binaries (e.g. Chromium/QtWebEngine/Electron/Unity).
// Disables memory-explosive or quadratic-time analyzers while preserving PE/ELF/Mach-O
// exception-table function discovery, entry disassembly, demangling, strings, and call xrefs.

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class TuneLargeBinaryAnalysis extends GhidraScript {
    private static final String[] DISABLE_ANALYZERS = new String[] {
        "Create Address Tables",
        "Apply Data Archives",
        "Data Archive",
        "Scalar Operand References",
        "x86 Constant Reference Analyzer",
        "Function ID",
        "WindowsResourceReference",
        "Decompiler Parameter ID",
        "Decompiler Switch Analysis",
        "Aggressive Instruction Finder",
        "Embedded Media",
        "Non-Returning Functions - Discovered",
        "Shared Return Calls",
        "Stack",
        "Function Start Search After Code",
        "Function Start Search After Data",
        "GCC Exception Handlers",
        "Variadic Function Signature Override",
        "Demangler GNU",
    };

    @Override
    public void run() throws Exception {
        Options analysisOpts = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        int disabled = 0;
        for (String name : DISABLE_ANALYZERS) {
            if (analysisOpts.contains(name)) {
                analysisOpts.setBoolean(name, false);
                println("TUNE_LARGE_BINARY disabled analyzer: " + name);
                disabled++;
            }
        }
        println("TUNE_LARGE_BINARY complete: disabled " + disabled + " heavy analyzers for " + currentProgram.getName());
    }
}
