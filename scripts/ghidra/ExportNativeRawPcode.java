import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;

public class ExportNativeRawPcode extends GhidraScript {
    private static String esc(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n");
    }

    private static String json(String value) {
        if (value == null) return "null";
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\r", "\\r").replace("\n", "\\n") + "\"";
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(String.format("%02x", value & 0xff));
        return result.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) throw new IllegalArgumentException("expected output directory and function entry");

        File output = new File(args[0]);
        String entryText = args[1].replaceFirst("^(0[xX])", "");
        Address entry = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(entryText);
        Function function = currentProgram.getFunctionManager().getFunctionAt(entry);
        Files.createDirectories(output.toPath());

        File rawFile = new File(output, "raw_pcode.tsv");
        File summaryFile = new File(output, "summary.json");
        String functionName = function == null ? "" : function.getName();
        String minAddress = function == null ? "" : function.getBody().getMinAddress().toString();
        String maxAddress = function == null ? "" : function.getBody().getMaxAddress().toString();
        long instructionCount = 0;
        long operationCount = 0;
        long noPcodeCount = 0;
        long instructionErrors = 0;
        String routeError = function == null ? "function not found at exact entry" : "";

        try (PrintWriter writer = new PrintWriter(Files.newBufferedWriter(rawFile.toPath(), StandardCharsets.UTF_8))) {
            writer.println("function_entry\tfunction_name\tinstruction_index\tinstruction_address\tinstruction_bytes\tinstruction_text\tpcode_index\topcode\tpcode");
            if (function != null) {
                long index = 0;
                for (Instruction instruction : currentProgram.getListing().getInstructions(function.getBody(), true)) {
                    monitor.checkCancelled();
                    String address = instruction.getAddress().toString();
                    String bytes;
                    try {
                        bytes = hex(instruction.getBytes());
                    }
                    catch (Exception error) {
                        bytes = "<unavailable>";
                        instructionErrors++;
                    }
                    String text = instruction.toString();
                    PcodeOp[] operations;
                    try {
                        operations = instruction.getPcode();
                    }
                    catch (Exception error) {
                        writer.println(entry + "\t" + esc(functionName) + "\t" + index + "\t" + address + "\t" + bytes + "\t" + esc(text) + "\t-2\tERROR\t" + esc(error.toString()));
                        instructionErrors++;
                        index++;
                        instructionCount++;
                        continue;
                    }
                    if (operations == null || operations.length == 0) {
                        writer.println(entry + "\t" + esc(functionName) + "\t" + index + "\t" + address + "\t" + bytes + "\t" + esc(text) + "\t-1\tNO_PCODE\t");
                        noPcodeCount++;
                    }
                    else {
                        for (int operationIndex = 0; operationIndex < operations.length; operationIndex++) {
                            PcodeOp operation = operations[operationIndex];
                            writer.println(entry + "\t" + esc(functionName) + "\t" + index + "\t" + address + "\t" + bytes + "\t" + esc(text) + "\t" + operationIndex + "\t" + PcodeOp.getMnemonic(operation.getOpcode()) + "\t" + esc(operation.toString()));
                            operationCount++;
                        }
                    }
                    index++;
                    instructionCount++;
                }
            }
        }

        boolean complete = function != null && instructionCount > 0 && instructionErrors == 0;
        String summary = "{\n" +
            "  \"schema\": \"native-raw-pcode-v1\",\n" +
            "  \"program\": " + json(currentProgram.getName()) + ",\n" +
            "  \"function_entry\": " + json(entry.toString()) + ",\n" +
            "  \"function_name\": " + json(functionName) + ",\n" +
            "  \"body_min_address\": " + json(minAddress) + ",\n" +
            "  \"body_max_address\": " + json(maxAddress) + ",\n" +
            "  \"instruction_count\": " + instructionCount + ",\n" +
            "  \"operation_count\": " + operationCount + ",\n" +
            "  \"no_pcode_instruction_count\": " + noPcodeCount + ",\n" +
            "  \"instruction_error_count\": " + instructionErrors + ",\n" +
            "  \"complete\": " + complete + ",\n" +
            "  \"error\": " + json(routeError) + "\n" +
            "}\n";
        Files.writeString(summaryFile.toPath(), summary, StandardCharsets.UTF_8);
        println("NATIVE_RAW_PCODE_RESULT program=" + currentProgram.getName() + " function=" + entry + " complete=" + complete + " instructions=" + instructionCount + " operations=" + operationCount + " no_pcode=" + noPcodeCount + " instruction_errors=" + instructionErrors + " error=" + esc(routeError));
    }
}
