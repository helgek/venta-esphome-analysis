// Writes every function as C text, in parallel. Used by tools/analyse.py.
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ExportProgram extends GhidraScript {
	@Override
	public void run() throws Exception {
		DecompilerCallback<String[]> callback = new DecompilerCallback<>(currentProgram, d -> {
			d.toggleCCode(true);
			d.toggleSyntaxTree(false);
			d.setSimplificationStyle("decompile");
		}) {
			@Override
			public String[] process(DecompileResults r, TaskMonitor m) {
				Function f = r.getFunction();
				DecompiledFunction c = r.getDecompiledFunction();
				return new String[] { f.getEntryPoint().toString(),
					c == null ? "// could not be translated: " + f.getName() + "\n" : c.getC() };
			}
		};
		callback.setTimeout(30);
		List<Function> functions = new ArrayList<>();
		currentProgram.getFunctionManager().getFunctions(true).forEach(functions::add);
		List<String[]> result;
		try {
			result = ParallelDecompiler.decompileFunctions(callback, functions, monitor);
		}
		finally {
			callback.dispose();
		}
		result.sort(Comparator.comparing(x -> x[0]));
		try (Writer w = new OutputStreamWriter(new FileOutputStream(getScriptArgs()[0]), StandardCharsets.UTF_8)) {
			for (String[] x : result) {
				w.write("//// 0x" + x[0] + "\n" + x[1].strip() + "\n\n");
			}
		}
	}
}
