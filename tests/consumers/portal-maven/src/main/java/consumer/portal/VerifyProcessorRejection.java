package consumer.portal;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

public final class VerifyProcessorRejection {
    private VerifyProcessorRejection() {}

    public static void main(String[] args) {
        if (args.length != 3) {
            throw new IllegalArgumentException(
                    "Usage: VerifyProcessorRejection <compileClasspath> <processorPath> <sourceFile>");
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("JDK javac is required");
        }
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit =
                compiler.run(
                        null,
                        null,
                        err,
                        "-proc:only",
                        "-processor",
                        "dev.mazewall.portal.processor.PortalContractProcessor",
                        "-classpath",
                        args[0],
                        "-processorpath",
                        args[1],
                        args[2]);
        String diagnostics = err.toString(StandardCharsets.UTF_8);
        if (exit == 0) {
            throw new AssertionError(
                    "Expected PortalContractProcessor to reject InvalidPathContract:\n" + diagnostics);
        }
        if (!diagnostics.contains("Path")) {
            throw new AssertionError(
                    "Expected diagnostic mentioning unsupported Path type:\n" + diagnostics);
        }
        System.out.println("PORTAL_PROCESSOR_REJECTION_OK");
    }
}
