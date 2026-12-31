package dev.mazewall.sbob.maven.internal;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import org.apache.maven.plugin.logging.Log;

/**
 * Executes {@code sbob-cli} subprocesses with concurrent stdout/stderr draining and bounded tail capture.
 */
public class SbobCliProcessRunner {
    private static final int MAX_TAIL_CHARS = 8_192;

    public record ProcessResult(int exitCode, String stdoutTail, String stderrTail) {}

    public ProcessResult run(List<String> command, Path workingDirectory, Log log) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(false);
        if (workingDirectory != null) {
            builder.directory(workingDirectory.toFile());
        }
        Process process = builder.start();
        StringBuilder stdoutTail = new StringBuilder();
        StringBuilder stderrTail = new StringBuilder();
        Thread stdoutThread = startReader("sbob-cli-stdout", process.getInputStream(), stdoutTail, log::info);
        Thread stderrThread = startReader("sbob-cli-stderr", process.getErrorStream(), stderrTail, log::warn);
        try {
            int exitCode = process.waitFor();
            stdoutThread.join();
            stderrThread.join();
            return new ProcessResult(exitCode, stdoutTail.toString(), stderrTail.toString());
        } catch (InterruptedException ex) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while waiting for sbob-cli process", ex);
        }
    }

    private static Thread startReader(
            String threadName,
            InputStream stream,
            StringBuilder tail,
            Consumer<String> lineSink) {
        Thread thread = new Thread(
                () -> {
                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            appendTail(tail, line);
                            lineSink.accept(line);
                        }
                    } catch (IOException ex) {
                        appendTail(tail, ex.getMessage() != null ? ex.getMessage() : "I/O error reading process stream");
                    }
                },
                threadName);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void appendTail(StringBuilder tail, String line) {
        if (tail.length() > 0) {
            tail.append('\n');
        }
        tail.append(line);
        if (tail.length() > MAX_TAIL_CHARS) {
            tail.delete(0, tail.length() - MAX_TAIL_CHARS);
        }
    }
}
