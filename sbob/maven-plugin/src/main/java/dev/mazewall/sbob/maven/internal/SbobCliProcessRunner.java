package dev.mazewall.sbob.maven.internal;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.apache.maven.plugin.logging.Log;

/**
 * Executes {@code sbob-cli} subprocesses with concurrent stdout/stderr draining and bounded tail capture.
 */
public class SbobCliProcessRunner {
    private static final int MAX_TAIL_CHARS = 8_192;
    private static final long DEFAULT_TIMEOUT_MILLIS = TimeUnit.MINUTES.toMillis(10);
    private static final long REAP_TIMEOUT_MILLIS = TimeUnit.SECONDS.toMillis(5);
    private static final long JOIN_TIMEOUT_MILLIS = TimeUnit.SECONDS.toMillis(5);

    public record ProcessResult(int exitCode, String stdoutTail, String stderrTail) {}

    public ProcessResult run(List<String> command, Path workingDirectory, Log log) throws IOException {
        return run(command, workingDirectory, log, DEFAULT_TIMEOUT_MILLIS);
    }

    ProcessResult run(List<String> command, Path workingDirectory, Log log, long timeoutMillis) throws IOException {
        if (timeoutMillis <= 0L) {
            throw new IllegalArgumentException("timeoutMillis must be positive: " + timeoutMillis);
        }
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(false);
        if (workingDirectory != null) {
            builder.directory(workingDirectory.toFile());
        }
        Process process = builder.start();
        StringBuilder stdoutTail = new StringBuilder();
        StringBuilder stderrTail = new StringBuilder();
        Thread stdoutThread = null;
        Thread stderrThread = null;
        boolean forceStopped = false;
        boolean interrupted = false;
        try {
            closeQuietly(process.getOutputStream());
            stdoutThread = startReader("sbob-cli-stdout", process.getInputStream(), stdoutTail, log::info);
            stderrThread = startReader("sbob-cli-stderr", process.getErrorStream(), stderrTail, log::warn);
            if (!process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
                forceStopped = true;
                process.destroyForcibly();
                process.waitFor(REAP_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
                throw new IOException("Timed out waiting for sbob-cli process after " + timeoutMillis + " ms");
            }
            int exitCode = process.exitValue();
            joinBounded(stdoutThread, false);
            joinBounded(stderrThread, false);
            return new ProcessResult(exitCode, snapshotTail(stdoutTail), snapshotTail(stderrTail));
        } catch (InterruptedException ex) {
            forceStopped = true;
            interrupted = true;
            process.destroyForcibly();
            throw new IOException("Interrupted while waiting for sbob-cli process", ex);
        } finally {
            if (forceStopped || process.isAlive()) {
                process.destroyForcibly();
            }
            closeQuietly(process.getOutputStream());
            closeQuietly(process.getInputStream());
            closeQuietly(process.getErrorStream());
            interrupted |= joinBoundedQuietly(stdoutThread, forceStopped);
            interrupted |= joinBoundedQuietly(stderrThread, forceStopped);
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static boolean joinBoundedQuietly(Thread thread, boolean interruptFirst) {
        if (thread == null || !thread.isAlive()) {
            return false;
        }
        if (interruptFirst) {
            thread.interrupt();
        }
        try {
            thread.join(JOIN_TIMEOUT_MILLIS);
            return false;
        } catch (InterruptedException ex) {
            return true;
        }
    }

    private static void joinBounded(Thread thread, boolean interruptFirst) throws InterruptedException {
        if (thread == null || !thread.isAlive()) {
            return;
        }
        if (interruptFirst) {
            thread.interrupt();
        }
        thread.join(JOIN_TIMEOUT_MILLIS);
    }

    private static void closeQuietly(Closeable closeable) {
        if (closeable == null) {
            return;
        }
        try {
            closeable.close();
        } catch (IOException ignored) {
            // Stream close failure must not mask process outcome or prevent closing remaining streams.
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
        synchronized (tail) {
            if (tail.length() > 0) {
                tail.append('\n');
            }
            tail.append(line);
            if (tail.length() > MAX_TAIL_CHARS) {
                tail.delete(0, tail.length() - MAX_TAIL_CHARS);
            }
        }
    }

    private static String snapshotTail(StringBuilder tail) {
        synchronized (tail) {
            return tail.toString();
        }
    }
}
