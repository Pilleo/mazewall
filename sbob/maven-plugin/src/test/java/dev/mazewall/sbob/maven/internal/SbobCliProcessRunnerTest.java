package dev.mazewall.sbob.maven.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.maven.plugin.logging.SystemStreamLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SbobCliProcessRunnerTest {
    @Test
    void capturesStdoutAndStderrAndClosesStdinBeforeWait(@TempDir Path tempDir) throws IOException {
        SbobCliProcessRunner runner = new SbobCliProcessRunner();
        SbobCliProcessRunner.ProcessResult result = runner.run(
                List.of("sh", "-c", "cat; printf 'out-line\\n'; printf 'err-line\\n' >&2"),
                tempDir,
                new SystemStreamLog(),
                TimeUnit.SECONDS.toMillis(5));

        assertEquals(0, result.exitCode());
        assertTrue(result.stdoutTail().contains("out-line"), result.stdoutTail());
        assertTrue(result.stderrTail().contains("err-line"), result.stderrTail());
    }

    @Test
    void killsWedgedSubprocessOnTimeoutWithoutLeakingReaderThreads(@TempDir Path tempDir) throws IOException {
        Path pidFile = tempDir.resolve("wedged.pid");
        SbobCliProcessRunner runner = new SbobCliProcessRunner();

        IOException thrown = assertThrows(
                IOException.class,
                () -> runner.run(
                        List.of("sh", "-c", "echo $$ > '" + pidFile + "'; exec sleep 60"),
                        tempDir,
                        new SystemStreamLog(),
                        250L));

        assertTrue(thrown.getMessage().contains("Timed out"), thrown.getMessage());
        if (Files.exists(pidFile)) {
            long pid = Long.parseLong(Files.readString(pidFile).trim());
            assertFalse(
                    ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false),
                    "Wedged subprocess PID " + pid + " survived timeout");
        }
        assertFalse(
                Thread.getAllStackTraces().keySet().stream()
                        .anyMatch(t -> t.getName().equals("sbob-cli-stdout") || t.getName().equals("sbob-cli-stderr")),
                "Reader threads leaked after timeout");
    }

    @Test
    void killsSubprocessAndRestoresInterruptFlagWhenInterrupted(@TempDir Path tempDir) throws Exception {
        Path pidFile = tempDir.resolve("interrupted.pid");
        AtomicReference<Throwable> thrownRef = new AtomicReference<>();
        AtomicBoolean interruptedFlag = new AtomicBoolean(false);
        SbobCliProcessRunner runner = new SbobCliProcessRunner();

        Thread caller = new Thread(() -> {
            try {
                runner.run(
                        List.of("sh", "-c", "echo $$ > '" + pidFile + "'; exec sleep 60"),
                        tempDir,
                        new SystemStreamLog(),
                        TimeUnit.SECONDS.toMillis(30));
            } catch (Throwable ex) {
                thrownRef.set(ex);
            } finally {
                interruptedFlag.set(Thread.currentThread().isInterrupted());
            }
        }, "runner-interrupt-test");
        caller.start();

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!Files.exists(pidFile) && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        caller.interrupt();
        caller.join(5_000);

        assertFalse(caller.isAlive(), "Caller thread did not terminate after interrupt");
        assertTrue(thrownRef.get() instanceof IOException, String.valueOf(thrownRef.get()));
        assertTrue(interruptedFlag.get(), "Caller interrupt flag was not preserved");
        if (Files.exists(pidFile)) {
            long pid = Long.parseLong(Files.readString(pidFile).trim());
            assertFalse(
                    ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false),
                    "Subprocess PID " + pid + " survived interruption");
        }
    }
}
