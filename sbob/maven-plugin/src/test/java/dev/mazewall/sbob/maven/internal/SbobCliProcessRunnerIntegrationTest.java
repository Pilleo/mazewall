package dev.mazewall.sbob.maven.internal;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.apache.maven.plugin.logging.SystemStreamLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

// @ref: docs/architecture/proposal-sbob-dependency-xray.md
class SbobCliProcessRunnerIntegrationTest {
    private static final int ITERATIONS = 5;
    private static final long TIMEOUT_MILLIS = 250L;
    private static final int MAX_FD_DRIFT = 4;

    @Test
    void terminatesWedgedSubprocessesWithNoZombieOrDescriptorLeak(@TempDir Path tempDir) throws IOException {
        SbobCliProcessRunner runner = new SbobCliProcessRunner();
        SystemStreamLog log = new SystemStreamLog();
        Path procFdDir = Path.of("/proc/self/fd");
        boolean hasProcFd = Files.isDirectory(procFdDir);

        // Warm up once before capturing baseline FD count so lazy JDK init does not skew the delta.
        Path warmupPid = tempDir.resolve("warmup.pid");
        assertThrows(
                IOException.class,
                () -> runner.run(
                        List.of("sh", "-c", "echo $$ > '" + warmupPid + "'; echo out; echo err >&2; exec sleep 60"),
                        tempDir,
                        log,
                        TIMEOUT_MILLIS));
        assertTerminatedWithoutZombie(warmupPid);

        long baselineFds = hasProcFd ? countOpenFds(procFdDir) : -1L;

        for (int i = 0; i < ITERATIONS; i++) {
            Path pidFile = tempDir.resolve("wedged-" + i + ".pid");
            IOException thrown = assertThrows(
                    IOException.class,
                    () -> runner.run(
                            List.of(
                                    "sh",
                                    "-c",
                                    "echo $$ > '" + pidFile + "'; echo stdout-hang-" + pidFile.getFileName()
                                            + "; echo stderr-hang-" + pidFile.getFileName() + " >&2; exec sleep 60"),
                            tempDir,
                            log,
                            TIMEOUT_MILLIS));
            assertTrue(thrown.getMessage().contains("Timed out"), thrown.getMessage());
            assertTerminatedWithoutZombie(pidFile);
        }

        assertFalse(
                Thread.getAllStackTraces().keySet().stream()
                        .anyMatch(t -> t.getName().equals("sbob-cli-stdout") || t.getName().equals("sbob-cli-stderr")),
                "Reader threads leaked after repeated timeouts");

        if (hasProcFd) {
            long finalFds = countOpenFds(procFdDir);
            assertTrue(
                    finalFds - baselineFds <= MAX_FD_DRIFT,
                    "Open file descriptor count grew across " + ITERATIONS
                            + " timeouts: baseline=" + baselineFds + ", final=" + finalFds);
        }
    }

    private static void assertTerminatedWithoutZombie(Path pidFile) throws IOException {
        if (!Files.exists(pidFile)) {
            return;
        }
        long pid = Long.parseLong(Files.readString(pidFile).trim());
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false) && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
        assertFalse(
                ProcessHandle.of(pid).map(ProcessHandle::isAlive).orElse(false),
                "Wedged subprocess PID " + pid + " survived timeout");
        Path statFile = Path.of("/proc/" + pid + "/stat");
        if (Files.isReadable(statFile)) {
            String stat = Files.readString(statFile);
            int rparen = stat.lastIndexOf(')');
            if (rparen > 0 && rparen + 2 < stat.length()) {
                char state = stat.charAt(rparen + 2);
                assertFalse(state == 'Z', "Wedged subprocess PID " + pid + " remained a zombie: " + stat);
            }
        }
    }

    private static long countOpenFds(Path procFdDir) throws IOException {
        try (Stream<Path> entries = Files.list(procFdDir)) {
            return entries.count();
        }
    }
}
