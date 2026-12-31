@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.ContainedExecutors
import dev.mazewall.enforcer.api.ContainmentChildLaunch
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class MazewallProcessFreshJvmTest : BaseIntegrationTest() {
    @Test
    fun `T-09 concurrent installOnProcess TSYNC coordinates via ReentrantReadWriteLock and post-NO_EXEC fails fast`() {
        IsolatedProcessTester.runIsolatedTest(RaceMain::class.java.name)
    }

    @Test
    fun `denyChildProcessFork blocks recursive posix_spawn, raw CLONE_VFORK, execve, and setpgid while allowing CLONE_THREAD`(
        @TempDir tempDir: Path,
    ) {
        val compiler = listOf("clang", "gcc", "cc").first { commandExists(it) }
        val sourceFile = tempDir.resolve("fork_guard_probe.c")
        val probeBinary = tempDir.resolve("fork_guard_probe")
        Files.writeString(
            sourceFile,
            """
            #define _GNU_SOURCE
            #include <errno.h>
            #include <pthread.h>
            #include <sched.h>
            #include <signal.h>
            #include <spawn.h>
            #include <stdio.h>
            #include <stdlib.h>
            #include <sys/syscall.h>
            #include <unistd.h>

            extern char **environ;

            static void *thread_fn(void *arg) {
                (void)arg;
                return (void *)42L;
            }

            int main(int argc, char **argv) {
                (void)argc;
                (void)argv;
                int fail = 0;

                // 1. pthread_create (CLONE_THREAD) must succeed.
                pthread_t t;
                void *ret = NULL;
                if (pthread_create(&t, NULL, thread_fn, NULL) != 0 || pthread_join(t, &ret) != 0 || (long)ret != 42L) {
                    fprintf(stderr, "thread_failed errno=%d\n", errno);
                    fail |= 1;
                }

                // 2. setpgid(0, 0) must fail with ENOSYS (one-shot listener closed) or EPERM (outer container/seccomp filter).
                errno = 0;
                if (setpgid(0, 0) == 0 || (errno != ENOSYS && errno != EPERM)) {
                    fprintf(stderr, "setpgid_unexpected errno=%d\n", errno);
                    fail |= 2;
                }

                // 3. recursive posix_spawn must fail (ENOSYS or EPERM after notifFd closed).
                pid_t child = -1;
                char *child_argv[] = { "/bin/true", NULL };
                int rc = posix_spawn(&child, "/bin/true", NULL, NULL, child_argv, environ);
                if (rc == 0) {
                    fprintf(stderr, "posix_spawn_succeeded child=%d\n", child);
                    fail |= 4;
                }

                // 4. raw clone(CLONE_VM | CLONE_VFORK | SIGCHLD) must fail with ENOSYS (one-shot listener closed) or EPERM (mediator still active before close).
                errno = 0;
                long clone_rc = syscall(SYS_clone, (unsigned long)(CLONE_VM | CLONE_VFORK | SIGCHLD), 0UL, 0UL, 0UL, 0UL);
                if (clone_rc >= 0 || (errno != ENOSYS && errno != EPERM)) {
                    fprintf(stderr, "clone_vfork_unexpected rc=%ld errno=%d\n", clone_rc, errno);
                    fail |= 8;
                }

                // 5. execve must fail with ENOSYS (one-shot listener closed) or EPERM (mediator still active before close) when extraExecutables is empty.
                errno = 0;
                if (execve("/bin/true", child_argv, environ) == 0 || (errno != ENOSYS && errno != EPERM)) {
                    fprintf(stderr, "execve_unexpected errno=%d\n", errno);
                    fail |= 16;
                }

                return fail;
            }
            """.trimIndent(),
        )
        val compileProc =
            ProcessBuilder(compiler, "-O1", "-pthread", sourceFile.toString(), "-o", probeBinary.toString())
                .redirectErrorStream(true)
                .start()
        val compileOut = compileProc.inputStream.bufferedReader().readText()
        assertEquals(0, compileProc.waitFor(), "Failed to compile probe: $compileOut")

        val proc =
            MazewallProcess
                .builder(probeBinary)
                .denyChildProcessFork(true)
                .start()
        val output = proc.captureOutput(Duration.ofSeconds(10))
        assertEquals(0, output.exitCode, "fork_guard_probe failed (stderr=${output.stderr.decodeToString()})")
    }

    private fun commandExists(name: String): Boolean =
        try {
            val p = ProcessBuilder("which", name).redirectErrorStream(true).start()
            p.waitFor() == 0
        } catch (_: Exception) {
            false
        }

    object RaceMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val workerCount = 4
            val executor = Executors.newFixedThreadPool(workerCount)
            val ready = CountDownLatch(workerCount)
            val start = CountDownLatch(1)
            val succeededBeforeNoExec = AtomicInteger(0)
            val refusedAfterNoExec = AtomicInteger(0)

            try {
                val futures =
                    (0 until workerCount).map {
                        executor.submit {
                            ready.countDown()
                            start.await(10, TimeUnit.SECONDS)
                            try {
                                val p = MazewallProcess.builder(Path.of("/bin/true")).start()
                                val code = p.waitFor()
                                assertEquals(0, code)
                                succeededBeforeNoExec.incrementAndGet()
                            } catch (_: dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException) {
                                refusedAfterNoExec.incrementAndGet()
                            }
                        }
                    }
                assertTrue(ready.await(10, TimeUnit.SECONDS))
                start.countDown()

                ContainedExecutors.installOnProcess(ProcessPolicyBuilder.denyList().blockProcessCreation().build())

                futures.forEach { it.get(30, TimeUnit.SECONDS) }
                assertEquals(workerCount, succeededBeforeNoExec.get() + refusedAfterNoExec.get())

                var threwPostInstall = false
                try {
                    MazewallProcess.builder(Path.of("/bin/true")).start()
                } catch (_: dev.mazewall.enforcer.api.ContainmentChildLaunchRefusedException) {
                    threwPostInstall = true
                }
                assertTrue(threwPostInstall, "Post-NO_EXEC MazewallProcess.start must fail fast with Refused")
            } finally {
                executor.shutdownNow()
                executor.awaitTermination(5, TimeUnit.SECONDS)
            }
        }
    }
}
