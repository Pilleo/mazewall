@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.TcpPortPolicy
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.sbob.runtime.SbobParser
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

@EnabledIfLinuxAndSupported
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class SubprocessUserNotifIntegrationTest : BaseIntegrationTest() {
    private lateinit var fixtureDir: Path
    private lateinit var parentBin: Path
    private lateinit var childBin: Path

    @BeforeAll
    fun buildNativeFixtures() {
        fixtureDir = Files.createTempDirectory("mazewall-t11-fixtures")
        val compiler = listOf("clang", "gcc", "cc").first { commandExists(it) }
        val parentSrc = fixtureDir.resolve("t11_parent.c")
        val childSrc = fixtureDir.resolve("t11_child.c")
        parentBin = fixtureDir.resolve("t11_parent")
        childBin = fixtureDir.resolve("t11_child")

        Files.writeString(parentSrc, T11_PARENT_C)
        Files.writeString(childSrc, T11_CHILD_C)

        compileBinary(compiler, parentSrc, parentBin)
        compileBinary(compiler, childSrc, childBin)
    }

    @AfterAll
    fun cleanupFixtures() {
        if (::fixtureDir.isInitialized) {
            fixtureDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `T-11 profiles multi-process workload from platform and virtual threads compiles spec and enforces roundtrip`() {
        val workDir = Files.createTempDirectory("mazewall-t11-work")
        try {
            val input1 = Files.writeString(workDir.resolve("input1.txt"), "one")
            val input2 = Files.writeString(workDir.resolve("input2.txt"), "two")
            Files.createDirectories(workDir.resolve("scratch"))
            val expectedPort = acceptSingleLoopbackConnection { port ->
                val spec =
                    MazewallProcess
                        .builder(parentBin, childBin.toString(), port.toString())
                        .workingDir(workDir)
                        .buildSpec()

                val beforeLeaks = countHostSeccompNotifyFds()
                assertEquals(0, beforeLeaks, "Host JVM must start with zero leaked seccomp notify FDs")

                val result = MazewallProfiler.profileProcess(spec)
                val afterLeaks = countHostSeccompNotifyFds()
                assertEquals(0, afterLeaks, "Host JVM must leak zero seccomp notify FDs after profileProcess")

                assertFalse(result.value.timedOut)
                assertEquals(
                    0,
                    result.value.exitCode,
                    "t11_parent stderr=${result.value.stderr.toString(StandardCharsets.UTF_8)} warnings=${result.coverage.warnings} obs=${result.observations} drainComplete=${result.coverage.drainComplete}",
                )
                assertTrue(result.coverage.complete, "Expected complete coverage, warnings=${result.coverage.warnings}")
                assertEquals(IoUringVisibility.DISABLED_FOR_HYBRID, result.coverage.ioUring)

                val bob = result.behavior
                assertTrue(bob.opens.any { Path.of(it).toRealPath() == input1.toRealPath() }, "Expected input1 in opens: ${bob.opens}")
                assertTrue(bob.opens.any { Path.of(it).toRealPath() == input2.toRealPath() }, "Expected input2 (openat2) in opens: ${bob.opens}")
                assertTrue("/proc/cpuinfo" in bob.opens, "Expected /proc/cpuinfo in opens: ${bob.opens}")
                assertTrue(bob.execs.any { Path.of(it).toRealPath() == childBin.toRealPath() }, "Expected t11_child in execs: ${bob.execs}")
                assertTrue(NetworkEndpoint("127.0.0.1", port) in bob.connects, "Expected loopback connect in connects: ${bob.connects}")

                val sbobDoc = result.toRuntimeProfile("t11-workload")
                val sbobYaml = result.toRuntimeProfileYaml("t11-workload")
                assertEquals(RuntimeProfileDocument.API_VERSION_V1BETA1, sbobDoc.apiVersion)
                assertEquals(RuntimeProfileDocument.KIND_RUNTIME_PROFILE, sbobDoc.kind)
                assertEquals("host", sbobDoc.subject)
                assertEquals("host", sbobDoc.metadata.labels[RuntimeProfileDocument.LABEL_SUBJECT_TYPE])
                assertEquals("0.4.0", sbobDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_SPEC_VERSION])
                assertEquals("completed", sbobDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_STATUS])
                assertEquals("complete", sbobDoc.metadata.annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION])
                assertFalse(RuntimeProfileDocument.ANNOTATION_MANAGED_BY in sbobDoc.metadata.annotations)
                assertFalse(sbobYaml.contains("architectures:"))
                assertFalse(sbobYaml.contains("capabilities:"))
                assertTrue(setOf("openat", "execve", "connect").all { it in sbobDoc.spec.syscalls })
                val parentReal = parentBin.toRealPath().toString()
                val childReal = childBin.toRealPath().toString()
                assertTrue(
                    sbobDoc.spec.execs.any { Path.of(it.path).toRealPath().toString() == childReal && it.args == listOf(childBin.toString(), port.toString()) },
                    "Expected captured childBin argv in spec.execs: ${sbobDoc.spec.execs}",
                )
                assertTrue(
                    sbobDoc.spec.execs.any { Path.of(it.path).toRealPath().toString() == parentReal && it.args == listOf(parentBin.toString(), childBin.toString(), port.toString()) },
                    "Expected captured parentBin argv in spec.execs: ${sbobDoc.spec.execs}",
                )
                val input1Open = sbobDoc.spec.opens.first { Path.of(it.path).toRealPath() == input1.toRealPath() }
                assertTrue("O_RDONLY" in input1Open.flags, "Expected O_RDONLY in ${input1Open.flags}")
                assertEquals(listOf(parentReal), input1Open.processes)
                val childOutOpen = sbobDoc.spec.opens.first { Path.of(it.path).normalize() == workDir.resolve("child_out.txt").toRealPath().normalize() }
                assertEquals(listOf(childReal), childOutOpen.processes)
                val egressPeer = sbobDoc.spec.egress.single { "127.0.0.1" in it.ipAddresses }
                assertEquals("external", egressPeer.type)
                assertTrue(RuntimeProfileDocument.Port("TCP-$port", "TCP", port) in egressPeer.ports)

                val roundTripped = SbobParser.parseRuntimeProfile(sbobYaml)
                val projected = SbobParser.project(
                    roundTripped,
                    ProcessPolicyBuilder
                    .denyList()
                    .blockNetwork()
                    .blockProcessCreation()
                    .build(),
                    denyExecutableMappings = false,
                )
                assertTrue(projected.policy.isSyscallAllowed(Syscall.OPENAT))
                assertTrue(projected.policy.allowedFsReadPaths.any { Path.of(it.value).toRealPath() == input1.toRealPath() })
                assertTrue(projected.policy.allowedFsWritePaths.any { Path.of(it.value).normalize() == workDir.resolve("parent_out.txt").toRealPath().normalize() })
                assertTrue(projected.policy.allowedFsExecutePaths.any { Path.of(it.value).toRealPath().toString() == childReal })
                assertEquals(TcpPortPolicy.allow(port), projected.policy.tcpConnectPolicy)

                val onlineCompiled = result.toProcessSandboxSpec(spec)
                val offlineDoc = ProfileDocument.fromJson(result.toProfileDocumentJson())
                val offlineCompiled = offlineDoc.toProcessSandboxSpec(spec)
                assertEquals(onlineCompiled.spec, offlineCompiled.spec)
                val offlineSbobDoc = offlineDoc.toRuntimeProfile("t11-workload")
                assertEquals(sbobDoc.metadata, offlineSbobDoc.metadata)
                assertEquals(sbobDoc.spec.execs, offlineSbobDoc.spec.execs)
                assertEquals(sbobDoc.spec.syscalls, offlineSbobDoc.spec.syscalls)
                assertEquals(sbobDoc.spec.egress, offlineSbobDoc.spec.egress)
                assertEquals(
                    sbobDoc.spec.opens.filterNot { it.path.startsWith("/proc/") },
                    offlineSbobDoc.spec.opens.filterNot { it.path.startsWith("/proc/") },
                )
                assertEquals(
                    sbobDoc.spec.opens.first { it.path == "/proc/cpuinfo" },
                    offlineSbobDoc.spec.opens.first { it.path == "/proc/cpuinfo" },
                )
                val onlineProcFd = sbobDoc.spec.opens.firstOrNull { it.path == "/proc/self/fd" }
                if (onlineProcFd != null) {
                    val offlineProcFd = offlineSbobDoc.spec.opens.first { it.path.startsWith("/proc/") && it.path.endsWith("/fd") }
                    assertEquals(onlineProcFd.flags, offlineProcFd.flags)
                    assertEquals(onlineProcFd.processes, offlineProcFd.processes)
                }
                assertEquals(ProcAccess.BASIC_SYSINFO, onlineCompiled.spec.procAccess)
                assertEquals(ProcessNetworkPolicy.AllowTcpConnect(setOf(port)), onlineCompiled.spec.networkPolicy)
                assertTrue(onlineCompiled.toDsl().contains("MazewallProcess.builder("))

                // Closed-loop enforcement round-trip: re-run under real MazewallProcess confinement!
                acceptSingleLoopbackConnection { replayPort ->
                    val replaySpec =
                        MazewallProcess
                            .builder(parentBin, childBin.toString(), replayPort.toString())
                            .workingDir(workDir)
                            .allowReadOnly(*onlineCompiled.spec.readOnlyPaths.toTypedArray())
                            .allowReadWrite(*onlineCompiled.spec.readWritePaths.toTypedArray())
                            .allowExecutable(*onlineCompiled.spec.extraExecutables.toTypedArray())
                            .procAccess(onlineCompiled.spec.procAccess)
                            .networkPolicy(ProcessNetworkPolicy.AllowTcpConnect(setOf(replayPort)))
                            .env("T11_ENFORCED", "1")
                            .buildSpec()
                    val enforced = MazewallProcess.start(replaySpec)
                    try {
                        val exit = enforced.waitFor()
                        assertEquals(0, exit, "Enforced round-trip failed: ${enforced.errorStream.readAllBytes().toString(StandardCharsets.UTF_8)}")
                    } finally {
                        enforced.outputStream.close()
                        enforced.inputStream.close()
                        enforced.errorStream.close()
                    }
                }
            }
            assertTrue(expectedPort > 0)

            // Virtual Thread caller test
            val vtResult = CompletableFuture<ProfilingResult<SandboxedProcessOutcome>>()
            val vt =
                Thread.startVirtualThread {
                    try {
                        val simpleSpec =
                            MazewallProcess
                                .builder(parentBin, "--basic-only")
                                .workingDir(workDir)
                                .buildSpec()
                        vtResult.complete(MazewallProfiler.profileProcess(simpleSpec))
                    } catch (t: Throwable) {
                        vtResult.completeExceptionally(t)
                    }
                }
            vt.join(TimeUnit.SECONDS.toMillis(15))
            val vtOutcome = vtResult.get(5, TimeUnit.SECONDS)
            assertEquals(0, vtOutcome.value.exitCode)
            assertTrue(vtOutcome.coverage.complete)
            assertEquals(0, countHostSeccompNotifyFds())
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `T-11 io_uring DENY returns EPERM with complete BLOCKED coverage while ALLOW marks BLIND incomplete`() {
        val workDir = Files.createTempDirectory("mazewall-t11-uring")
        try {
            Files.writeString(workDir.resolve("input1.txt"), "one")
            Files.writeString(workDir.resolve("input2.txt"), "two")
            Files.createDirectories(workDir.resolve("scratch"))

            val preBlockedByOuterSeccomp = isIoUringPreBlockedByOuterSeccomp()
            val denySpec =
                MazewallProcess
                    .builder(parentBin, "--try-uring")
                    .workingDir(workDir)
                    .env("T11_EXPECT_URING_EPERM", "1")
                    .buildSpec()
            val denyRes = MazewallProfiler.profileProcess(denySpec)
            val denyStderr = denyRes.value.stderr.toString(StandardCharsets.UTF_8)
            assertEquals(
                0,
                denyRes.value.exitCode,
                "Child should observe EPERM on io_uring_setup under DENY; warnings=${denyRes.coverage.warnings} stderr=$denyStderr",
            )
            assertTrue(denyRes.coverage.complete)
            if (preBlockedByOuterSeccomp) {
                assertEquals(IoUringVisibility.DISABLED_FOR_HYBRID, denyRes.coverage.ioUring)
            } else {
                assertEquals(IoUringVisibility.BLOCKED, denyRes.coverage.ioUring)
                assertTrue(denyRes.coverage.warnings.any { "io_uring" in it })
            }

            val allowSpec =
                MazewallProcess
                    .builder(parentBin, "--try-uring")
                    .workingDir(workDir)
                    .env("T11_EXPECT_URING_EPERM", "0")
                    .buildSpec()
            val allowOpts = SubprocessProfileOptions.builder().ioUringMode(SubprocessIoUringMode.ALLOW).build()
            val allowRes = MazewallProfiler.profileProcess(allowSpec, allowOpts)
            if (preBlockedByOuterSeccomp) {
                assertEquals(IoUringVisibility.UNSEEN, allowRes.coverage.ioUring)
            } else {
                assertFalse(allowRes.coverage.complete)
                assertEquals(IoUringVisibility.BLIND, allowRes.coverage.ioUring)
                assertThrows(IncompleteProfileException::class.java) {
                    allowRes.toProcessSandboxSpec(allowSpec)
                }
            }
            assertEquals(0, countHostSeccompNotifyFds())
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `T-11 timeout kills process marks incomplete and leaks zero seccomp notify FDs`() {
        val workDir = Files.createTempDirectory("mazewall-t11-timeout")
        try {
            val sleepSpec = MazewallProcess.builder(parentBin, "--sleep").workingDir(workDir).buildSpec()
            val shortOpts =
                SubprocessProfileOptions
                    .builder()
                    .timeout(Duration.ofMillis(200))
                    .postExitDrainGrace(Duration.ofMillis(200))
                    .build()
            val timed = MazewallProfiler.profileProcess(sleepSpec, shortOpts)
            assertTrue(timed.value.timedOut)
            assertNull(timed.value.exitCode)
            assertFalse(timed.coverage.complete)
            assertEquals(0, countHostSeccompNotifyFds())
        } finally {
            workDir.toFile().deleteRecursively()
        }
    }

    private fun acceptSingleLoopbackConnection(block: (Int) -> Unit): Int {
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { server ->
            val port = server.localPort
            val received = CompletableFuture<String>()
            val acceptThread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .start {
                        try {
                            server.accept().use { sock ->
                                val msg = sock.getInputStream().readAllBytes().toString(StandardCharsets.UTF_8)
                                received.complete(msg)
                            }
                        } catch (e: Exception) {
                            received.completeExceptionally(e)
                        }
                    }
            block(port)
            acceptThread.join(5000)
            assertEquals("ping\n", received.get(5, TimeUnit.SECONDS))
            return port
        }
    }

    private fun isIoUringPreBlockedByOuterSeccomp(): Boolean {
        val status = runCatching { Files.readString(Path.of("/proc/self/status")) }.getOrNull() ?: return false
        val inFilterMode = status.lineSequence().any { it.startsWith("Seccomp:") && it.removePrefix("Seccomp:").trim() == "2" }
        if (!inFilterMode) return false
        val exitCode =
            ProcessBuilder(parentBin.toString(), "--probe-uring")
                .redirectErrorStream(true)
                .start()
                .waitFor()
        return exitCode == PROBE_URING_EPERM_EXIT_CODE
    }

    private fun countHostSeccompNotifyFds(): Int {
        val fdDir = Path.of("/proc/self/fd")
        if (!Files.isDirectory(fdDir)) return 0
        var count = 0
        Files.list(fdDir).use { stream ->
            val it = stream.iterator()
            while (it.hasNext()) {
                val entry = it.next()
                val target = runCatching { Files.readSymbolicLink(entry).toString() }.getOrNull()
                if (target != null && "seccomp notify" in target) {
                    count++
                }
            }
        }
        return count
    }

    private fun commandExists(cmd: String): Boolean {
        return ProcessBuilder("/usr/bin/env", "which", cmd).redirectErrorStream(true).start().waitFor() == 0
    }

    private fun compileBinary(
        compiler: String,
        source: Path,
        output: Path,
    ) {
        val p =
            ProcessBuilder(compiler, "-O1", source.toString(), "-o", output.toString())
                .redirectErrorStream(true)
                .start()
        val log = p.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertEquals(0, p.waitFor(), "Failed to compile $source: $log")
    }

    private companion object {
        private const val PROBE_URING_EPERM_EXIT_CODE = 42

        private val T11_PARENT_C =
            """
            #define _GNU_SOURCE
            #include <dirent.h>
            #include <errno.h>
            #include <fcntl.h>
            #include <linux/openat2.h>
            #include <stdio.h>
            #include <stdlib.h>
            #include <string.h>
            #include <sys/syscall.h>
            #include <sys/wait.h>
            #include <unistd.h>

            static void assert_no_seccomp_notify_fd(void) {
                DIR *d = opendir("/proc/self/fd");
                if (!d) _exit(10);
                struct dirent *ent;
                char buf[256];
                while ((ent = readdir(d)) != NULL) {
                    if (ent->d_name[0] == '.') continue;
                    char link_path[300];
                    snprintf(link_path, sizeof(link_path), "/proc/self/fd/%s", ent->d_name);
                    ssize_t n = readlink(link_path, buf, sizeof(buf) - 1);
                    if (n > 0) {
                        buf[n] = '\0';
                        if (strstr(buf, "seccomp notify") != NULL) {
                            fprintf(stderr, "Leaked seccomp notify FD %s -> %s\n", ent->d_name, buf);
                            _exit(11);
                        }
                    }
                }
                closedir(d);
            }

            static int read_cpuinfo(void) {
                int fd = open("/proc/cpuinfo", O_RDONLY);
                if (fd < 0) return -1;
                char buf[64];
                ssize_t n = read(fd, buf, sizeof(buf));
                close(fd);
                return n > 0 ? 0 : -1;
            }

            int main(int argc, char **argv) {
                if (getenv("T11_ENFORCED") != NULL) {
                    DIR *d = opendir("/proc/self/fd");
                    if (d != NULL || errno != EACCES) {
                        fprintf(stderr, "Expected EACCES on /proc/self/fd under BASIC_SYSINFO, got d=%p errno=%d\n", (void *)d, errno);
                        if (d != NULL) closedir(d);
                        return 10;
                    }
                } else {
                    assert_no_seccomp_notify_fd();
                }
                if (argc >= 2 && strcmp(argv[1], "--sleep") == 0) {
                    sleep(10);
                    return 0;
                }
                if (argc >= 2 && strcmp(argv[1], "--probe-uring") == 0) {
                    errno = 0;
                    long r = syscall(__NR_io_uring_setup, 0, NULL);
                    if (r >= 0) {
                        close((int)r);
                        return 0;
                    }
                    return errno == EPERM ? 42 : 0;
                }
                if (read_cpuinfo() != 0) {
                    perror("cpuinfo");
                    return 12;
                }
                if (argc >= 2 && strcmp(argv[1], "--basic-only") == 0) {
                    int out = openat(AT_FDCWD, "parent_out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                    if (out < 0) return 13;
                    write(out, "ok", 2);
                    close(out);
                    return 0;
                }
                if (argc >= 2 && strcmp(argv[1], "--try-uring") == 0) {
                    unsigned char params[128];
                    memset(params, 0, sizeof(params));
                    errno = 0;
                    long r = syscall(__NR_io_uring_setup, 4, params);
                    int saved = errno;
                    const char *expect = getenv("T11_EXPECT_URING_EPERM");
                    if (expect != NULL && strcmp(expect, "1") == 0) {
                        if (r >= 0 || saved != EPERM) {
                            fprintf(stderr, "Expected EPERM from io_uring_setup, got r=%ld errno=%d\n", r, saved);
                            return 14;
                        }
                    }
                    if (r >= 0) close((int)r);
                    return 0;
                }
                if (argc < 3) return 2;

                int fd1 = openat(AT_FDCWD, "input1.txt", O_RDONLY);
                if (fd1 < 0) { perror("openat input1"); return 20; }
                close(fd1);

                struct open_how how;
                memset(&how, 0, sizeof(how));
                how.flags = O_RDONLY;
                int fd2 = (int)syscall(__NR_openat2, AT_FDCWD, "input2.txt", &how, sizeof(how));
                if (fd2 < 0) { perror("openat2 input2"); return 21; }
                close(fd2);

                int p = openat(AT_FDCWD, "parent_out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (p < 0) { perror("openat parent_out"); return 22; }
                write(p, "parent\n", 7);
                close(p);

                int scratch = openat(AT_FDCWD, "scratch/temp.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (scratch >= 0) {
                    close(scratch);
                    unlinkat(AT_FDCWD, "scratch/temp.txt", 0);
                }

                pid_t pid = fork();
                if (pid < 0) { perror("fork"); return 23; }
                if (pid == 0) {
                    char *child_argv[] = { argv[1], argv[2], NULL };
                    execv(argv[1], child_argv);
                    _exit(127);
                }
                int status = 0;
                if (waitpid(pid, &status, 0) < 0) return 24;
                if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 25;
                return 0;
            }
            """.trimIndent()

        private val T11_CHILD_C =
            """
            #include <arpa/inet.h>
            #include <fcntl.h>
            #include <stdio.h>
            #include <stdlib.h>
            #include <string.h>
            #include <sys/socket.h>
            #include <unistd.h>

            int main(int argc, char **argv) {
                if (argc < 2) return 2;
                int port = atoi(argv[1]);
                int fd = open("child_out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (fd < 0) { perror("child open"); return 30; }
                write(fd, "child\n", 6);
                close(fd);

                int s = socket(AF_INET, SOCK_STREAM, 0);
                if (s < 0) { perror("child socket"); return 31; }
                struct sockaddr_in addr;
                memset(&addr, 0, sizeof(addr));
                addr.sin_family = AF_INET;
                addr.sin_port = htons((uint16_t)port);
                inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
                if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
                    perror("child connect");
                    close(s);
                    return 32;
                }
                const char *msg = "ping\n";
                write(s, msg, strlen(msg));
                close(s);
                return 0;
            }
            """.trimIndent()
    }
}
