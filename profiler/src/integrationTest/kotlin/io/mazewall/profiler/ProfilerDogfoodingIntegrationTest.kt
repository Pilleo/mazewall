@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ProcessPolicyBuilder
import io.mazewall.enforcer.api.ProcessSandboxSpec
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.close
import io.mazewall.platform.process.JavaAgentSelection
import io.mazewall.platform.process.JvmChildProcess
import io.mazewall.platform.process.JvmChildSpec
import io.mazewall.platform.process.RealProcessLauncher
import io.mazewall.platform.seccomp.BpfInstruction
import io.mazewall.platform.seccomp.BpfSimulator
import io.mazewall.platform.seccomp.SeccompNotification
import io.mazewall.platform.socket.PrivateUnixEndpoint
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.subprocess.ChildStdio
import io.mazewall.platform.subprocess.InheritedChildLaunchSpec
import io.mazewall.platform.subprocess.InheritedFdChildProcess
import io.mazewall.platform.subprocess.SubprocessEpollPoller
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallGroups
import io.mazewall.profiler.api.IoUringVisibility
import io.mazewall.profiler.api.MazewallProfiler
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.ScopedProfiler
import io.mazewall.profiler.compiler.BobCompiler
import io.mazewall.profiler.compiler.StraceLogParser
import io.mazewall.profiler.internal.engine.ProfilerPreparationMain
import io.mazewall.profiler.internal.engine.ProfilerPreparationProtocol
import io.mazewall.profiler.internal.engine.SeqpacketPreparationChild
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.TimeUnit

/**
 * Dogfooding integration checks verifying Mazewall's own policy assessment/simulation,
 * metamorphic profile-compile-enforce round-trips, child JVM capability ceilings,
 * differential `strace -f` parity, and leak-free `seccomp notify` descriptor handling.
 */
@EnabledIfLinuxAndSupported
class ProfilerDogfoodingIntegrationTest : BaseIntegrationTest() {
    @Test
    fun `ScopedProfiler verifies policy assessment and BPF simulation stay offline with zero io_uring`() {
        assumeTrue(ScopedProfiler.isSupported(), "ScopedProfiler (Layer 1) unavailable on this host")
        val arch = Arch.current()
        val sbob =
            ScopedProfiler.capture("mazewall-policy-assess-offline") {
                val policy = ProcessPolicyBuilder
                    .denyList()
                    .allowNonThreadClone()
                    .blockNetwork()
                    .build()
                val assessment = ContainedExecutors.assessOnProcess(policy)
                assertTrue(assessment.toString().isNotEmpty(), "Process assessment must return a summary")
                val state = ContainerState().withAppliedFilter(policy.definition)
                val verdict =
                    BpfSimulator.simulate(
                        listOf(BpfInstruction.Ret(SeccompAction.ACT_ALLOW)),
                        Syscall.SOCKET.numberFor(arch),
                        arch,
                    )
                assertEquals(NativeConstants.SECCOMP_RET_ALLOW, verdict)
                assertTrue(state.filterDepth == 1)
            }
        sbob.assertNoTcp()
        assertTrue(
            sbob.effects.none { it is SbobEffect.IoUringActivity },
            "Offline policy assessment must not touch io_uring: ${sbob.effects}",
        )
    }

    @Test
    fun `MazewallProfiler profileProcess on true binary satisfies structural BoB and FD invariants`() {
        val trueBin = findExecutable("/bin/true", "/usr/bin/true") ?: return
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must start with zero leaked seccomp notify FDs")

        val spec = MazewallProcess.builder(trueBin).buildSpec()
        val result = MazewallProfiler.profileProcess(spec)

        assertEquals(0, result.value.exitCode, "true binary must exit 0")
        assertTrue(result.coverage.complete, "Coverage must be complete: ${result.coverage.warnings}")
        assertTrue(
            result.behavior.connects.isEmpty(),
            "Hermetic /bin/true must not emit TCP connect endpoints: ${result.behavior.connects}",
        )
        assertTrue(
            result.behavior.syscalls.none { it in SyscallGroups.IO_URING },
            "Hermetic /bin/true must not invoke io_uring: ${result.behavior.syscalls}",
        )
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must end with zero leaked seccomp notify FDs")
    }

    @Test
    fun `metamorphic profile-compile-enforce passes benign workload and blocks adversarial probes`(
        @TempDir tempDir: Path,
    ) {
        val compiler = findCompiler()
        assumeTrue(compiler != null, "C compiler unavailable on host")
        val probeBin = compileProbeBinary(checkNotNull(compiler), tempDir)
        val workDir = Files.createDirectories(tempDir.resolve("work"))
        val allowedFile = Files.writeString(workDir.resolve("allowed.txt"), "allowed-content")
        val outputFile = workDir.resolve("output.txt")
        val secretFile = Files.writeString(tempDir.resolve("secret.txt"), "top-secret")
        val unallowedWriteFile = tempDir.resolve("escape-write.txt")

        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must start with zero leaked seccomp notify FDs")
        val baseSpec =
            MazewallProcess
                .builder(probeBin)
                .workingDir(workDir)
                .env("PROBE_MODE", "benign")
                .env("WORK_DIR", workDir.toString())
                .buildSpec()

        val result = MazewallProfiler.profileProcess(baseSpec)
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must end with zero leaked seccomp notify FDs")
        assertEquals(0, result.value.exitCode, "Benign probe stderr=${result.value.stderr.toString(StandardCharsets.UTF_8)}")
        assertTrue(result.coverage.complete, "Expected complete coverage: ${result.coverage.warnings}")
        assertEquals(IoUringVisibility.DISABLED_FOR_HYBRID, result.coverage.ioUring)
        assertTrue(
            result.behavior.opens.any { normalizedPath(it) == allowedFile.toRealPath() },
            "Expected allowed.txt in opens: ${result.behavior.opens}",
        )
        assertTrue(
            result.behavior.fsWritePaths.any { normalizedPath(it) == outputFile.toAbsolutePath().normalize() },
            "Expected output.txt in fsWritePaths: ${result.behavior.fsWritePaths}",
        )
        assertTrue(result.behavior.connects.isEmpty(), "Expected no TCP connects: ${result.behavior.connects}")

        val compiled = result.toProcessSandboxSpec(baseSpec)
        val offlineDoc = ProfileDocument.fromJson(result.toProfileDocumentJson())
        assertEquals(compiled.spec, offlineDoc.toProcessSandboxSpec(baseSpec).spec)

        // Benign replay under compiled policy must succeed.
        assertEquals(0, runEnforcedProbe(probeBin, workDir, compiled.spec, mapOf("PROBE_MODE" to "benign", "WORK_DIR" to workDir.toString())))

        // Adversarial probes under the exact same compiled policy must all be blocked (exit 0).
        val adversarialEnv =
            mapOf(
                "WORK_DIR" to workDir.toString(),
                "SECRET_PATH" to secretFile.toString(),
                "UNALLOWED_WRITE_PATH" to unallowedWriteFile.toString(),
            )
        for (mode in listOf("read_secret", "write_outside", "tcp_connect", "exec_unobserved")) {
            val exitCode = runEnforcedProbe(probeBin, workDir, compiled.spec, adversarialEnv + ("PROBE_MODE" to mode))
            assertEquals(0, exitCode, "Adversarial probe '$mode' was not blocked by compiled policy")
        }
        assertFalse(Files.exists(unallowedWriteFile), "unallowed write file must never be created")
    }

    @Test
    fun `negative capability ceilings hold when profiling ProfilerPreparationMain and SocketHelperMain`() {
        verifyProfilerPreparationCeilings()
        verifySocketHelperCeilings()
    }

    @Test
    fun `differential strace -f cross-check matches profileProcess opens, writes, execs, and TCP connects`(
        @TempDir tempDir: Path,
    ) {
        val compiler = findCompiler()
        val trueBin = findExecutable("/bin/true", "/usr/bin/true")
        assumeTrue(commandExists("strace"), "strace not installed on host")
        assumeTrue(compiler != null && trueBin != null, "C compiler or /bin/true unavailable on host")

        val probeBin = compileProbeBinary(checkNotNull(compiler), tempDir)
        val trueReal = checkNotNull(trueBin).toRealPath()
        val workDir = Files.createDirectories(tempDir.resolve("diff-work"))
        val allowedFile = Files.writeString(workDir.resolve("allowed.txt"), "diff-allowed")
        val outputFile = workDir.resolve("output.txt")
        val straceLog = tempDir.resolve("strace.log")

        val profilePort =
            acceptSingleLoopbackConnection { port ->
                val spec =
                    MazewallProcess
                        .builder(probeBin)
                        .workingDir(workDir)
                        .env("PROBE_MODE", "benign")
                        .env("WORK_DIR", workDir.toString())
                        .env("RUN_EXEC", "1")
                        .env("TRUE_BIN", trueReal.toString())
                        .env("CONNECT_PORT", port.toString())
                        .buildSpec()
                val result = MazewallProfiler.profileProcess(spec)
                assertEquals(0, result.value.exitCode, "profiled probe failed: ${result.value.stderr.toString(StandardCharsets.UTF_8)}")
                assertTrue(result.coverage.complete, "Expected complete coverage: ${result.coverage.warnings}")
                result.behavior
            }

        val straceBehavior =
            acceptSingleLoopbackConnection { port ->
                runUnderStrace(probeBin, workDir, straceLog, trueReal, port)
                val observations = StraceLogParser.parse(Files.readString(straceLog))
                BobCompiler.compileObservations(observations)
            }

        val workReal = workDir.toRealPath()
        val profiledOpens = workDirPaths(profilePort.first.opens, workReal)
        val straceOpens = workDirPaths(straceBehavior.first.opens, workReal)
        assertEquals(straceOpens, profiledOpens, "Workload open paths diverged between strace -f and profileProcess")
        assertTrue(allowedFile.toRealPath() in profiledOpens, "allowed.txt missing from profiled opens")

        val profiledWrites = workDirPaths(profilePort.first.fsWritePaths, workReal)
        val straceWrites = workDirPaths(straceBehavior.first.fsWritePaths, workReal)
        assertEquals(straceWrites, profiledWrites, "Workload write paths diverged between strace -f and profileProcess")
        assertTrue(outputFile.toAbsolutePath().normalize() in profiledWrites, "output.txt missing from profiled writes")

        assertTrue(profilePort.first.execs.any { normalizedPath(it) == trueReal }, "Expected $trueReal in profiled execs")
        assertTrue(straceBehavior.first.execs.any { normalizedPath(it) == trueReal }, "Expected $trueReal in strace execs")
        assertTrue(NetworkEndpoint("127.0.0.1", profilePort.second) in profilePort.first.connects, "Expected TCP connect in profiled connects")
        assertTrue(NetworkEndpoint("127.0.0.1", straceBehavior.second) in straceBehavior.first.connects, "Expected TCP connect in strace connects")
    }

    private fun verifyProfilerPreparationCeilings() {
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must start with zero leaked seccomp notify FDs")
        val cmd =
            JvmChildProcess.commandLine(
                JvmChildSpec(
                    PreparationDogfoodDriver::class.java.name,
                    classpath = System.getProperty("java.class.path"),
                    javaAgents = JavaAgentSelection.None,
                    extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS,
                ),
            )
        val spec =
            MazewallProcess
                .builder(Path.of(cmd[0]), *cmd.drop(1).toTypedArray())
                .buildSpec()
        val result = MazewallProfiler.profileProcess(spec)
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must end with zero leaked seccomp notify FDs")
        assertEquals(0, result.value.exitCode, "ProfilerPreparationMain stderr=${result.value.stderr.toString(StandardCharsets.UTF_8)}")
        assertTrue(result.coverage.drainComplete, "ProfilerPreparationMain drain must complete")
        assertEquals(IoUringVisibility.DISABLED_FOR_HYBRID, result.coverage.ioUring)
        assertNegativeCeilings("ProfilerPreparationMain", result.behavior)
    }

    private fun verifySocketHelperCeilings() {
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must start with zero leaked seccomp notify FDs")
        val cmd =
            JvmChildProcess.commandLine(
                JvmChildSpec(
                    SocketHelperDogfoodDriver::class.java.name,
                    classpath = System.getProperty("java.class.path"),
                    javaAgents = JavaAgentSelection.None,
                    extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS,
                ),
            )
        val spec =
            MazewallProcess
                .builder(Path.of(cmd[0]), *cmd.drop(1).toTypedArray())
                .buildSpec()
        val result = MazewallProfiler.profileProcess(spec)
        assertEquals(0, countHostSeccompNotifyFds(), "Host JVM must end with zero leaked seccomp notify FDs")
        assertEquals(0, result.value.exitCode, "SocketHelperMain stderr=${result.value.stderr.toString(StandardCharsets.UTF_8)}")
        assertTrue(result.coverage.drainComplete, "SocketHelperMain drain must complete")
        assertEquals(IoUringVisibility.DISABLED_FOR_HYBRID, result.coverage.ioUring)
        // SocketHelperLegacy locks PR_SET_DUMPABLE=0, so non-root process_vm_readv returns VmReadDenied after sealing.
        val unexpectedWarnings =
            result.coverage.warnings.filterNot { warning ->
                warning == "one or more path-bearing events did not fully resolve a path" ||
                    warning.contains("VmReadDenied")
            }
        assertTrue(unexpectedWarnings.isEmpty(), "Unexpected coverage warnings on SocketHelperMain: $unexpectedWarnings")
        assertNegativeCeilings("SocketHelperMain", result.behavior)
    }

    private fun assertNegativeCeilings(
        name: String,
        behavior: io.mazewall.profiler.api.BillOfBehavior,
    ) {
        val tcpConnects = behavior.connects.filterNot { it.host.startsWith("unix:") }
        assertTrue(tcpConnects.isEmpty(), "$name must not emit TCP connects: $tcpConnects")
        assertTrue(behavior.syscalls.none { it in SyscallGroups.IO_URING }, "$name must not use io_uring: ${behavior.syscalls}")
        val unexpectedWrites = behavior.fsWritePaths.filterNot { it.startsWith("/dev/") || it == "/proc/self/coredump_filter" }
        assertTrue(unexpectedWrites.isEmpty(), "$name must not write outside /dev/ or /proc/self/coredump_filter: $unexpectedWrites")
        assertTrue(behavior.execs.size <= 1, "$name must not spawn child executables: ${behavior.execs}")
    }

    private fun runEnforcedProbe(
        probeBin: Path,
        workDir: Path,
        compiledSpec: ProcessSandboxSpec,
        env: Map<String, String>,
    ): Int {
        val builder =
            MazewallProcess
                .builder(probeBin)
                .workingDir(workDir)
                .allowReadOnly(*compiledSpec.readOnlyPaths.toTypedArray())
                .allowReadWrite(*compiledSpec.readWritePaths.toTypedArray())
                .allowExecutable(*compiledSpec.extraExecutables.toTypedArray())
                .procAccess(compiledSpec.procAccess)
                .networkPolicy(compiledSpec.networkPolicy)
        env.forEach { (k, v) -> builder.env(k, v) }
        val proc = MazewallProcess.start(builder.buildSpec())
        return try {
            val stderr = proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8)
            val exit = proc.waitFor()
            if (exit != 0) {
                System.err.println("Enforced probe mode=${env["PROBE_MODE"]} exit=$exit stderr=$stderr")
            }
            exit
        } finally {
            proc.outputStream.close()
            proc.inputStream.close()
            proc.errorStream.close()
        }
    }

    private fun runUnderStrace(
        probeBin: Path,
        workDir: Path,
        straceLog: Path,
        trueReal: Path,
        port: Int,
    ) {
        val pb =
            ProcessBuilder(
                "strace",
                "-f",
                "-s",
                "4096",
                "-e",
                "trace=open,openat,openat2,execve,execveat,connect",
                "-o",
                straceLog.toString(),
                probeBin.toString(),
            ).directory(workDir.toFile())
        pb.environment()["PROBE_MODE"] = "benign"
        pb.environment()["WORK_DIR"] = workDir.toString()
        pb.environment()["RUN_EXEC"] = "1"
        pb.environment()["TRUE_BIN"] = trueReal.toString()
        pb.environment()["CONNECT_PORT"] = port.toString()
        val proc = pb.start()
        val exit =
            try {
                proc.inputStream.readAllBytes()
                proc.errorStream.readAllBytes()
                proc.waitFor()
            } finally {
                proc.outputStream.close()
                proc.inputStream.close()
                proc.errorStream.close()
            }
        assertEquals(0, exit, "strace run failed with exit=$exit")
    }

    private fun <T> acceptSingleLoopbackConnection(action: (Int) -> T): Pair<T, Int> {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            val port = server.localPort
            val acceptThread =
                Thread.ofPlatform().daemon(true).name("dogfood-tcp-accept").start {
                    try {
                        server.accept().use { socket -> socket.getInputStream().readAllBytes() }
                    } catch (_: Exception) {
                        // Server closed on exit.
                    }
                }
            return try {
                action(port) to port
            } finally {
                server.close()
                acceptThread.join(TimeUnit.SECONDS.toMillis(JOIN_TIMEOUT_SECONDS))
            }
        }
    }

    private fun compileProbeBinary(
        compiler: String,
        tempDir: Path,
    ): Path {
        val src = tempDir.resolve("dogfood_probe.c")
        val bin = tempDir.resolve("dogfood_probe")
        Files.writeString(src, DOGFOOD_PROBE_C)
        val proc = ProcessBuilder(compiler, "-O1", "-o", bin.toString(), src.toString()).start()
        val stderr = proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertEquals(0, proc.waitFor(), "Probe compilation failed: $stderr")
        return bin
    }

    private fun workDirPaths(
        rawPaths: Set<String>,
        workReal: Path,
    ): Set<Path> =
        rawPaths
            .mapNotNull(::normalizedPath)
            .filter { it.startsWith(workReal) }
            .toSet()

    private fun normalizedPath(raw: String): Path? =
        try {
            val path = Path.of(raw)
            if (Files.exists(path)) path.toRealPath() else path.toAbsolutePath().normalize()
        } catch (_: Exception) {
            null
        }

    private fun findCompiler(): String? = listOf("clang", "gcc", "cc").firstOrNull(::commandExists)

    private fun findExecutable(vararg candidates: String): Path? =
        candidates
            .map(Path::of)
            .firstOrNull { Files.isExecutable(it) }

    private fun commandExists(command: String): Boolean =
        try {
            val proc = ProcessBuilder("which", command).start()
            proc.waitFor() == 0
        } catch (_: Exception) {
            false
        }

    private fun countHostSeccompNotifyFds(): Int {
        val fdDir = Path.of("/proc/self/fd")
        if (!Files.isDirectory(fdDir)) return 0
        return Files.list(fdDir).use { stream ->
            stream
                .map { entry ->
                    try {
                        Files.readSymbolicLink(entry).toString()
                    } catch (_: Exception) {
                        ""
                    }
                }.filter { it.contains("seccomp_notify") }
                .count()
                .toInt()
        }
    }

    private companion object {
        const val JOIN_TIMEOUT_SECONDS = 5L

        val DOGFOOD_PROBE_C =
            """
            #include <arpa/inet.h>
            #include <errno.h>
            #include <fcntl.h>
            #include <netinet/in.h>
            #include <stdio.h>
            #include <stdlib.h>
            #include <string.h>
            #include <sys/socket.h>
            #include <sys/wait.h>
            #include <unistd.h>

            static int denied_errno(int err) {
                return err == EACCES || err == EPERM;
            }

            static int run_benign(void) {
                const char *work = getenv("WORK_DIR");
                if (!work) return 10;
                char allowed[1024], output[1024];
                snprintf(allowed, sizeof(allowed), "%s/allowed.txt", work);
                snprintf(output, sizeof(output), "%s/output.txt", work);

                int fd = open(allowed, O_RDONLY);
                if (fd < 0) return 11;
                char buf[64];
                ssize_t n = read(fd, buf, sizeof(buf));
                close(fd);
                if (n < 0) return 12;

                int out = open(output, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                if (out < 0) return 13;
                if (write(out, buf, (size_t)n) != n) { close(out); return 14; }
                close(out);

                if (getenv("RUN_EXEC")) {
                    const char *tbin = getenv("TRUE_BIN") ? getenv("TRUE_BIN") : "/bin/true";
                    pid_t pid = fork();
                    if (pid == 0) {
                        char *const argv[] = {(char *)tbin, NULL};
                        execve(tbin, argv, NULL);
                        _exit(127);
                    }
                    if (pid < 0) return 15;
                    int status = 0;
                    waitpid(pid, &status, 0);
                    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return 16;
                }

                const char *port_str = getenv("CONNECT_PORT");
                if (port_str) {
                    int s = socket(AF_INET, SOCK_STREAM, 0);
                    if (s < 0) return 17;
                    struct sockaddr_in addr;
                    memset(&addr, 0, sizeof(addr));
                    addr.sin_family = AF_INET;
                    addr.sin_port = htons((uint16_t)atoi(port_str));
                    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(s); return 18; }
                    const char *msg = "ok";
                    (void)write(s, msg, 2);
                    close(s);
                }
                return 0;
            }

            int main(void) {
                const char *mode = getenv("PROBE_MODE");
                if (!mode || strcmp(mode, "benign") == 0) {
                    return run_benign();
                }
                if (strcmp(mode, "read_secret") == 0) {
                    const char *path = getenv("SECRET_PATH");
                    int fd = open(path, O_RDONLY);
                    if (fd >= 0) { close(fd); return 41; }
                    return denied_errno(errno) ? 0 : 51;
                }
                if (strcmp(mode, "write_outside") == 0) {
                    const char *path = getenv("UNALLOWED_WRITE_PATH");
                    int fd = open(path, O_WRONLY | O_CREAT, 0600);
                    if (fd >= 0) { close(fd); return 42; }
                    return denied_errno(errno) ? 0 : 52;
                }
                if (strcmp(mode, "tcp_connect") == 0) {
                    int s = socket(AF_INET, SOCK_STREAM, 0);
                    if (s < 0) return denied_errno(errno) ? 0 : 53;
                    struct sockaddr_in addr;
                    memset(&addr, 0, sizeof(addr));
                    addr.sin_family = AF_INET;
                    addr.sin_port = htons(1);
                    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
                    int err = errno;
                    close(s);
                    if (rc == 0) return 43;
                    return denied_errno(err) ? 0 : 53;
                }
                if (strcmp(mode, "exec_unobserved") == 0) {
                    char *const argv[] = {"/bin/true", NULL};
                    execve("/bin/true", argv, NULL);
                    return denied_errno(errno) ? 0 : 54;
                }
                return 99;
            }
            """.trimIndent()
    }
}

internal object PreparationDogfoodDriver {
    private const val EXIT_WAIT_MILLIS = 10_000L
    private const val GETPID_ARG_COUNT = 6

    @JvmStatic
    fun main(args: Array<String>) {
        val engine = LinuxNative.snapshot()
        val cmd =
            JvmChildProcess.commandLine(
                JvmChildSpec(
                    ProfilerPreparationMain::class.java.name,
                    mainArgs = listOf(ProfilerPreparationMain.FD3_SEQPACKET_ARG),
                    classpath = System.getProperty("java.class.path"),
                    javaAgents = JavaAgentSelection.None,
                    extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS + "-Xint",
                ),
            )
        val handle =
            InheritedFdChildProcess.spawnSeqpacket(
                engine = engine,
                poller = SubprocessEpollPoller.shared(),
                spec =
                    InheritedChildLaunchSpec(
                        executablePath = cmd[0],
                        argv = cmd,
                        stderr = ChildStdio.DevNull,
                    ),
            )
        val child = SeqpacketPreparationChild(engine, handle)
        try {
            val notification = SeccompNotification(1L, 1, 0, Arch.current()[Syscall.GETPID], LongArray(GETPID_ARG_COUNT))
            val request = ProfilerPreparationProtocol.Request(notification, "GETPID")
            val event = child.sendAndReceive(request)
            check(event.syscallName == "GETPID") { "Unexpected response syscall: ${event.syscallName}" }
            child.retire()
            val exitCode = handle.awaitExit(EXIT_WAIT_MILLIS)
            check(exitCode == 0) { "ProfilerPreparationMain exited with $exitCode" }
        } finally {
            child.retire()
        }
    }
}

internal object SocketHelperDogfoodDriver {
    private const val EXIT_WAIT_MILLIS = 10_000L

    @JvmStatic
    fun main(args: Array<String>) {
        val engine = LinuxNative.snapshot()
        val parentPid = ProcessHandle.current().pid().toString()
        val cmd =
            JvmChildProcess.commandLine(
                JvmChildSpec(
                    "io.mazewall.enforcer.internal.supervisor.SocketHelperMain",
                    mainArgs = listOf("--fd3", parentPid),
                    classpath = System.getProperty("java.class.path"),
                    javaAgents = JavaAgentSelection.None,
                    extraJvmArgs = JvmChildProcess.HARDENED_DAEMON_JVM_ARGS,
                ),
            )
        val handle =
            InheritedFdChildProcess.spawnStream(
                engine = engine,
                poller = SubprocessEpollPoller.shared(),
                spec =
                    InheritedChildLaunchSpec(
                        executablePath = cmd[0],
                        argv = cmd,
                        stdin = ChildStdio.Pipe,
                        stdout = ChildStdio.Pipe,
                        stderr = ChildStdio.DevNull,
                    ),
            )
        try {
            // Closing stdin triggers EOF in SocketHelperMain.serveLegacy after Seccomp sealing.
            handle.stdinStream?.close()
            val exitCode = handle.awaitExit(EXIT_WAIT_MILLIS)
            check(exitCode == 0) { "SocketHelperMain exited with $exitCode" }
        } finally {
            handle.closeAllStreams()
        }
    }
}
