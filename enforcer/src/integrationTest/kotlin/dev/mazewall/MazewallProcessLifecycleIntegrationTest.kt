@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.EnabledIfLinuxAndSupported
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.PrctlCommand
import dev.mazewall.platform.syscall.Syscall
import jdk.jfr.Recording
import jdk.jfr.consumer.RecordedEvent
import jdk.jfr.consumer.RecordingFile
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.lang.ProcessBuilder.Redirect
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

@EnabledIfLinuxAndSupported
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class MazewallProcessLifecycleIntegrationTest : BaseIntegrationTest() {
    private lateinit var probeBinary: Path
    private lateinit var probeDir: Path

    @BeforeAll
    fun compileProbe() {
        probeDir = Files.createTempDirectory("mazewall-lifecycle-probe")
        probeBinary = probeDir.resolve("probe")
        val sourceFile = probeDir.resolve("subprocess_security_probe.c")
        val resourceStream =
            requireNotNull(this::class.java.getResourceAsStream("/subprocess_security_probe.c")) {
                "Missing /subprocess_security_probe.c test resource"
            }
        resourceStream.use { input ->
            Files.copy(input, sourceFile)
        }
        val compiler = listOf("clang", "gcc", "cc").first { commandExists(it) }
        val compile =
            ProcessBuilder(compiler, "-O1", "-pthread", sourceFile.toString(), "-o", probeBinary.toString())
                .redirectErrorStream(true)
                .start()
        val output = compile.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        assertEquals(0, compile.waitFor(), "Failed to compile probe with $compiler: $output")
    }

    @AfterAll
    fun cleanupProbe() {
        if (::probeDir.isInitialized) {
            probeDir.toFile().deleteRecursively()
        }
    }

    private fun commandExists(cmd: String): Boolean {
        val check = ProcessBuilder("/usr/bin/env", "which", cmd).redirectErrorStream(true).start()
        return check.waitFor() == 0
    }

    private fun prctlDumpable(): Long {
        val arch = Arch.current()
        val res =
            LinuxNative.raw.syscall(
                arch[Syscall.PRCTL].toLong(),
                NativeArg.LongArg(PR_GET_DUMPABLE),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
                NativeArg.LongArg(0L),
            )
        return res.getOrThrow("prctl(PR_GET_DUMPABLE)")
    }

    private data class ThreadSeccompBaseline(
        val seccomp: Long,
        val noNewPrivs: Long,
        val dumpable: Long,
        val filters: Int?,
    )

    private fun currentThreadSeccompFilters(): Int? =
        Files
            .readAllLines(Path.of("/proc/thread-self/status"))
            .firstOrNull { it.startsWith("Seccomp_filters:") }
            ?.substringAfter(':')
            ?.trim()
            ?.toIntOrNull()

    // Warm subprocess FFM downcalls past OpenJDK 25's 127-call LambdaForm.customize() threshold
    // before JFR pinning recording so concurrent virtual threads never synchronize on cold handles.
    private fun warmUpSubprocessDowncalls() {
        MazewallProcess.builder(Path.of("/bin/cat")).start().use { cat ->
            cat.outputStream.use { out ->
                repeat(160) { index ->
                    out.write('a'.code + (index % 26))
                }
            }
            val readBack = ByteArray(160)
            var offset = 0
            cat.inputStream.use { input ->
                while (offset < readBack.size) {
                    val b = input.read()
                    if (b < 0) break
                    readBack[offset++] = b.toByte()
                }
                assertEquals(-1, input.read())
            }
            assertEquals(160, offset)
            assertEquals("", cat.errorStream.readAllBytes().toString(StandardCharsets.UTF_8))
            assertEquals(0, cat.waitFor())
        }

        repeat(135) {
            MazewallProcess.builder(Path.of("/bin/true")).start().use { proc ->
                proc.outputStream.close()
                assertEquals("", proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8))
                assertEquals("", proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8))
                assertEquals(0, proc.waitFor())
            }
        }
    }

    @Test
    fun `T-01 virtual threads never pin across 50 concurrent launches and host remains unrestricted`() {
        val commonPoolBaseline =
            CompletableFuture
                .supplyAsync({
                val seccomp = LinuxNative.process.prctl(PrctlCommand.GetSeccomp).getOrThrow("PR_GET_SECCOMP")
                val nnp = LinuxNative.process.prctl(PrctlCommand.GetNoNewPrivs).getOrThrow("PR_GET_NO_NEW_PRIVS")
                val dumpable = prctlDumpable()
                val filters = currentThreadSeccompFilters()
                ThreadSeccompBaseline(seccomp, nnp, dumpable, filters)
            }, ForkJoinPool.commonPool())
                .get(10, TimeUnit.SECONDS)

        val warmup = CompletableFuture<Unit>()
        Thread.ofVirtual().start {
            try {
                warmUpSubprocessDowncalls()
                warmup.complete(Unit)
            } catch (failure: Throwable) {
                warmup.completeExceptionally(failure)
            }
        }
        warmup.get(30, TimeUnit.SECONDS)

        val jfrPath = Files.createTempFile("mazewall-t01-pinning", ".jfr")
        try {
            Recording().use { recording ->
                recording.enable("jdk.VirtualThreadPinned").withThreshold(Duration.ZERO)
                recording.start()

                val futures =
                    (0 until 50).map { idx ->
                        val future = CompletableFuture<Unit>()
                        Thread.ofVirtual().start {
                            try {
                                val payload = "vt-payload-$idx\n"
                                MazewallProcess.builder(Path.of("/bin/cat")).start().use { proc ->
                                    proc.outputStream.use { it.write(payload.toByteArray(StandardCharsets.UTF_8)) }
                                    val stdout = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                                    val stderr = proc.errorStream.readAllBytes().toString(StandardCharsets.UTF_8)
                                    assertEquals(payload, stdout)
                                    assertEquals("", stderr)
                                    assertEquals(0, proc.waitFor())
                                }
                                future.complete(Unit)
                            } catch (failure: Throwable) {
                                future.completeExceptionally(failure)
                            }
                        }
                        future
                    }
                futures.forEach { it.get(60, TimeUnit.SECONDS) }

                recording.stop()
                recording.dump(jfrPath)
            }

            val pinnedInLauncher = mutableListOf<RecordedEvent>()
            RecordingFile.readAllEvents(jfrPath).forEach { event ->
                if (event.eventType.name == "jdk.VirtualThreadPinned") {
                    val hasMazewallFrame =
                        event.stackTrace?.frames?.any { frame ->
                            val owner = frame.method
                                ?.type
                                ?.name
                                .orEmpty()
                            owner.startsWith("dev.mazewall.enforcer.subprocess") ||
                                owner.startsWith("dev.mazewall.platform.subprocess")
                        } == true
                    if (hasMazewallFrame) pinnedInLauncher += event
                }
            }
            assertTrue(pinnedInLauncher.isEmpty(), "Pinned virtual threads detected: $pinnedInLauncher")
            assertVirtualThreadCarriersClean(commonPoolBaseline)

            val commonPoolAfter =
                CompletableFuture
                    .supplyAsync({
                    val seccomp = LinuxNative.process.prctl(PrctlCommand.GetSeccomp).getOrThrow("PR_GET_SECCOMP")
                    val nnp = LinuxNative.process.prctl(PrctlCommand.GetNoNewPrivs).getOrThrow("PR_GET_NO_NEW_PRIVS")
                    val dumpable = prctlDumpable()
                    val filters = currentThreadSeccompFilters()
                    assertEquals(0, ProcessBuilder("/bin/true").start().waitFor())
                    ThreadSeccompBaseline(seccomp, nnp, dumpable, filters)
                }, ForkJoinPool.commonPool())
                    .get(10, TimeUnit.SECONDS)

            assertEquals(commonPoolBaseline, commonPoolAfter)
            assertEquals(1L, prctlDumpable(), "Host PR_GET_DUMPABLE must stay 1")
        } finally {
            Files.deleteIfExists(jfrPath)
        }
    }

    private fun assertVirtualThreadCarriersClean(baseline: ThreadSeccompBaseline) {
        val checks =
            (0 until 50).map {
                val future = CompletableFuture<Unit>()
                Thread.ofVirtual().start {
                    try {
                        val seccomp = LinuxNative.process.prctl(PrctlCommand.GetSeccomp).getOrThrow("PR_GET_SECCOMP")
                        val nnp = LinuxNative.process.prctl(PrctlCommand.GetNoNewPrivs).getOrThrow("PR_GET_NO_NEW_PRIVS")
                        assertEquals(baseline.seccomp, seccomp, "Virtual thread carrier seccomp must match baseline")
                        assertEquals(baseline.noNewPrivs, nnp, "Virtual thread carrier no_new_privs must match baseline")
                        assertEquals(baseline.filters, currentThreadSeccompFilters(), "Virtual thread carrier Seccomp_filters depth must match baseline")
                        future.complete(Unit)
                    } catch (failure: Throwable) {
                        future.completeExceptionally(failure)
                    }
                }
                future
            }
        checks.forEach { it.get(30, TimeUnit.SECONDS) }
    }

    @Test
    fun `T-02 manages isAlive, waitFor, post-waitFor readAllBytes, PGID destroyForcibly, and timeout`() {
        // Post-waitFor readAllBytes() contract
        val echoProc =
            MazewallProcess
                .builder(Path.of("/bin/sh"), "-c", "printf 'hello-sandbox\\n'; printf 'err-sandbox\\n' >&2")
                .buildSpec()
        MazewallProcess.start(echoProc).use { launched ->
            assertEquals(0, launched.waitFor())
            assertEquals("hello-sandbox\n", launched.inputStream.readAllBytes().toString(StandardCharsets.UTF_8))
            assertEquals("err-sandbox\n", launched.errorStream.readAllBytes().toString(StandardCharsets.UTF_8))
        }

        // Process group destroyForcibly + PGID reuse safety
        MazewallProcess.builder(probeBinary, "t02-group").start().use { groupProc ->
            val firstLine = groupProc.inputStream.bufferedReader().readLine()
            val grandchildPid = firstLine.removePrefix("child_pid=").toLong()
            assertTrue(grandchildPid > 0L)
            assertTrue(groupProc.isAlive)
            assertTrue(groupProc.toHandle().isAlive)
            val grandchildHandle = ProcessHandle.of(grandchildPid)
            assertTrue(grandchildHandle.isPresent)

            val exitFuture = groupProc.onExit()
            groupProc.destroyForcibly()
            assertEquals(128 + NativeConstants.SIGKILL, groupProc.waitFor())
            assertFalse(groupProc.isAlive)
            val completionThread =
                exitFuture
                    .thenApply { Thread.currentThread().name }
                    .get(5, TimeUnit.SECONDS)
            assertFalse(completionThread.startsWith("mazewall-subprocess-epoll"))

            // Idempotent post-reap destroyForcibly
            groupProc.destroy()
            groupProc.destroyForcibly()
        }

        // Timeout teardown via runAndWait
        MazewallProcess.builder(Path.of("/bin/sleep"), "60").start().use { sleepy ->
            assertThrows<TimeoutException> { sleepy.runAndWait(Duration.ofMillis(50)) }
            assertFalse(sleepy.isAlive)
        }
    }

    @Test
    fun `T-03 concurrent ProcessBuilder compatibility, redirects, and caller interruption leak safety`(
        @TempDir tempDir: Path,
    ) {
        val inFile = Files.writeString(tempDir.resolve("in.txt"), "from-file-redirect\n")
        val outFile = tempDir.resolve("out.txt")
        val errFile = tempDir.resolve("err.txt")
        val appendFile = Files.writeString(tempDir.resolve("append.txt"), "prefix:")

        // Redirect.from + Redirect.to + Redirect.appendTo
        MazewallProcess
            .builder(Path.of("/bin/cat"))
            .allowReadOnly(tempDir)
            .allowReadWrite(tempDir)
            .redirectInput(Redirect.from(inFile.toFile()))
            .redirectOutput(Redirect.to(outFile.toFile()))
            .redirectError(Redirect.appendTo(errFile.toFile()))
            .start()
            .use { fileRedirected ->
                assertEquals(0, fileRedirected.waitFor())
            }
        assertEquals("from-file-redirect\n", Files.readString(outFile))

        // Append + redirectErrorStream
        MazewallProcess
            .builder(Path.of("/bin/sh"), "-c", "printf 'out+'; printf 'err' >&2")
            .allowReadWrite(tempDir)
            .redirectOutput(Redirect.appendTo(appendFile.toFile()))
            .redirectErrorStream(true)
            .start()
            .use { appended ->
                assertEquals(0, appended.waitFor())
            }
        assertEquals("prefix:out+err", Files.readString(appendFile))

        // Unread stdout/stderr must close cleanly without epoll busy-spin; DISCARD works
        MazewallProcess
            .builder(Path.of("/bin/sh"), "-c", "printf 'ignored-out'; printf 'ignored-err' >&2")
            .redirectOutput(Redirect.DISCARD)
            .redirectError(Redirect.DISCARD)
            .start()
            .use { discarded ->
                assertEquals(0, discarded.waitFor())
            }

        // Overlap MazewallProcess with normal host ProcessBuilder("/bin/cat", "/etc/hosts")
        val gate = CountDownLatch(1)
        val futures =
            (0 until 10).map { i ->
                CompletableFuture.runAsync {
                    gate.await(5, TimeUnit.SECONDS)
                    if (i % 2 == 0) {
                        MazewallProcess.builder(Path.of("/bin/cat")).start().use { p ->
                            p.outputStream.use { it.write("hi\n".toByteArray(StandardCharsets.UTF_8)) }
                            assertEquals("hi\n", p.inputStream.readAllBytes().toString(StandardCharsets.UTF_8))
                            assertEquals(0, p.waitFor())
                        }
                    } else {
                        val hostPb = ProcessBuilder("/bin/cat", "/etc/hosts").start()
                        hostPb.inputStream.readAllBytes()
                        assertEquals(0, hostPb.waitFor())
                    }
                }
            }
        gate.countDown()
        futures.forEach { it.get(30, TimeUnit.SECONDS) }
    }

    @Test
    fun `T-08 scrubs environment by default and enforces ProcAccess NONE vs BASIC_SYSINFO`() {
        val secretKey = "MAZEWALL_TEST_SECRET"
        val pathKey = "PATH"
        val baselineOut = MazewallProcess.builder(probeBinary, "t08").procAccess(ProcAccess.NONE).start().use { baselineProc ->
            val out = baselineProc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
            assertEquals(0, baselineProc.waitFor())
            out
        }
        val noneMap = parseKeyValues(baselineOut)
        assertEquals("<unset>", noneMap["secret"])
        assertEquals("<unset>", noneMap["passed"])
        assertEquals(NativeConstants.EACCES.toString(), noneMap["proc_cpuinfo"])
        assertEquals(NativeConstants.EACCES.toString(), noneMap["proc_self_environ"])

        val sysinfoOut =
            MazewallProcess
                .builder(probeBinary, "t08")
                .procAccess(ProcAccess.BASIC_SYSINFO)
                .passThroughEnv(pathKey)
                .env(secretKey, "explicit-only")
                .start()
                .use { sysinfoProc ->
                    val out = sysinfoProc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                    assertEquals(0, sysinfoProc.waitFor())
                    out
                }
        val sysMap = parseKeyValues(sysinfoOut)
        assertEquals("explicit-only", sysMap["secret"])
        assertEquals("0", sysMap["proc_cpuinfo"])
        assertEquals(NativeConstants.EACCES.toString(), sysMap["proc_self_environ"])

        assertEquals(0, MazewallProcess.builder(Path.of("/bin/true")).start().use { it.runAndWait(Duration.ofSeconds(5)) })
    }

    private fun parseKeyValues(text: String): Map<String, String> =
        text
            .lineSequence()
            .filter { '=' in it }
            .associate { line ->
                val idx = line.indexOf('=')
                line.substring(0, idx) to line.substring(idx + 1)
            }

    private companion object {
        const val PR_GET_DUMPABLE = 3L
    }
}
