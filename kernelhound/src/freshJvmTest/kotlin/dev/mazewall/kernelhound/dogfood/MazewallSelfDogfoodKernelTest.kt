@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound.dogfood

import dev.mazewall.enforcer.api.*
import dev.mazewall.kernelhound.api.*
import dev.mazewall.platform.seccomp.BpfSimulator
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.BpfActionGroup
import dev.mazewall.seccomp.BpfRuleCompiler
import dev.mazewall.seccomp.BpfRuleSet
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

// @ref: docs/architecture/proposal-testing-profiler.md

@NeedsFreshJvm
@EnabledIfLinuxAndSupported
class MazewallSelfDogfoodKernelTest : BaseIntegrationTest() {
    @Test
    fun `audit 2 - MazewallProcess conforms to descendant, orphan, exec-FD, EPIPE fault, and mid-write barrier hygiene`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditMazewallProcessHygieneBody")
    }

    @Test
    fun `audit 4 - enforcer policy compilation and BpfSimulator stay pure on virtual-thread carriers`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditVirtualThreadCarrierPurityBody")
    }

    @Test
    fun `audit 5 - KernelHound scope and MazewallProcess teardown leave zero native OS thread or FD leaks`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditNativeThreadAndFdHygieneBody")
    }

    @Test
    fun `audit 6 - MazewallProcess fails closed on SyscallFault EIO and EMFILE with zero thread or FD leaks`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditSyscallFaultFailClosedBody")
    }

    fun auditMazewallProcessHygieneBody() {
        val workDir = Files.createTempDirectory("mazewall-dogfood-proc-").toRealPath()
        try {
            val scratchDir = Files.createDirectory(workDir.resolve("scratch"))
            val roFile = Files.writeString(workDir.resolve("input.txt"), "dogfood-ro-payload")
            val fx = ProcFixture(compileProxyEchoHelper(workDir), workDir, scratchDir, roFile)
            // Prewarm SubprocessEpollPoller.shared() outside assertIoBoundary so permanent epoll/eventfd FDs stay in beforeFds.
            runDenyAllHelper(fx)
            val denyAllSpec = buildProcessSpec("dogfood-mazewall-process-deny-all", forbidLeakedExecFds = true)
            val denyAllOut = KernelHound.assertIoBoundaryValue(denyAllSpec) { runDenyAllHelper(fx) } ?: error("Expected live Linux seccomp_unotify support")
            assertEquals("dogfood-ro-payload", denyAllOut)

            // PreConnectedProxy.SocketPair intentionally clears FD_CLOEXEC on FD 3 via posix_spawn adddup2;
            // keep forbidLeakedExecFds(false) for round-trip/fault/cancel checks and verify below that FD 3 is the only match.
            val pairSpec = buildProcessSpec("dogfood-mazewall-process-socket-pair", forbidLeakedExecFds = false)
            verifySocketPairCleanRoundTrip(pairSpec, fx)
            verifySocketPairOnlyInheritsFd3(denyAllSpec, fx)
            verifySocketPairEpipeFault(pairSpec, fx)
            verifySocketPairMidWriteBarrierCancel(pairSpec, fx)
        } finally {
            KernelHound.shutdown()
            workDir.toFile().deleteRecursively()
        }
    }

    fun auditVirtualThreadCarrierPurityBody() {
        val arch = Arch.current()
        val expectedAllow = SeccompAction.ACT_ALLOW.toKernelReturnCode()
        val expectedDeny = SeccompAction.ACT_ERRNO().toKernelReturnCode()
        val prewarmVerdict = compileAndSimulatePolicies(arch)
        assertEquals(expectedAllow, prewarmVerdict.first)
        assertEquals(2, formatAudit4Samples(prewarmVerdict).size)
        val tasks: List<() -> String> =
            listOf(
                { formatBpfProc(compileAndSimulatePolicies(arch)) },
                { formatBpfWorker(compileAndSimulatePolicies(arch)) },
            )
        val expected =
            listOf(
                "bpf:$expectedAllow:$expectedDeny",
                "bpf-worker:$expectedAllow:$expectedDeny",
            )
        runAudit4VtBatch(KernelHound.wrapThreadFactory(Thread.ofVirtual().factory()), tasks, expected)
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("dogfood-vt-carrier-purity")
                .ignoreClasspathJars(true)
                .forbidContendedFutex(false)
                .allowIoUring(false)
                .allowFileBackedMmap(false)
                .build()
        val budgetSpec =
            ContentionBudgetSpec
                .builder()
                .scopeName("dogfood-vt-futex-budget")
                .workers(2)
                .warmupIterations(2)
                .maxFutexWaits(16L)
                .build()
        try {
            KernelHound.assertNonBlockingThreads(spec) {
                runAudit4VtBatch(KernelHound.wrapThreadFactory(Thread.ofVirtual().factory()), tasks, expected)
            }
            val budgetResult =
                KernelHound.assertContentionBudget(budgetSpec) { workerIndex ->
                    assertEquals(expected[workerIndex], tasks[workerIndex]())
                } ?: error("Expected live Linux seccomp_unotify support for Audit 4 contention budget")
            assertTrue(budgetResult.futexWaitCount <= 16L, "Unexpected futex waits: ${budgetResult.futexWaitCount}")
        } finally {
            KernelHound.shutdown()
        }
    }

    fun auditNativeThreadAndFdHygieneBody() {
        val workDir = Files.createTempDirectory("mazewall-dogfood-threads-").toRealPath()
        try {
            val scratchDir = Files.createDirectory(workDir.resolve("scratch"))
            val roFile = Files.writeString(workDir.resolve("input.txt"), "dogfood-thread-fd-payload")
            val fx = ProcFixture(compileProxyEchoHelper(workDir), workDir, scratchDir, roFile)
            // Prewarm SubprocessEpollPoller.shared() and supervisor daemon before snapshotting native threads & FDs.
            assertEquals("dogfood-thread-fd-payload", runDenyAllHelper(fx))
            val strictSpec =
                IoBoundarySpec
                    .builder()
                    .scopeName("dogfood-native-thread-and-fd-hygiene")
                    .threadLeakPolicy(ThreadLeakPolicy.forbidNative())
                    .forbidFdLeaks(true)
                    .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true, forbidLeakedExecFds = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val out =
                KernelHound.assertIoBoundaryValue(strictSpec) {
                    runDenyAllHelper(fx)
                } ?: error("Expected live Linux seccomp_unotify support for Audit 5")
            assertEquals("dogfood-thread-fd-payload", out)
        } finally {
            KernelHound.shutdown()
            workDir.toFile().deleteRecursively()
        }
    }

    fun auditSyscallFaultFailClosedBody() {
        val workDir = Files.createTempDirectory("mazewall-dogfood-faults-").toRealPath()
        try {
            val scratchDir = Files.createDirectory(workDir.resolve("scratch"))
            val roFile = Files.writeString(workDir.resolve("input.txt"), "dogfood-fault-payload")
            val fx = ProcFixture(compileProxyEchoHelper(workDir), workDir, scratchDir, roFile)
            // Prewarm poller & supervisor outside strict native-thread/FD leak auditing.
            assertEquals("dogfood-fault-payload", runDenyAllHelper(fx))
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("dogfood-syscall-fault-fail-closed")
                    .threadLeakPolicy(ThreadLeakPolicy.forbidNative())
                    .forbidFdLeaks(true)
                    .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            val eioFault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(ProxyWriteHelper::class.java.name, "writePayload")))
                    .errno(FaultErrno.Standard.EIO)
                    .maxInjections(1)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                withSocketPair(fx) { proc, channel ->
                    try {
                        val res =
                            KernelHound.withFaultValue(eioFault) {
                                assertThrows<IOException> {
                                    ProxyWriteHelper.writePayload(channel, "fault-eio".toByteArray(StandardCharsets.UTF_8))
                                }
                            } ?: error("Expected live Linux seccomp_unotify support for Audit 6 EIO fault")
                        assertEquals(1, res.injected.size)
                        assertEquals(FaultErrno.Standard.EIO, res.injected[0].errno)
                    } finally {
                        channel.close()
                        proc.destroyForcibly()
                        assertTrue(proc.waitFor(5L, TimeUnit.SECONDS), "EIO helper did not exit within 5s")
                    }
                }
            }
            val emfileFault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatcher.on(SyscallTarget.Open(), StackFrameFilter.Matching.of(DogfoodCatalogReader::class.java.name, "readExactFile")))
                    .errno(FaultErrno.Standard.EMFILE)
                    .maxInjections(1)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                val res =
                    KernelHound.withFaultValue(emfileFault) {
                        assertThrows<IOException> { DogfoodCatalogReader.readExactFile(fx.roFile) }
                    } ?: error("Expected live Linux seccomp_unotify support for Audit 6 EMFILE fault")
                assertEquals(1, res.injected.size)
                assertEquals(FaultErrno.Standard.EMFILE, res.injected[0].errno)
            }
        } finally {
            KernelHound.shutdown()
            workDir.toFile().deleteRecursively()
        }
    }

    private fun runAudit4VtBatch(
        factory: ThreadFactory,
        tasks: List<() -> String>,
        expected: List<String>,
    ) {
        val failureRef = AtomicReference<Throwable?>()
        val results = Array<String?>(tasks.size) { null }
        val threads = tasks.mapIndexed { idx, task -> startVtTask(factory, idx, results, failureRef, task) }
        threads.forEach { t ->
            t.join(5_000L)
            assertFalse(t.isAlive, "Virtual thread did not finish within 5s")
        }
        failureRef.get()?.let { throw it }
        expected.forEachIndexed { idx, exp -> assertEquals(exp, results[idx]) }
    }

    private fun buildProcessSpec(
        scopeName: String,
        forbidLeakedExecFds: Boolean,
    ): IoBoundarySpec =
        IoBoundarySpec
            .builder()
            .scopeName(scopeName)
            .diskPolicy(DiskPolicy.Unrestricted(allowFileBackedMmap = true))
            .descendantPolicy(DescendantPolicy.InspectDescendants(forbidOrphanedSubprocesses = true, forbidLeakedExecFds = forbidLeakedExecFds))
            .forbidFdLeaks(true)
            .orphanWindow(Duration.ZERO)
            .build()

    private fun processBuilder(
        fx: ProcFixture,
        args: List<String>,
        roPath: Path,
        policy: ProcessNetworkPolicy,
    ): MazewallProcess.Builder =
        // denyChildProcessFork(false) avoids installing a nested NEW_LISTENER that collides with KernelHound (EBUSY).
        MazewallProcess
            .builder(fx.helper, args)
            .workingDir(fx.workDir)
            .allowReadOnly(roPath)
            .allowReadWrite(fx.scratchDir)
            .networkPolicy(policy)
            .denyChildProcessFork(false)

    private fun runDenyAllHelper(fx: ProcFixture): String =
        processBuilder(fx, listOf("deny-all", fx.roFile.toString()), fx.workDir, ProcessNetworkPolicy.DenyAll)
            .start()
            .use { proc ->
                val stdout = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                assertTrue(proc.waitFor(5L, TimeUnit.SECONDS), "deny-all helper timed out")
                assertEquals(0, proc.exitValue())
                stdout
            }

    private fun withSocketPair(
        fx: ProcFixture,
        block: (SandboxedProcess, SubprocessChannel) -> Unit,
    ) {
        processBuilder(fx, listOf("proxy-echo"), fx.roFile, ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
            .start()
            .use { proc ->
                block(proc, requireNotNull(proc.proxyChannel) { "Expected non-null proxyChannel" })
            }
    }

    private fun verifySocketPairCleanRoundTrip(
        spec: IoBoundarySpec,
        fx: ProcFixture,
    ) {
        val echo =
            KernelHound.assertIoBoundaryValue(spec) {
                var out = ""
                withSocketPair(fx) { proc, ch ->
                    ch.use {
                        ProxyWriteHelper.writePayload(it, "dogfood-proxy-echo".toByteArray(StandardCharsets.UTF_8))
                        it.shutdownOutput()
                        out = it.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
                        assertTrue(proc.waitFor(5L, TimeUnit.SECONDS), "proxy-echo helper timed out")
                        assertEquals(0, proc.exitValue())
                    }
                }
                out
            } ?: error("Expected live Linux seccomp_unotify support for Audit 2 SocketPair")
        assertEquals("dogfood-proxy-echo", echo)
    }

    private fun verifySocketPairOnlyInheritsFd3(
        execFdSpec: IoBoundarySpec,
        fx: ProcFixture,
    ) {
        val err =
            assertThrows<MazewallAssertionError> {
                KernelHound.assertIoBoundary(execFdSpec) {
                    withSocketPair(fx) { proc, ch ->
                        ch.use {
                            it.shutdownOutput()
                            assertTrue(proc.waitFor(5L, TimeUnit.SECONDS), "proxy-echo exec-fd probe timed out")
                            assertEquals(0, proc.exitValue())
                        }
                    }
                }
            }
        val leakedExec = err.violations.filter { it.rule == ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC }
        assertTrue(leakedExec.isNotEmpty(), "Expected intentional FD 3 exec-inheritance match, got: ${err.violations}")
        assertEquals(leakedExec.size, err.violations.size, "Expected only FD 3 exec-inheritance violation, got: ${err.violations}")
        assertTrue(
            leakedExec.all { "fd=3 " in it.detail && "kind=socket" in it.detail },
            "Expected only intentional FD 3 socket without O_CLOEXEC, got: $leakedExec",
        )
    }

    private fun verifySocketPairEpipeFault(
        spec: IoBoundarySpec,
        fx: ProcFixture,
    ) {
        val fault =
            SyscallFault
                .builder()
                .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(ProxyWriteHelper::class.java.name, "writePayload")))
                .errno(FaultErrno.Standard.EPIPE)
                .maxInjections(1)
                .build()
        KernelHound.assertIoBoundary(spec) {
            withSocketPair(fx) { proc, channel ->
                try {
                    val result =
                        KernelHound.withFaultValue(fault) {
                            assertThrows<IOException> { ProxyWriteHelper.writePayload(channel, "fault-epipe".toByteArray(StandardCharsets.UTF_8)) }
                        } ?: error("Expected live Linux seccomp_unotify support for EPIPE fault")
                    assertEquals(1, result.injected.size)
                    assertEquals(FaultErrno.Standard.EPIPE, result.injected[0].errno)
                } finally {
                    channel.close()
                    proc.destroyForcibly()
                    assertTrue(proc.waitFor(5L, TimeUnit.SECONDS), "EPIPE helper did not terminate within 5s")
                }
            }
        }
    }

    private fun verifySocketPairMidWriteBarrierCancel(
        spec: IoBoundarySpec,
        fx: ProcFixture,
    ) {
        val barrier =
            SyscallBarrier
                .builder()
                .parties(1)
                .timeout(Duration.ofSeconds(10))
                .matcher(SyscallMatcher.on(SyscallTarget.AnyWrite(), StackFrameFilter.Matching.of(ProxyWriteHelper::class.java.name, "writePayload")))
                .build()
        KernelHound.assertIoBoundary(spec) {
            withSocketPair(fx) { proc, channel ->
                val writerFailure = AtomicReference<Throwable?>()
                KernelHound.withBarrierControl(barrier) { control ->
                    val task =
                        KernelHound.wrapRunnable {
                            try {
                                ProxyWriteHelper.writePayload(channel, "barrier-cancel".toByteArray(StandardCharsets.UTF_8))
                            } catch (failure: IOException) {
                                writerFailure.set(failure)
                            }
                        }
                    val writerThread = Thread.ofPlatform().name("dogfood-proxy-writer").start(task)
                    try {
                        assertEquals(1, control.awaitParties(Duration.ofSeconds(8)).size)
                        channel.close()
                        proc.destroyForcibly()
                        assertTrue(proc.waitFor(5L, TimeUnit.SECONDS), "barrier-cancelled helper did not exit")
                    } finally {
                        control.release()
                        writerThread.join(5_000L)
                        assertFalse(writerThread.isAlive, "Writer thread remained alive after barrier release")
                    }
                }
                val observed = writerFailure.get()
                assertTrue(observed == null || observed is IOException, "Unexpected failure after mid-write cancel: $observed")
            }
        }
    }

    private fun formatAudit4Samples(verdict: QuadVerdict): List<String> = listOf(formatBpfProc(verdict), formatBpfWorker(verdict))

    private fun formatBpfProc(v: QuadVerdict): String = "bpf:${v.first}:${v.second}"

    private fun formatBpfWorker(v: QuadVerdict): String = "bpf-worker:${v.third}:${v.fourth}"

    private fun startVtTask(
        factory: ThreadFactory,
        index: Int,
        results: Array<String?>,
        failureRef: AtomicReference<Throwable?>,
        action: () -> String,
    ): Thread =
        factory
            .newThread {
                try {
                    results[index] = action()
                } catch (failure: Throwable) {
                    failureRef.compareAndSet(null, failure)
                }
            }.also(Thread::start)

    private fun compileAndSimulatePolicies(arch: Arch): QuadVerdict {
        val procPolicy =
            ProcessPolicyBuilder
                .allowList()
                .blockProcessCreation()
                .blockNetwork()
                .blockFilesystemMutations()
                .denyExecutableMappings()
                .build()
        val workerPolicy =
            WorkerPolicyBuilder
                .allowList()
                .blockNetwork()
                .blockProcessCreation()
                .build()
        val procProg = compilePolicyRules(arch, procPolicy.defaultAction, procPolicy.syscallActionNumbers(arch))
        val workerProg = compilePolicyRules(arch, workerPolicy.defaultAction, workerPolicy.syscallActionNumbers(arch))
        return QuadVerdict(
            BpfSimulator.simulate(procProg.instructions, arch[Syscall.GETPID], arch),
            BpfSimulator.simulate(procProg.instructions, arch[Syscall.EXECVE], arch),
            BpfSimulator.simulate(workerProg.instructions, arch[Syscall.GETPID], arch),
            BpfSimulator.simulate(workerProg.instructions, arch[Syscall.SOCKET], arch),
        )
    }

    private fun compilePolicyRules(
        arch: Arch,
        defaultAction: SeccompAction,
        actionNumbers: Map<Int, SeccompAction>,
    ) = BpfRuleCompiler.compile(
        BpfRuleSet(
            arch = arch,
            defaultAction = defaultAction,
            actionGroups =
                actionNumbers.entries
                    .groupBy(keySelector = { it.value }, valueTransform = { it.key })
                    .map { (action, nrs) -> BpfActionGroup(action = action, extraNumbers = nrs, labelPrefix = "dogfood_${action.javaClass.simpleName}") },
            enforceJvmFloorDisjointness = false,
        ),
    )

    private fun compileProxyEchoHelper(workDir: Path): Path {
        val source = workDir.resolve("proxy_echo_helper.c")
        val binary = workDir.resolve("proxy_echo_helper")
        Files.writeString(source, PROXY_ECHO_HELPER_C)
        val compiler = listOf("clang", "gcc", "cc").firstOrNull { execAndClose("/usr/bin/env", "which", it).first == 0 }
        assertNotNull(compiler, "Expected clang, gcc, or cc to compile proxy_echo_helper.c")
        val (exitCode, output) = execAndClose(requireNotNull(compiler), "-O1", source.toString(), "-o", binary.toString())
        assertEquals(0, exitCode, "Failed to compile proxy_echo_helper with $compiler: $output")
        return binary
    }

    private fun execAndClose(vararg cmd: String): Pair<Int, String> {
        val proc = ProcessBuilder(*cmd).redirectErrorStream(true).start()
        return try {
            proc.outputStream.close()
            val out = proc.inputStream.use { it.readAllBytes().toString(StandardCharsets.UTF_8) }
            proc.errorStream.close()
            proc.waitFor() to out
        } finally {
            proc.destroyForcibly()
        }
    }

    private data class ProcFixture(
        val helper: Path,
        val workDir: Path,
        val scratchDir: Path,
        val roFile: Path,
    )

    private data class QuadVerdict(
        val first: Int?,
        val second: Int?,
        val third: Int?,
        val fourth: Int?,
    )
}
