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
import dev.mazewall.portal.*
import dev.mazewall.portal.testing.PortalLoopbackFault
import dev.mazewall.portal.testing.PortalLoopbackHarness
import dev.mazewall.sbob.core.*
import dev.mazewall.sbob.schema.JvmEffect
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
    fun `audit 1 - sbob Dependency X-Ray scanner, differ, aggregator, and renderers run strictly offline and read-only`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditSbobXrayOfflineReadOnlyBody")
    }

    @Test
    fun `audit 2 - MazewallProcess conforms to descendant, orphan, exec-FD, EPIPE fault, and mid-write barrier hygiene`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditMazewallProcessHygieneBody")
    }

    @Test
    fun `audit 3 - Portals v5 capabilities, blobs, callbacks, handles, and EIO faults pass two-domain leak audit`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "auditPortalsV5TwoDomainBody")
    }

    @Test
    fun `audit 4 - enforcer policy compilation, BpfSimulator, and sbob SinkSiteReconciler stay pure on virtual-thread carriers`() {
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

    fun auditSbobXrayOfflineReadOnlyBody() {
        val fixtureDir = Files.createTempDirectory("mazewall-dogfood-xray-").toRealPath()
        try {
            val baselineDir = Files.createDirectory(fixtureDir.resolve("baseline"))
            val candidateDir = Files.createDirectory(fixtureDir.resolve("candidate"))
            val baselineJar = baselineDir.resolve("sample-lib-1.0.0.jar")
            val candidateJar = candidateDir.resolve("sample-lib-2.0.0.jar")
            writeSyntheticJar(baselineJar, "1.0.0", buildBenignClass("com/dogfood/Sample"))
            writeSyntheticJar(candidateJar, "2.0.0", buildExecClass("com/dogfood/Sample"))
            // Prewarm JdkRuntimeIndex (jrt:/), MessageDigest providers, and HTML template before FD diffing.
            val prewarmReport = DependencyXrayScanner.scanJar(baselineJar)
            assertEquals(1, prewarmReport.artifacts.size)
            assertTrue(prewarmReport.render(XrayOutputFormat.HTML).isNotBlank())
            val spec = buildXrayOfflineSpec(fixtureDir)
            val rendered =
                KernelHound.assertIoBoundaryValue(spec) {
                    val base = DependencyXrayScanner.scanDirectory(baselineDir)
                    val cand = DependencyXrayScanner.scanFiles(listOf(candidateJar), "candidate-dogfood")
                    val diff = XrayReportDiffer.diff(base, cand)
                    val agg = XrayReportAggregator.aggregate(listOf(base, cand), "dogfood-aggregate")
                    val readiness = agg.enforcementReadiness()
                    assertEquals(1, base.artifacts.size)
                    assertEquals(1, cand.artifacts.size)
                    assertTrue(diff.artifactDiffs.any { it.isEscalated }, "Expected escalated diff for ProcessBuilder.start()")
                    assertTrue(agg.artifacts.isNotEmpty())
                    assertEquals(EnforcementControl.entries.size, readiness.controls.size)
                    XrayOutputFormat.entries.associateWith(agg::render)
                } ?: error("Expected live Linux seccomp_unotify support for Audit 1")
            XrayOutputFormat.entries.forEach { format ->
                assertTrue(rendered[format].orEmpty().isNotBlank(), "Expected non-blank render output for $format")
            }
        } finally {
            KernelHound.shutdown()
            fixtureDir.toFile().deleteRecursively()
        }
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

    fun auditPortalsV5TwoDomainBody() {
        val root = Files.createTempDirectory("mazewall-dogfood-portal-").toRealPath()
        try {
            val grantedFile = Files.writeString(root.resolve("granted.txt"), "dogfood-granted-fd")
            val catalogDir = Files.createDirectory(root.resolve("catalog"))
            val catalogItem = Files.writeString(catalogDir.resolve("entry.txt"), "dogfood-catalog-entry")
            val hostSpec = buildHostCallbackSpec(catalogDir)
            PortalLoopbackHarness.open(DogfoodPortalContract::class.java, DogfoodPortalWorkerImpl()).use { harness ->
                harness.openReadOnly(grantedFile).use { grant ->
                    val fx = PortalFixture(harness, grant, catalogDir, catalogItem, hostSpec)
                    verifyPortalCleanRoundTrip(fx)
                    verifyPortalHostAbortAndQuotaFault(fx)
                    verifyPortalHandleRestart(fx)
                    verifyPortalHostCallbackEioFault(fx)
                }
            }
        } finally {
            KernelHound.shutdown()
            root.toFile().deleteRecursively()
        }
    }

    fun auditVirtualThreadCarrierPurityBody() {
        val arch = Arch.current()
        val manifest = buildDogfoodManifest()
        val observations = buildDogfoodObservations()
        val expectedAllow = SeccompAction.ACT_ALLOW.toKernelReturnCode()
        val expectedDeny = SeccompAction.ACT_ERRNO().toKernelReturnCode()
        // Prewarm enforcer builders, BPF compiler/simulator, sbob reconciler, and StringConcatFactory before assertNonBlockingThreads.
        val prewarmVerdict = compileAndSimulatePolicies(arch)
        val prewarmReport = SinkSiteReconciler.reconcile(manifest, observations)
        assertEquals(expectedAllow, prewarmVerdict.first)
        assertEquals(1, prewarmReport.primaryObservedCount)
        assertEquals(4, formatAudit4Samples(prewarmVerdict, prewarmReport).size)
        val tasks: List<() -> String> =
            listOf(
                { formatBpfProc(compileAndSimulatePolicies(arch)) },
                { formatBpfWorker(compileAndSimulatePolicies(arch)) },
                { formatReconcileSummary(SinkSiteReconciler.reconcile(manifest, observations)) },
                { formatReconcileKind(SinkSiteReconciler.reconcile(manifest, observations)) },
            )
        val expected =
            listOf(
                "bpf:$expectedAllow:$expectedDeny",
                "bpf-worker:$expectedAllow:$expectedDeny",
                "reconcile:1:false:false",
                "reconcile-kind:${ReconciledObservation.ScopedWitness::class.java.simpleName}",
            )
        // Warm up ForkJoinPool carriers, LambdaMetafactory, JIT, and StringConcatFactory across the exact VT batch first.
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
                .workers(4)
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
                    .forbidNativeThreadLeaks(true)
                    .forbidFdLeaks(true)
                    .forbidLeakedExecFds(true)
                    .inspectDescendantProcesses(true)
                    .forbidOrphanedSubprocesses(true)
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
                    .forbidNativeThreadLeaks(true)
                    .forbidFdLeaks(true)
                    .inspectDescendantProcesses(true)
                    .forbidOrphanedSubprocesses(true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            val eioFault =
                SyscallFault
                    .builder()
                    .matcher(SyscallMatchers.writeFromStack(ProxyWriteHelper::class.java.name, "writePayload"))
                    .errno(KernelFaultErrno.EIO)
                    .maxInjections(1)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                withSocketPair(fx) { proc, channel ->
                    try {
                        val res =
                            KernelHound.withFault(eioFault) {
                                assertThrows<IOException> {
                                    ProxyWriteHelper.writePayload(channel, "fault-eio".toByteArray(StandardCharsets.UTF_8))
                                }
                            } ?: error("Expected live Linux seccomp_unotify support for Audit 6 EIO fault")
                        assertEquals(1, res.injected.size)
                        assertEquals(KernelFaultErrno.EIO.errno, res.injected[0].errno)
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
                    .matcher(SyscallMatchers.openFromStack(DogfoodCatalogReader::class.java.name, "readExactFile"))
                    .errno(KernelFaultErrno.EMFILE)
                    .maxInjections(1)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                val res =
                    KernelHound.withFault(emfileFault) {
                        assertThrows<IOException> { DogfoodCatalogReader.readExactFile(fx.roFile) }
                    } ?: error("Expected live Linux seccomp_unotify support for Audit 6 EMFILE fault")
                assertEquals(1, res.injected.size)
                assertEquals(KernelFaultErrno.EMFILE.errno, res.injected[0].errno)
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

    private fun buildXrayOfflineSpec(fixtureDir: Path): IoBoundarySpec {
        val javaHome = Path.of(System.getProperty("java.home"))
        val readOnlyPrefixes = listOf(fixtureDir.toString(), javaHome.toAbsolutePath().normalize().toString(), javaHome.toRealPath().toString()).distinct()
        return IoBoundarySpec
            .builder()
            .scopeName("dogfood-sbob-xray-offline")
            .forbidExternalNetwork(true)
            .forbidDnsLookups(true)
            .forbidDatagramSockets(true)
            .forbidUnixDomainSockets(true)
            .forbidBindListen(true)
            .forbidAccept(true)
            .forbidProcessExec(true)
            .forbidNativeLibraryLoads(true)
            .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
            .allowIoUring(false)
            .allowFileBackedMmap(false)
            .forbidFdLeaks(true)
            .allowReadOnlyPathPrefixes(readOnlyPrefixes)
            .orphanWindow(Duration.ZERO)
            .build()
    }

    private fun buildProcessSpec(
        scopeName: String,
        forbidLeakedExecFds: Boolean,
    ): IoBoundarySpec =
        IoBoundarySpec
            .builder()
            .scopeName(scopeName)
            .inspectDescendantProcesses(true)
            .forbidOrphanedSubprocesses(true)
            .forbidLeakedExecFds(forbidLeakedExecFds)
            .forbidFdLeaks(true)
            .orphanWindow(Duration.ZERO)
            .build()

    private fun buildHostCallbackSpec(catalogDir: Path): IoBoundarySpec =
        IoBoundarySpec
            .builder()
            .scopeName("dogfood-portal-host-callback")
            .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
            .forbidExternalNetwork(true)
            .forbidDnsLookups(true)
            .forbidProcessExec(true)
            .forbidFdLeaks(true)
            .allowIoUring(false)
            .allowFileBackedMmap(false)
            .allowReadOnlyPathPrefixes(catalogDir.toString())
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
                .matcher(SyscallMatchers.writeFromStack(ProxyWriteHelper::class.java.name, "writePayload"))
                .errno(KernelFaultErrno.EPIPE)
                .maxInjections(1)
                .build()
        KernelHound.assertIoBoundary(spec) {
            withSocketPair(fx) { proc, channel ->
                try {
                    val result =
                        KernelHound.withFault(fault) {
                            assertThrows<IOException> { ProxyWriteHelper.writePayload(channel, "fault-epipe".toByteArray(StandardCharsets.UTF_8)) }
                        } ?: error("Expected live Linux seccomp_unotify support for EPIPE fault")
                    assertEquals(1, result.injected.size)
                    assertEquals(KernelFaultErrno.EPIPE.errno, result.injected[0].errno)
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
                .matcher(SyscallMatchers.writeFromStack(ProxyWriteHelper::class.java.name, "writePayload"))
                .build()
        KernelHound.assertIoBoundary(spec) {
            withSocketPair(fx) { proc, channel ->
                val writerFailure = AtomicReference<Throwable?>()
                KernelHound.withBarrierControlVoid(barrier) { control ->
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

    private fun <T> runTwoDomain(
        fx: PortalFixture,
        block: () -> T,
    ): T =
        PortalKernelHound.assertTwoDomainIoBoundary(
            harness = fx.harness,
            hostCallbackSpec = fx.hostSpec,
            grantedCapabilities = listOf(fx.grant),
            forbidUnclosedPortalHandles = true,
            workerConfigure = { it.forbidFdLeaks(true).orphanWindow(Duration.ZERO) },
            block = block,
        ) ?: error("Expected live Linux seccomp_unotify support for Audit 3")

    private fun verifyPortalCleanRoundTrip(fx: PortalFixture) {
        val callback = HostEntryCallback { name -> DogfoodCatalogReader.readEntry(fx.catalogDir, name) }
        val output =
            runTwoDomain(fx) {
                PortalBlob.fromBytes("dogfood-portal-blob".toByteArray(StandardCharsets.UTF_8)).use { inbound ->
                    fx.harness.service.transformWithGrantAndCatalog(fx.grant, inbound, "entry.txt", callback).use { outbound ->
                        fx.harness.service.openSession("clean-session").use { session ->
                            "${outbound.asInputStream().use { it.readAllBytes().toString(StandardCharsets.UTF_8) }}|${session.label()}"
                        }
                    }
                }
            }
        assertEquals("dogfood-granted-fd|dogfood-portal-blob|dogfood-catalog-entry|clean-session", output)
        assertEquals(0, fx.harness.activeHandleCount)
    }

    private fun verifyPortalHostAbortAndQuotaFault(fx: PortalFixture) {
        val epochBeforeAbort = fx.harness.workerEpoch
        val aborting =
            PortalKernelHound.wrapCallback(
                HostEntryCallback::class.java,
                HostEntryCallback { _ -> throw IllegalStateException("dogfood-host-abort") },
            )
        runTwoDomain(fx) {
            assertEquals("dogfood-host-abort", assertThrows<IllegalStateException> { fx.harness.service.swallowCallbackAbort(aborting) }.message)
        }
        assertEquals(epochBeforeAbort, fx.harness.workerEpoch)
        assertEquals(0, fx.harness.activeHandleCount)

        runTwoDomain(fx) {
            fx.harness.injectFault(PortalLoopbackFault.CallbackQuotaExceeded)
            assertThrows<PortalMalformedPayloadException> { fx.harness.service.swallowCallbackAbort(aborting) }
        }
        assertEquals(0, fx.harness.activeHandleCount)
    }

    private fun verifyPortalHandleRestart(fx: PortalFixture) {
        runTwoDomain(fx) {
            val epochBefore = fx.harness.workerEpoch
            val session = fx.harness.service.openSession("restart-victim")
            assertEquals(1, fx.harness.activeHandleCount)
            assertTrue(PortalHandles.isLive(session))
            fx.harness.simulateWorkerRestart()
            assertEquals(epochBefore + 1, fx.harness.workerEpoch)
            assertEquals(0, fx.harness.activeHandleCount)
            assertFalse(PortalHandles.isLive(session))
            assertThrows<PortalStateLostException> { session.label() }
            session.close()
        }
    }

    private fun verifyPortalHostCallbackEioFault(fx: PortalFixture) {
        val eioFault =
            SyscallFault
                .builder()
                .matcher(SyscallMatchers.openFromStack(DogfoodCatalogReader::class.java.name, "readExactFile"))
                .errno(KernelFaultErrno.EIO)
                .maxInjections(1)
                .build()
        val faultCallback =
            HostEntryCallback { _ ->
                try {
                    DogfoodCatalogReader.readExactFile(fx.catalogItem)
                } catch (ex: IOException) {
                    "io-error:${ex.javaClass.simpleName}"
                }
            }
        val result =
            runTwoDomain(fx) {
                PortalBlob.fromBytes("eio".toByteArray(StandardCharsets.UTF_8)).use { inbound ->
                    val injected =
                        KernelHound.withFault(eioFault) {
                            fx.harness.service.transformWithGrantAndCatalog(fx.grant, inbound, "entry.txt", faultCallback)
                        } ?: error("Expected live Linux seccomp_unotify support for Audit 3 EIO fault")
                    injected.value.use { out ->
                        out.asInputStream().use { it.readAllBytes().toString(StandardCharsets.UTF_8) } to injected.injected
                    }
                }
            }
        assertTrue("|io-error:" in result.first, "Unexpected EIO output: ${result.first}")
        assertEquals(1, result.second.size)
        val arrival = result.second[0]
        assertEquals(KernelFaultErrno.EIO.errno, arrival.errno)
        assertEquals("openat", arrival.syscallName)
        assertTrue(!arrival.matchedFrame.isNullOrBlank(), "Expected non-blank matchedFrame on EIO arrival: $arrival")
        assertEquals(0, fx.harness.activeHandleCount)
    }

    private fun formatAudit4Samples(
        verdict: QuadVerdict,
        report: SinkSiteReconciliationReport,
    ): List<String> = listOf(formatBpfProc(verdict), formatBpfWorker(verdict), formatReconcileSummary(report), formatReconcileKind(report))

    private fun formatBpfProc(v: QuadVerdict): String = "bpf:${v.first}:${v.second}"

    private fun formatBpfWorker(v: QuadVerdict): String = "bpf-worker:${v.third}:${v.fourth}"

    private fun formatReconcileSummary(r: SinkSiteReconciliationReport): String = "reconcile:${r.primaryObservedCount}:${r.policyEligibility}:${r.governing}"

    private fun formatReconcileKind(r: SinkSiteReconciliationReport): String = "reconcile-kind:${r.observations.singleOrNull()?.javaClass?.simpleName}"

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

    private fun buildDogfoodManifest(): SinkSiteManifest {
        val site =
            SinkSite(
                id = "app-site-1",
                tier = SinkSiteTier.APPLICATION,
                callerMethod = "com/dogfood/Service#load()V",
                sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                bytecodeIndex = 4,
                lineNumber = 12,
                originKind = SinkOriginKind.JDK_CATALOG,
                originLabel = "Files.readString",
                phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                reachableFromRoots = listOf("root-1"),
            )
        val root = AttributionRoot("root-1", "com/dogfood/Service#handle()V", AttributionRootKind.SBOB_SCOPE, listOf("app-site-1"))
        return SinkSiteManifest(jarName = "dogfood.jar", profileName = "dogfood-profile", canonicalContentSha256 = "0".repeat(64), sinkSites = listOf(site), attributionRoots = listOf(root))
    }

    private fun buildDogfoodObservations(): List<RuntimeObservation> {
        val stack =
            listOf(
                RuntimeStackFrame("java.nio.file.Files", "readString", "Files.java", 3200),
                RuntimeStackFrame("com.dogfood.Service", "load", "Service.java", 12),
                RuntimeStackFrame("com.dogfood.Service", "handle", "Service.java", 7),
            )
        return listOf(RuntimeObservation("openat", setOf(JvmEffect.JVM_EFFECT_FS_READ), listOf("/var/data/input.txt"), stack))
    }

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

    private fun writeSyntheticJar(
        target: Path,
        version: String,
        classBytes: ByteArray,
    ) {
        val pom = "groupId=com.dogfood\nartifactId=sample-lib\nversion=$version\n".toByteArray(StandardCharsets.UTF_8)
        JarOutputStream(Files.newOutputStream(target)).use { jar ->
            jar.putNextEntry(JarEntry("META-INF/maven/com.dogfood/sample-lib/pom.properties"))
            jar.write(pom)
            jar.closeEntry()
            jar.putNextEntry(JarEntry("com/dogfood/Sample.class"))
            jar.write(classBytes)
            jar.closeEntry()
        }
    }

    private fun buildBenignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun buildExecClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("run", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                val pb = ClassDesc.ofInternalName("java/lang/ProcessBuilder")
                code
                    .new_(pb)
                    .dup()
                    .iconst_0()
                    .anewarray(ConstantDescs.CD_String)
                code.invokespecial(pb, "<init>", MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"))
                code.invokevirtual(pb, "start", MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"))
                code.pop()
                code.return_()
            }
        }

    private data class ProcFixture(
        val helper: Path,
        val workDir: Path,
        val scratchDir: Path,
        val roFile: Path,
    )

    private data class PortalFixture(
        val harness: PortalLoopbackHarness<DogfoodPortalContract>,
        val grant: Capability.ReadFd,
        val catalogDir: Path,
        val catalogItem: Path,
        val hostSpec: IoBoundarySpec,
    )

    private data class QuadVerdict(
        val first: Int?,
        val second: Int?,
        val third: Int?,
        val fourth: Int?,
    )

    @PortalCallback
    public fun interface HostEntryCallback {
        public fun readEntry(relativePath: String): String
    }

    @PortalHandle
    public interface DogfoodSessionHandle : AutoCloseable {
        public fun label(): String

        public override fun close()
    }

    public interface DogfoodPortalContract {
        public fun transformWithGrantAndCatalog(
            grant: Capability.ReadFd,
            blob: PortalBlob,
            relativePath: String,
            callback: HostEntryCallback,
        ): PortalBlob

        public fun swallowCallbackAbort(callback: HostEntryCallback): String

        public fun openSession(label: String): DogfoodSessionHandle
    }

    private class DogfoodPortalWorkerImpl : DogfoodPortalContract {
        override fun transformWithGrantAndCatalog(
            grant: Capability.ReadFd,
            blob: PortalBlob,
            relativePath: String,
            callback: HostEntryCallback,
        ): PortalBlob {
            val buf = grant.asReadOnlyByteBuffer()
            val grantBytes = ByteArray(buf.remaining()).also(buf::get)
            val blobText = blob.asInputStream().use { it.readAllBytes().toString(StandardCharsets.UTF_8) }
            return PortalBlob.fromBytes("${grantBytes.toString(StandardCharsets.UTF_8)}|$blobText|${callback.readEntry(relativePath)}".toByteArray(StandardCharsets.UTF_8))
        }

        // SUPPRESSION-RATIONALE: [worker-boundary] Catch PortalCallbackAbortedException thrown from loopback callback stub.
        @Suppress("TooGenericExceptionCaught")
        override fun swallowCallbackAbort(callback: HostEntryCallback): String =
            try {
                callback.readEntry("ignored")
                "returned"
            } catch (_: Throwable) {
                "swallowed"
            }

        override fun openSession(label: String): DogfoodSessionHandle =
            object : DogfoodSessionHandle {
                override fun label(): String = label

                override fun close() = Unit
            }
    }
}
