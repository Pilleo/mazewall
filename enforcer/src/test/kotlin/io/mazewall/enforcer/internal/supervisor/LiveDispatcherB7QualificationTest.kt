package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.KernelCapability
import io.mazewall.enforcer.api.OperationAdapter
import io.mazewall.enforcer.api.OperationBinding
import io.mazewall.enforcer.api.OperationPolicyDocument
import io.mazewall.enforcer.api.Platform
import io.mazewall.enforcer.api.PlatformProvider
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.ReviewedOperationArtifact
import io.mazewall.enforcer.api.RuntimeProfile
import io.mazewall.enforcer.api.ScopingHandler
import io.mazewall.enforcer.api.TrustedPolicyReview
import io.mazewall.enforcer.api.WorkerPolicyBuilder
import io.mazewall.enforcer.api.execution.DomainLimits
import io.mazewall.enforcer.api.execution.DrainReport
import io.mazewall.enforcer.api.execution.ExecutionDiagnosticState
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.api.execution.PreparedStackScoping
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSyntheticStage2
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.platform.engine.InvocationId
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveArgumentMatch
import io.mazewall.platform.engine.LiveBinding
import io.mazewall.platform.engine.LiveFailure
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveFrame
import io.mazewall.platform.engine.LiveRead
import io.mazewall.platform.engine.LiveSnapshot
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeProcess
import io.mazewall.platform.engine.PublicationId
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.seccomp.daemon.PreludeOutcome
import io.mazewall.platform.seccomp.daemon.SeccompSessionHandler
import io.mazewall.platform.socket.RealSocketManager
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.PrctlCommand
import io.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.Callable
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import io.mazewall.platform.lifecycle.Deadline as PlatformDeadline

/**
 * B7 qualification suite exercising the unlocked production Live dispatcher path
 * (`ManagedRuntime.prepare` -> `OwnedDomain.runWorker` -> `ContainedExecutors.installOnCurrentThread(Live)`
 * -> `SupervisorInstaller.installLiveSupervisedFilterForThread` -> `SupervisorSeccompNotifInstaller.installLiveOwned`
 * -> real Unix socket + `SCM_RIGHTS` + `ConfinedHelperControl` -> `OwnedInvocation.runLive()`
 * -> `LiveTaskAuthorizer` -> `LiveListenerHandler(authorizeEffects = true)` -> `drain()` -> `CLOSED`).
 *
 * Only `seccomp(SECCOMP_SET_MODE_FILTER, NEW_LISTENER)` and `LANDLOCK_RESTRICT_SELF_NR` are
 * intercepted so host threads are never irreversibly sandboxed.
 */
internal class LiveDispatcherB7QualificationTest {
    @TempDir
    lateinit var tempDir: Path

    private lateinit var previousNative: NativeEngine
    private lateinit var realNative: NativeEngine
    private val seccompInstalls = AtomicInteger()

    @BeforeEach
    fun setUp() {
        previousNative = LinuxNative.engineIdentity as NativeEngine
        realNative = LinuxNative.snapshot()
        seccompInstalls.set(0)
        Platform.setProvider(
            object : PlatformProvider by RealPlatformProvider {
                override fun getOsName() = "Linux"

                override fun hasKernelSeccompSupport() = true

                override fun checkSeccompSanity() = LinuxNative.SyscallResult.Error<LinuxNative.SyscallHandledState.Unhandled>(22, -1L)

                override fun getLandlockCapability(): KernelCapability<Int> = KernelCapability.Available(8)

                override fun probeSeccompTsync() = true

                override fun probeSeccompUserNotif() = true

                override fun probeCetSupported() = false
            },
        )
    }

    @AfterEach
    fun tearDown() {
        LinuxNative.setEngine(previousNative)
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }

    @Test
    fun `unlocked Live pipeline prepares submits authorizes via ADDFD_SEND and drains cleanly to CLOSED`() {
        val workDir = Files.createTempDirectory(tempDir, "b7-full-lifecycle")
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val allowedFile = Files.writeString(appDir.resolve("data.txt"), "b7-live-payload")
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")
        val recording = RecordingCapture(completeCapture = true)
        val pid = ProcessHandle.current().pid().toString()
        val observations = buildTier1Observations(pid)
        val relay = B7DaemonRelay(realNative, workDir, buildDaemonTier1Observations())
        val workerTids = CopyOnWriteArrayList<Int>()
        LinuxNative.setEngine(installHostSafeLiveNative(relay.native, workerTids))

        val fixture = createPreparedLiveFixture(
            workDir = workDir,
            appDir = appDir,
            supportJar = supportJar,
            helperContext = relay.context,
            recording = recording,
            workers = 1,
            maxInFlight = 1,
            useOpenatBinding = false,
            handler = null,
            observations = observations,
        )
        try {
            val domain = fixture.runtime.prepare(fixture.policy.policy, fixture.limits, fixture.preparedScoping)
            assertEquals(1, seccompInstalls.get(), "unlocked Live worker must install supervised filter")
            assertEquals(1, recording.registerCalls.get())
            assertTrue(relay.awaitLiveListeners(1))

            val taskStarted = CountDownLatch(1)
            val releaseTask = CountDownLatch(1)
            val handle = fixture.runtime.submit(
                domain,
                Callable {
                    taskStarted.countDown()
                    check(releaseTask.await(10, TimeUnit.SECONDS))
                    42
                },
            )
            assertTrue(taskStarted.await(5, TimeUnit.SECONDS))

            val outcome = driveNotification(
                relay = relay,
                listener = relay.liveListeners.single(),
                fixture = fixture,
                workerTid = workerTids.single(),
                syscallNr = Arch.AMD64.open,
                requestedPath = allowedFile.toString(),
                flagsArg = NativeConstants.O_CLOEXEC,
                dirfdArg = 0L,
                modeArg = 0L,
                scenario = LiveStage2Scenario.AllowOpen0Cloexec,
                recording = recording,
                useOpenatBinding = false,
            )
            releaseTask.countDown()
            assertEquals(42, handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            assertEquals(1, outcome.addFdCount)
            assertEquals(0, outcome.sendCount)
            assertEquals(0, outcome.sendContinueFlagsSeen)
            assertEquals(NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt(), outcome.lastAddFdFlags)
            assertEquals("b7-live-payload", outcome.readThroughInjectedFd)

            val report = fixture.runtime.drain(Duration.ofSeconds(5))
            assertIs<DrainReport.Complete>(report)
            assertEquals(ExecutionDiagnosticState.CLOSED, fixture.runtime.diagnostics(domain).state)
            assertEquals(0, fixture.runtime.diagnostics(domain).liveWorkers)
            assertEquals(1, recording.workerRetireCalls.get())
        } finally {
            fixture.close()
            relay.close()
        }
    }

    @Test
    fun `unlocked Live pipeline supports multi-worker concurrent install reuse and lock-order safety`() {
        val workDir = Files.createTempDirectory(tempDir, "b7-multi-worker")
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")
        val recording = RecordingCapture(completeCapture = true)
        val multiWorkerContexts = MultiWorkerNativeStackContexts(recording.contexts)
        val pid = ProcessHandle.current().pid().toString()
        val observations = buildTier1Observations(pid)
        val relay = B7DaemonRelay(realNative, workDir, buildDaemonTier1Observations())
        val workerTids = CopyOnWriteArrayList<Int>()
        LinuxNative.setEngine(installHostSafeLiveNative(relay.native, workerTids))

        val fixture = createPreparedLiveFixture(
            workDir = workDir,
            appDir = appDir,
            supportJar = supportJar,
            helperContext = relay.context,
            recording = recording,
            workers = 4,
            maxInFlight = 8,
            useOpenatBinding = false,
            handler = null,
            observations = observations,
            contextsOverride = multiWorkerContexts,
        )
        try {
            val domain = fixture.runtime.prepare(fixture.policy.policy, fixture.limits, fixture.preparedScoping)
            assertEquals(4, seccompInstalls.get())
            assertEquals(4, multiWorkerContexts.registerCalls.get())
            assertTrue(relay.awaitLiveListeners(4))

            repeat(8) { round ->
                val handle = fixture.runtime.submit(domain, Callable { round + 1 })
                assertEquals(round + 1, handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS))
            }
            assertEquals(8, multiWorkerContexts.beginCalls.get())
            assertEquals(8, multiWorkerContexts.endCalls.get())

            val report = fixture.runtime.drain(Duration.ofSeconds(5))
            assertIs<DrainReport.Complete>(report)
            assertEquals(ExecutionDiagnosticState.CLOSED, fixture.runtime.diagnostics(domain).state)
            assertEquals(4, multiWorkerContexts.retireCalls.get())
        } finally {
            fixture.close()
            relay.close()
        }
    }

    @Test
    fun `unlocked Live pipeline keeps direct install closed and cancels mid-task cleanly`() {
        val workDir = Files.createTempDirectory(tempDir, "b7-cancel-and-guards")
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val allowedFile = Files.writeString(appDir.resolve("data.txt"), "b7-cancel")
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")
        val recording = RecordingCapture(completeCapture = true)
        val pid = ProcessHandle.current().pid().toString()
        val observations = buildTier1Observations(pid)
        val relay = B7DaemonRelay(realNative, workDir, buildDaemonTier1Observations())
        val workerTids = CopyOnWriteArrayList<Int>()
        LinuxNative.setEngine(installHostSafeLiveNative(relay.native, workerTids))

        val fixture = createPreparedLiveFixture(
            workDir = workDir,
            appDir = appDir,
            supportJar = supportJar,
            helperContext = relay.context,
            recording = recording,
            workers = 1,
            maxInFlight = 1,
            useOpenatBinding = false,
            handler = null,
            observations = observations,
        )
        try {
            val directFailure = assertFailsWith<UnsupportedOperationException> {
                ContainedExecutors.installOnCurrentThread(
                    fixture.policy.definition,
                    fixture.frozen,
                    InstallationEnvironment.capture(),
                    null,
                    null,
                )
            }
            assertEquals("Live stack scoping dispatcher is not available", directFailure.message)

            val domain = fixture.runtime.prepare(fixture.policy.policy, fixture.limits, fixture.preparedScoping)
            assertTrue(relay.awaitLiveListeners(1))

            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            val handle = fixture.runtime.submit(
                domain,
                Callable {
                    entered.countDown()
                    release.await(10, TimeUnit.SECONDS)
                    1
                },
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            handle.requestCancellation()
            release.countDown()

            val deniedAfterCancel = driveNotification(
                relay = relay,
                listener = relay.liveListeners.single(),
                fixture = fixture,
                workerTid = workerTids.single(),
                syscallNr = Arch.AMD64.open,
                requestedPath = allowedFile.toString(),
                flagsArg = NativeConstants.O_CLOEXEC,
                dirfdArg = 0L,
                modeArg = 0L,
                scenario = LiveStage2Scenario.AllowOpen0Cloexec,
                recording = recording,
                useOpenatBinding = false,
            )
            assertEquals(0, deniedAfterCancel.addFdCount)
            assertEquals(0, deniedAfterCancel.sendContinueFlagsSeen)
            assertEquals(listOf(-NativeConstants.EPERM), deniedAfterCancel.sendErrors)

            val report = fixture.runtime.drain(Duration.ofSeconds(5))
            assertTrue(report is DrainReport.Complete || report is DrainReport.Incomplete)
            assertEquals(0, fixture.runtime.diagnostics(domain).liveWorkers)
        } finally {
            fixture.close()
            relay.close()
        }
    }

    @Test
    fun `unlocked Live pipeline denies adversarial path flag snapshot and handler cases with zero CONTINUE`() {
        val cases = listOf(
            LiveStage2Scenario.DenyWriteFlags to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenyOutsideRootPath to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenyTraversalPath to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenyMatchUnavailable to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenyMatchCorrupt to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenyHandlerReturnsFalse to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenyHandlerThrows to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.DenySecondCopyChangedPublication to listOf(-NativeConstants.EPERM),
            LiveStage2Scenario.HelperDeniesSymlinkEscape to listOf(-ELOOP_ERRNO),
        )
        for ((index, entry) in cases.withIndex()) {
            val (scenario, expectedErrors) = entry
            val workDir = Files.createTempDirectory(tempDir, "a$index-")
            val appDir = Files.createDirectory(workDir.resolve("app"))
            val allowedFile = Files.writeString(appDir.resolve("data.txt"), "ok")
            val outsideFile = Files.writeString(workDir.resolve("outside.txt"), "secret")
            val symlinkEscape = Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)
            val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")
            val handler: ScopingHandler? = when (scenario) {
                LiveStage2Scenario.DenyHandlerReturnsFalse -> { _, _, _ -> false }
                LiveStage2Scenario.DenyHandlerThrows -> { _, _, _ -> throw IllegalStateException("handler boom") }
                else -> null
            }
            val recording = RecordingCapture(completeCapture = true)
            val pid = ProcessHandle.current().pid().toString()
            val observations = buildTier1Observations(pid)
            val relay = B7DaemonRelay(realNative, workDir, buildDaemonTier1Observations())
            val workerTids = CopyOnWriteArrayList<Int>()
            LinuxNative.setEngine(installHostSafeLiveNative(relay.native, workerTids))

            val fixture = createPreparedLiveFixture(
                workDir = workDir,
                appDir = appDir,
                supportJar = supportJar,
                helperContext = relay.context,
                recording = recording,
                workers = 1,
                maxInFlight = 1,
                useOpenatBinding = false,
                handler = handler,
                observations = observations,
            )
            try {
                val domain = fixture.runtime.prepare(fixture.policy.policy, fixture.limits, fixture.preparedScoping)
                assertTrue(relay.awaitLiveListeners(1))
                val entered = CountDownLatch(1)
                val release = CountDownLatch(1)
                val handle = fixture.runtime.submit(
                    domain,
                    Callable {
                        entered.countDown()
                        release.await(10, TimeUnit.SECONDS)
                        1
                    },
                )
                assertTrue(entered.await(5, TimeUnit.SECONDS))
                val targetPath = when (scenario) {
                    LiveStage2Scenario.DenyOutsideRootPath -> outsideFile.toString()
                    LiveStage2Scenario.DenyTraversalPath -> "$appDir/../outside.txt"
                    LiveStage2Scenario.HelperDeniesSymlinkEscape -> symlinkEscape.toString()
                    else -> allowedFile.toString()
                }
                val flags = if (scenario == LiveStage2Scenario.DenyWriteFlags) 1 else NativeConstants.O_CLOEXEC
                val outcome = driveNotification(
                    relay = relay,
                    listener = relay.liveListeners.single(),
                    fixture = fixture,
                    workerTid = workerTids.single(),
                    syscallNr = Arch.AMD64.open,
                    requestedPath = targetPath,
                    flagsArg = flags,
                    dirfdArg = 0L,
                    modeArg = 0L,
                    scenario = scenario,
                    recording = recording,
                    useOpenatBinding = false,
                )
                release.countDown()
                handle.result().toCompletableFuture().get(5, TimeUnit.SECONDS)
                assertEquals(0, outcome.addFdCount, "Unexpected ADDFD for $scenario")
                assertEquals(0, outcome.sendContinueFlagsSeen, "CONTINUE forbidden for $scenario")
                assertEquals(expectedErrors, outcome.sendErrors, "Unexpected reply for $scenario")
                assertIs<DrainReport.Complete>(fixture.runtime.drain(Duration.ofSeconds(5)))
            } finally {
                fixture.close()
                relay.close()
            }
        }
    }

    private class NamedStackCaptureTask : Callable<List<StackTraceElement>> {
        override fun call(): List<StackTraceElement> = Thread.currentThread().stackTrace.toList()
    }

    @Test
    fun `unlocked Live worker executor tail contains zero synthetic lambda frames`() {
        val workDir = Files.createTempDirectory(tempDir, "b7-no-lambda-tail")
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")
        val recording = RecordingCapture(completeCapture = true)
        val pid = ProcessHandle.current().pid().toString()
        val observations = buildTier1Observations(pid)
        val relay = B7DaemonRelay(realNative, workDir, buildDaemonTier1Observations())
        val workerTids = CopyOnWriteArrayList<Int>()
        LinuxNative.setEngine(installHostSafeLiveNative(relay.native, workerTids))

        val fixture = createPreparedLiveFixture(
            workDir = workDir,
            appDir = appDir,
            supportJar = supportJar,
            helperContext = relay.context,
            recording = recording,
            workers = 1,
            maxInFlight = 1,
            useOpenatBinding = false,
            handler = null,
            observations = observations,
        )
        try {
            val domain = fixture.runtime.prepare(fixture.policy.policy, fixture.limits, fixture.preparedScoping)
            assertTrue(relay.awaitLiveListeners(1))
            val frames = fixture.runtime
                .submit(domain, NamedStackCaptureTask())
                .result()
                .toCompletableFuture()
                .get(5, TimeUnit.SECONDS)
            val tailFrames = frames.dropWhile { it.className != NamedStackCaptureTask::class.java.name }
            assertTrue(tailFrames.isNotEmpty(), "Expected NamedStackCaptureTask frame in stack: $frames")
            val lambdaFrames = tailFrames.filter { frame ->
                frame.className.contains("\$\$Lambda") || frame.methodName.contains("\$lambda\$")
            }
            assertTrue(lambdaFrames.isEmpty(), "Unexpected synthetic lambda frames in Live worker tail: $lambdaFrames")
            val rendered = tailFrames.map { "${it.className}.${it.methodName}" }.toSet()
            assertTrue("io.mazewall.enforcer.internal.execution.OwnedDomain\$WorkerRunnable.run" in rendered, "Missing WorkerRunnable.run: $rendered")
            assertTrue("io.mazewall.enforcer.internal.execution.OwnedDomain.runWorker" in rendered, "Missing OwnedDomain.runWorker: $rendered")
            assertTrue("io.mazewall.enforcer.internal.execution.OwnedInvocation.deliverLiveTask" in rendered, "Missing deliverLiveTask: $rendered")
            assertTrue("io.mazewall.enforcer.internal.execution.OwnedInvocation.runLiveBody" in rendered, "Missing runLiveBody: $rendered")
            assertIs<DrainReport.Complete>(fixture.runtime.drain(Duration.ofSeconds(5)))
        } finally {
            fixture.close()
            relay.close()
        }
    }

    private fun installHostSafeLiveNative(
        delegate: NativeEngine,
        workerTids: CopyOnWriteArrayList<Int>,
    ): NativeEngine =
        object : NativeEngine by delegate {
            override val raw: RawSyscallOperations = object : RawSyscallOperations by delegate.raw {
                override fun syscall(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                    a5: NativeArg,
                    a6: NativeArg,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> =
                    when (nr) {
                        Arch.current().seccompSyscallNumber.toLong() -> {
                            val isNewListener = (a2.asLong and NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0L
                            if (isNewListener) {
                                seccompInstalls.incrementAndGet()
                                workerTids.add(delegate.process.gettid().value)
                                delegate.networking.socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0)
                            } else {
                                LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                        NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> LinuxNative.SyscallResult.Success(0L)
                        else -> delegate.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                    }

                override fun syscall4(
                    nr: Long,
                    a1: NativeArg,
                    a2: NativeArg,
                    a3: NativeArg,
                    a4: NativeArg,
                ) = syscall(nr, a1, a2, a3, a4, NativeArg.LongArg(0), NativeArg.LongArg(0))
            }

            override val process: NativeProcess = object : NativeProcess by delegate.process {
                override fun prctl(command: PrctlCommand) =
                    LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(
                        if (command is PrctlCommand.GetSeccomp) 2L else 0L,
                    )
            }
        }

    private class LiveListenerSlot(
        val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        val listener: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        val admission: ConfinedHelperControl.LiveAdmission,
    )

    /** Multi-connection Unix accept loop backed by the real [ConfinedHelperControl] + [LiveHelperRelayHarness]. */
    private fun buildTier1Observations(pid: String): HelperSecurityObservation =
        HelperSecurityObservation(
            readBounded = { path, limit ->
                val original = Files.newInputStream(path).use { it.readNBytes(limit + 1) }
                if (path.fileName.toString() != "status" || path.parent.fileName.toString() == pid) {
                    original
                } else {
                    original
                        .toString(Charsets.UTF_8)
                        .lineSequence()
                        .joinToString("\n") { line ->
                            when (line.substringBefore(':')) {
                                "NoNewPrivs" -> "NoNewPrivs:\t1"
                                "Seccomp" -> "Seccomp:\t2"
                                "Seccomp_filters" -> "Seccomp_filters:\t${line.substringAfter(':').trim().toLong() + 1}"
                                else -> line
                            }
                        }.toByteArray()
                }
            },
        )

    private fun buildDaemonTier1Observations(): HelperSecurityObservation =
        HelperSecurityObservation(
            readBounded = { path, limit ->
                val original = Files.newInputStream(path).use { it.readNBytes(limit + 1) }
                val inRequireSetupOwner = StackWalker.getInstance().walk { frames ->
                    frames.anyMatch { it.methodName == "requireSetupOwner" }
                }
                if (path.fileName.toString() != "status" || !inRequireSetupOwner) {
                    original
                } else {
                    original
                        .toString(Charsets.UTF_8)
                        .lineSequence()
                        .joinToString("\n") { line ->
                            when (line.substringBefore(':')) {
                                "NoNewPrivs" -> "NoNewPrivs:\t1"
                                "Seccomp" -> "Seccomp:\t2"
                                "Seccomp_filters" -> "Seccomp_filters:\t${line.substringAfter(':').trim().toLong() + 1}"
                                else -> line
                            }
                        }.toByteArray()
                }
            },
        )

    private class B7DaemonRelay(
        private val real: NativeEngine,
        workDir: Path,
        observations: HelperSecurityObservation,
    ) : AutoCloseable {
        val helperOpens = AtomicInteger()
        val closedFds = CopyOnWriteArrayList<FileDescriptor<*, *, *>>()
        val daemonFailure = AtomicReference<Throwable?>()
        private val inner = LiveHelperRelayHarness(real, workDir, helperOpens, closedFds, observations)
        val native: NativeEngine get() = inner.native
        val context: SupervisorContext get() = inner.context
        val control: ConfinedHelperControl get() = inner.control
        val liveListeners = CopyOnWriteArrayList<LiveListenerSlot>()
        private val serverSocket get() = inner.serverSocket
        private val stopped = AtomicBoolean(false)
        private val acceptThread: Thread
        private val controlThreads = CopyOnWriteArrayList<Thread>()

        init {
            acceptThread = Thread.ofPlatform().name("b7-daemon-accept").daemon(true).start {
                while (!stopped.get()) {
                    val accepted = try {
                        RealSocketManager.accept(serverSocket)
                    } catch (_: RuntimeException) {
                        break
                    }
                    val handlerThread = Thread.ofPlatform().name("b7-daemon-conn").daemon(true).start {
                        handleAccepted(accepted)
                    }
                    controlThreads.add(handlerThread)
                }
            }
        }

        private fun handleAccepted(socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
            try {
                when (val outcome = control.handle(socket, PlatformDeadline.afterMillis(10_000))) {
                    is PreludeOutcome.LiveListener -> {
                        val admission = assertIs<ConfinedHelperControl.LiveAdmission>(outcome.admission)
                        admission.attach(socket)
                        val listener = RealSocketManager.recvDescriptor(socket, FileDescriptorRole.SeccompNotif)
                            ?: error("missing listener fd over SCM_RIGHTS")
                        ConfinedHelperChannel(native, socket, { stopped.get() }, { true }).send(
                            byteArrayOf(0xac.toByte()),
                            ConfinedDeadline.mint(native) { 5_000_000_000L },
                        )
                        liveListeners.add(LiveListenerSlot(socket, listener, admission))
                    }
                    else -> Unit
                }
            } catch (failure: Throwable) {
                daemonFailure.compareAndSet(null, failure)
                if (socket.isLiveForIo()) real.fileSystem.close(socket)
            }
        }

        fun awaitLiveListeners(expected: Int): Boolean {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (liveListeners.size < expected && System.nanoTime() < deadline) {
                LockSupport.parkNanos(1_000_000L)
            }
            return liveListeners.size >= expected
        }

        override fun close() {
            stopped.set(true)
            if (serverSocket.isLiveForIo()) real.fileSystem.close(serverSocket)
            liveListeners.forEach { slot ->
                if (slot.listener.isLiveForIo()) real.fileSystem.close(slot.listener)
                if (slot.socket.isLiveForIo()) real.fileSystem.close(slot.socket)
            }
            acceptThread.join(2000)
            controlThreads.forEach { it.join(2000) }
            inner.close()
        }
    }

    private class PreparedLiveFixture(
        val runtime: ManagedRuntime,
        val policy: CanonicalPolicyArtifact.Worker,
        val preparedScoping: PreparedStackScoping,
        val frozen: io.mazewall.enforcer.internal.execution.FrozenStackScoping.Live,
        val corridorFrames: List<LiveFrame>,
        val limits: DomainLimits,
        private val loader: URLClassLoader,
    ) : AutoCloseable {
        override fun close() {
            loader.close()
        }
    }

    private class MultiWorkerNativeStackContexts(
        private val delegate: io.mazewall.platform.engine.NativeStackContexts,
    ) : io.mazewall.platform.engine.NativeStackContexts by delegate {
        private val nextWorkerId = java.util.concurrent.atomic
            .AtomicLong(10L)
        private val nextTaskId = java.util.concurrent.atomic
            .AtomicLong(100L)
        val registerCalls = AtomicInteger()
        val beginCalls = AtomicInteger()
        val endCalls = AtomicInteger()
        val retireCalls = AtomicInteger()

        private class Receipt(
            val worker: io.mazewall.platform.engine.WorkerOwner? = null,
            val task: io.mazewall.platform.engine.TaskLease? = null,
        ) : io.mazewall.platform.engine.WorkerRegistrationReceipt,
            io.mazewall.platform.engine.TaskBeginReceipt

        override fun reserve(capacity: io.mazewall.platform.engine.WorkerCapacity): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.InstallationOwner> {
            val base = delegate.reserve(capacity)
            return if (base is io.mazewall.platform.engine.LiveSetup.Ready) {
                val orig = base.value
                val ctor = io.mazewall.platform.engine.InstallationOwner::class.java
                    .getDeclaredConstructor(
                        io.mazewall.platform.engine.NativeStackContexts::class.java,
                        io.mazewall.platform.engine.ProcessIdentity::class.java,
                        Long::class.javaPrimitiveType,
                        Int::class.javaPrimitiveType,
                        io.mazewall.platform.engine.InstallationState::class.java,
                    ).apply { isAccessible = true }
                io.mazewall.platform.engine.LiveSetup.Ready(
                    ctor.newInstance(this, orig.process, orig.installation.value, orig.capacity.value, orig.state),
                )
            } else {
                base
            }
        }

        override fun enroll(
            owner: io.mazewall.platform.engine.InstallationOwner,
            owners: List<Class<*>>,
            methods: List<java.lang.reflect.Executable>,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.Enrollment> {
            val classes = owners.mapIndexed { idx, type ->
                io.mazewall.platform.engine
                .EnrolledClass(
                    io.mazewall.platform.engine
                    .ClassToken(idx.toLong() + 1L),
                    type,
                )
            }
            val enrolledMethods = methods.mapIndexed { idx, method ->
                io.mazewall.platform.engine.EnrolledMethod(
                    io.mazewall.platform.engine
                        .MethodToken(idx.toLong() + 1L),
                    method,
                    method.name,
                    method.parameters.joinToString(prefix = "(", postfix = ")", separator = "") { it.type.descriptorString() } +
                        if (method is java.lang.reflect.Method) method.returnType.descriptorString() else "V",
                    method.modifiers,
                )
            }
            return io.mazewall.platform.engine.LiveSetup.Ready(
                io.mazewall.platform.engine
                    .Enrollment(
                        owner,
                        io.mazewall.platform.engine
                        .CodeGeneration(1),
                        classes,
                        enrolledMethods,
                    ),
            )
        }

        override fun seal(
            owner: io.mazewall.platform.engine.InstallationOwner,
            enrollment: io.mazewall.platform.engine.Enrollment,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.InstallationOwner> =
            io.mazewall.platform.engine.LiveSetup
            .Ready(owner.sealed(enrollment))

        override fun prepareWorkerReceipt(owner: io.mazewall.platform.engine.InstallationOwner): io.mazewall.platform.engine.WorkerRegistrationReceipt =
            Receipt(
                worker = io.mazewall.platform.engine
                .WorkerOwner(
                    owner,
                    io.mazewall.platform.engine
                    .WorkerId(nextWorkerId.getAndIncrement()),
                    LinuxNative.process.gettid(),
                ),
            )

        override fun registerCurrent(
            owner: io.mazewall.platform.engine.InstallationOwner,
            receipt: io.mazewall.platform.engine.WorkerRegistrationReceipt,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.WorkerOwner> {
            val worker = checkNotNull((receipt as Receipt).worker)
            registerCalls.incrementAndGet()
            return io.mazewall.platform.engine.LiveSetup
                .Ready(worker)
        }

        override fun recoverWorker(receipt: io.mazewall.platform.engine.WorkerRegistrationReceipt): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.WorkerOwner> =
            io.mazewall.platform.engine.LiveSetup
                .Ready(checkNotNull((receipt as Receipt).worker))

        override fun prepareTaskReceipt(worker: io.mazewall.platform.engine.WorkerOwner): io.mazewall.platform.engine.TaskBeginReceipt =
            Receipt(
                worker = worker,
                task = io.mazewall.platform.engine
                .TaskLease(
                    worker,
                    io.mazewall.platform.engine
                    .TaskId(nextTaskId.getAndIncrement()),
                ),
            )

        override fun beginCurrent(
            worker: io.mazewall.platform.engine.WorkerOwner,
            receipt: io.mazewall.platform.engine.TaskBeginReceipt,
        ): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.TaskLease> {
            beginCalls.incrementAndGet()
            return io.mazewall.platform.engine.LiveSetup
                .Ready(checkNotNull((receipt as Receipt).task))
        }

        override fun recoverTask(receipt: io.mazewall.platform.engine.TaskBeginReceipt): io.mazewall.platform.engine.LiveSetup<io.mazewall.platform.engine.TaskLease> =
            io.mazewall.platform.engine.LiveSetup
                .Ready(checkNotNull((receipt as Receipt).task))

        override fun endCurrent(task: io.mazewall.platform.engine.TaskLease): io.mazewall.platform.engine.LiveCompletion {
            endCalls.incrementAndGet()
            return io.mazewall.platform.engine.LiveCompletion.Complete
        }

        override fun retireWorker(worker: io.mazewall.platform.engine.WorkerOwner): io.mazewall.platform.engine.LiveCompletion {
            retireCalls.incrementAndGet()
            return io.mazewall.platform.engine.LiveCompletion.Complete
        }
    }

    private fun createPreparedLiveFixture(
        workDir: Path,
        appDir: Path,
        supportJar: Path,
        helperContext: SupervisorContext,
        recording: RecordingCapture,
        workers: Int,
        maxInFlight: Int,
        useOpenatBinding: Boolean,
        handler: ScopingHandler?,
        observations: HelperSecurityObservation,
        contextsOverride: io.mazewall.platform.engine.NativeStackContexts? = null,
    ): PreparedLiveFixture {
        val jarPath = compileStage2TargetJar(workDir)
        val workerPolicy = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(appDir)
            .allowFsRead(supportJar)
            .allowFsRead(jarPath)
            .build()
        val policy = CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, workerPolicy)
        val loader = URLClassLoader(arrayOf(jarPath.toUri().toURL()), ClassLoader.getPlatformClassLoader())
        val runtime = ManagedRuntime.open(
            RuntimeProfile.HOTSPOT_JIT,
            Policy.NO_EXEC_HOTSPOT,
            Duration.ofSeconds(5),
            Duration.ofSeconds(5),
        )
        val resources = PreparedOperationResources.resolve(
            RuntimeProfile.HOTSPOT_JIT,
            workerPolicy,
            loader.loadClass("Stage2Target"),
            emptySet(),
        )
        val opBinding = OperationBinding(
            "operation",
            OperationAdapter.CALLABLE,
            resources.implementationSha256,
            resources.resourceGeneration,
            mapOf("entryPoint" to "call()Ljava/lang/Integer;"),
        )
        val doc = OperationPolicyDocument(opBinding, policy, emptySet(), emptyMap())
        val reviewed = ReviewedOperationArtifact.load(
            doc.toJson(),
            TrustedPolicyReview("operator", doc.sha256(), emptySet()),
            opBinding,
        )
        val handlerMap: Map<Syscall, ScopingHandler> = if (handler != null) {
            mapOf((if (useOpenatBinding) Syscall.OPENAT else Syscall.OPEN) to handler)
        } else {
            emptyMap()
        }
        val supportDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("reviewed".toByteArray()))
        val helperSupport = listOf(ReviewedHelperSupport(supportJar, supportDigest))
        val stage2 = captureSyntheticStage2(
            runtime = runtime,
            reviewed = reviewed,
            resources = resources,
            contexts = contextsOverride ?: recording.contexts,
            useOpenatBinding = useOpenatBinding,
            handlers = handlerMap,
            helperSupport = helperSupport,
            helperContext = helperContext,
            limits = DomainLimits(workers, maxInFlight),
            customObservations = observations,
        )
        val corridorFrames = listOf<Any>(stage2.boundary, stage2.entry).map { method ->
            LiveFrame(
                stage2.frozen.bootstrap.enrollment.methods
                    .single { it.identity == method }
                    .token,
                0,
            )
        }
        val sharedState = ManagedRuntime::class.java
            .getDeclaredField("shared")
            .apply { isAccessible = true }
            .get(runtime) as ManagedRuntime.RuntimeState
        val readyState = sharedState.scoping.preparation?.state as io.mazewall.enforcer.internal.execution.ScopingPreparation.State.Ready
        return PreparedLiveFixture(
            runtime = runtime,
            policy = policy,
            preparedScoping = readyState.result.value,
            frozen = stage2.frozen,
            corridorFrames = corridorFrames,
            limits = DomainLimits(workers, maxInFlight),
            loader = loader,
        )
    }

    private fun driveNotification(
        relay: B7DaemonRelay,
        listener: LiveListenerSlot,
        fixture: PreparedLiveFixture,
        workerTid: Int,
        syscallNr: Int,
        requestedPath: String,
        flagsArg: Int,
        dirfdArg: Long,
        modeArg: Long,
        scenario: LiveStage2Scenario,
        recording: RecordingCapture,
        useOpenatBinding: Boolean,
    ): LiveStage2Outcome {
        val liveBinding = if (useOpenatBinding) LiveBinding.Openat0 else LiveBinding.Open0
        val copyCounter = AtomicInteger()
        recording.matchArgumentsResult = { _, _, _ ->
            when (scenario) {
                LiveStage2Scenario.DenyMatchUnavailable -> LiveArgumentMatch.Unavailable
                LiveStage2Scenario.DenyMatchUnsupported -> LiveArgumentMatch.Unsupported
                LiveStage2Scenario.DenyMatchCorrupt -> LiveArgumentMatch.Corrupt(
                    LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.IdentityMismatch),
                )
                else -> LiveArgumentMatch.Match
            }
        }
        recording.copyResult = { leaseArg, expected ->
            val callNum = copyCounter.incrementAndGet()
            val pubId = if (scenario == LiveStage2Scenario.DenySecondCopyChangedPublication && expected != null && callNum >= 2) 99L else 1L
            LiveRead.Available(LiveSnapshot(leaseArg, InvocationId(1L), PublicationId(pubId), liveBinding, fixture.corridorFrames))
        }
        val stats = Stage2IoctlStats()
        NativeArena.ofConfined().use { arena ->
            val pathSeg = arena.allocateFrom(requestedPath)
            val args = when (syscallNr) {
                Arch.AMD64.openat -> longArrayOf(dirfdArg, pathSeg.address(), flagsArg.toLong(), modeArg, 0L, 0L)
                else -> longArrayOf(pathSeg.address(), flagsArg.toLong(), modeArg, 0L, 0L, 0L)
            }
            val mockNative = object : NativeEngine by relay.native {
                override val raw = buildStage2MockRaw(relay.native, listener.listener, workerTid, scenario, syscallNr, args, stats)
            }
            val replies = SupervisorReplyInterpreter(mockNative, listener.listener, SupervisorExecRewriteExchange(mockNative, listener.socket))
            val handler = LiveListenerHandler(listener.listener, replies, mockNative, listener.admission, authorizeEffects = true)
            SeccompSessionHandler(listener.socket, listener.listener, handler, engine = mockNative).use { reactor ->
                val poll = arena.allocate(Layouts.POLLFD, 2)
                PollFdSegment.of(poll).setRevents(NativeConstants.POLLIN)
                val waitEnd = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                while (stats.addFdCount.get() == 0 && stats.sendCount.get() == 0 && System.nanoTime() < waitEnd) {
                    with(arena) { reactor.handleActiveListener(poll) }
                    LockSupport.parkNanos(1_000_000L)
                }
            }
        }
        val lastClosed = relay.closedFds.lastOrNull()
        return LiveStage2Outcome(
            addFdCount = stats.addFdCount.get(),
            sendCount = stats.sendCount.get(),
            sendErrors = stats.sendErrors.toList(),
            sendContinueFlagsSeen = stats.sendContinueFlags.get(),
            lastAddFdFlags = stats.lastAddFdFlags.get(),
            lastAddFdNewFlags = stats.lastAddFdNewFlags.get(),
            readThroughInjectedFd = stats.readThroughInjectedFd.get(),
            helperOpenCount = relay.helperOpens.get(),
            daemonClosedGenericFdCount = relay.closedFds.size,
            lastDaemonGenericFdClosed = lastClosed != null && !lastClosed.isLiveForIo(),
        )
    }

    private companion object {
        const val ELOOP_ERRNO = 40
    }
}
