package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.InstallationEnvironment
import io.mazewall.enforcer.api.KernelCapability
import io.mazewall.enforcer.api.MockProcess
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
import io.mazewall.enforcer.api.execution.ManagedRuntime
import io.mazewall.enforcer.api.execution.PreparedOperationResources
import io.mazewall.enforcer.internal.execution.FrozenStackScoping
import io.mazewall.enforcer.internal.execution.HelperBinding
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.LiveCancellationPermit
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.OwnedInvocation
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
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
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.daemon.PreludeOutcome
import io.mazewall.platform.seccomp.daemon.SeccompSessionHandler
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
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import io.mazewall.platform.lifecycle.Deadline as PlatformDeadline

class LiveAuthorizationFlowTest {
    @TempDir
    lateinit var directory: Path

    private lateinit var previousNative: NativeEngine
    private lateinit var realNative: NativeEngine
    private lateinit var safeNative: NativeEngine

    @BeforeEach
    fun installSafeNativeBoundary() {
        previousNative = LinuxNative.engineIdentity as NativeEngine
        realNative = LinuxNative.snapshot()
        val raw = object : RawSyscallOperations by realNative.raw {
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
                    Arch.current().seccompSyscallNumber.toLong() -> LinuxNative.SyscallResult.Success(0L)
                    NativeConstants.LANDLOCK_RESTRICT_SELF_NR -> LinuxNative.SyscallResult.Success(0L)
                    else -> realNative.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                }

            override fun syscall4(
                nr: Long,
                a1: NativeArg,
                a2: NativeArg,
                a3: NativeArg,
                a4: NativeArg,
            ) = syscall(nr, a1, a2, a3, a4, NativeArg.LongArg(0), NativeArg.LongArg(0))
        }
        LinuxNative.setEngine(
            object : NativeEngine by realNative {
                override val raw = raw
                override val process = object : NativeProcess by realNative.process {
                    override fun prctl(command: PrctlCommand) =
                        LinuxNative.SyscallResult.Success<Long, LinuxNative.SyscallHandledState.Unhandled>(
                            if (command is PrctlCommand.GetSeccomp) 2L else 0L,
                        )
                }
            },
        )
        safeNative = LinuxNative.snapshot()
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
    fun restoreNativeBoundary() {
        LinuxNative.setEngine(previousNative)
        Platform.resetToDefault()
        ContainmentStateRegistry.threadState = ContainerState()
        ContainmentStateRegistry.processState = ContainerState()
    }

    @Test
    fun `Live helper readiness symmetry holds while production Live activation guards stay closed`() {
        val workDir = Files.createTempDirectory(directory, "b5-symmetry")
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")
        val helperProcess = MockProcess(ProcessHandle.current().pid())
        val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
        val obs = HelperSecurityObservation().observeAncestry(pid, realNative.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        val fakeContext = SupervisorContext(
            workDir.resolve("unused.sock").toString(),
            workDir,
            helperProcess,
            Thread {},
            SocketHelperProcess.ConfinedStartup(obs, obs),
            obs,
            SupervisorLogTail(),
        )
        val recording = RecordingCapture(completeCapture = true)
        val target = PreparedStage2Target.compileAndCapture(
            workDir = workDir,
            real = safeNative,
            appDir = appDir,
            supportJar = supportJar,
            helperContext = fakeContext,
            useOpenatBinding = false,
            handler = null,
            scenario = LiveStage2Scenario.AllowOpen0Cloexec,
            customRecording = recording,
        )
        try {
            val domain = target.domainInstance
            val requireHelperReady = OwnedDomain::class.java
                .getDeclaredMethod("requireHelperReady", ConfinedDeadline::class.java)
                .apply { isAccessible = true }
            val readyFailure = assertFailsWith<java.lang.reflect.InvocationTargetException> {
                requireHelperReady.invoke(domain, ConfinedDeadline.mint(realNative) { 5_000_000_000L })
            }
            assertIs<IllegalArgumentException>(readyFailure.targetException)

            val scopingGuard = assertFailsWith<UnsupportedOperationException> {
                ContainedExecutors.installOnCurrentThread(
                    target.policy.definition,
                    target.frozenScoping,
                    InstallationEnvironment.capture(),
                    null,
                    null,
                )
            }
            assertEquals("Live stack scoping dispatcher is not available", scopingGuard.message)

            val runWorkerGuard = assertFailsWith<UnsupportedOperationException> {
                val requireStart = Class
                    .forName("io.mazewall.enforcer.internal.execution.OwnedDomainKt")
                    .declaredMethods
                    .single { it.name == "requireSupportedScopingStart" }
                    .apply { isAccessible = true }
                try {
                    requireStart.invoke(null, target.frozenScoping)
                } catch (wrapped: java.lang.reflect.InvocationTargetException) {
                    throw wrapped.targetException
                }
            }
            assertEquals("Live stack scoping dispatcher is not available", runWorkerGuard.message)
        } finally {
            target.closeWithoutRetirement()
        }
    }

    @Test
    fun `Stage 2 Live authorization opens approved files via confined helper ADDFD_SEND with zero CONTINUE`() {
        val cloexecResult = runStage2Scenario(LiveStage2Scenario.AllowOpen0Cloexec)
        assertEquals(1, cloexecResult.addFdCount)
        assertEquals(0, cloexecResult.sendCount)
        assertEquals(NativeConstants.O_CLOEXEC, cloexecResult.lastAddFdNewFlags)
        assertEquals(NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt(), cloexecResult.lastAddFdFlags)
        assertEquals("live-app-payload", cloexecResult.readThroughInjectedFd)

        val noCloexecResult = runStage2Scenario(LiveStage2Scenario.AllowOpen0ZeroFlags)
        assertEquals(1, noCloexecResult.addFdCount)
        assertEquals(0, noCloexecResult.sendCount)
        assertEquals(0, noCloexecResult.lastAddFdNewFlags)
        assertEquals("live-app-payload", noCloexecResult.readThroughInjectedFd)

        val openatResult = runStage2Scenario(LiveStage2Scenario.AllowOpenatAtFdcwd)
        assertEquals(1, openatResult.addFdCount)
        assertEquals(0, openatResult.sendCount)
        assertEquals("live-app-payload", openatResult.readThroughInjectedFd)

        val loweredResult = runStage2Scenario(LiveStage2Scenario.AllowLoweredOpenatWithOpen0)
        assertEquals(1, loweredResult.addFdCount)
        assertEquals(0, loweredResult.sendCount)
        assertEquals("live-app-payload", loweredResult.readThroughInjectedFd)

        val supportResult = runStage2Scenario(LiveStage2Scenario.AllowRuntimeSupport)
        assertEquals(1, supportResult.addFdCount)
        assertEquals(0, supportResult.sendCount)
        assertEquals("reviewed", supportResult.readThroughInjectedFd)
    }

    @Test
    fun `Stage 2 Live authorization fails closed across route argument memory path handler snapshot and ID_VALID negatives`() {
        val epermCases = listOf(
            LiveStage2Scenario.DenyWriteFlags,
            LiveStage2Scenario.DenyBadMode,
            LiveStage2Scenario.DenyNonAtFdcwd,
            LiveStage2Scenario.DenyOpenSyscallOnOpenat0,
            LiveStage2Scenario.DenyMatchUnavailable,
            LiveStage2Scenario.DenyMatchUnsupported,
            LiveStage2Scenario.DenyMatchCorrupt,
            LiveStage2Scenario.DenyNullPathAddress,
            LiveStage2Scenario.DenyOutsideRootPath,
            LiveStage2Scenario.DenyTraversalPath,
            LiveStage2Scenario.DenyHandlerReturnsFalse,
            LiveStage2Scenario.DenyHandlerThrows,
            LiveStage2Scenario.DenyHandlerCannotWidenOutsidePath,
            LiveStage2Scenario.DenySecondCopyChangedPublication,
            LiveStage2Scenario.DenyNotifExpiredBeforeHelper,
            LiveStage2Scenario.DenyNotifExpiredAfterHelperOpened,
        )
        epermCases.forEach { scenario ->
            val outcome = runStage2Scenario(scenario)
            assertEquals(0, outcome.addFdCount, "Unexpected ADDFD for $scenario")
            assertEquals(0, outcome.sendContinueFlagsSeen, "CONTINUE forbidden for $scenario")
            assertEquals(listOf(-NativeConstants.EPERM), outcome.sendErrors, "Expected EPERM for $scenario")
        }

        val helperDeniedSymlink = runStage2Scenario(LiveStage2Scenario.HelperDeniesSymlinkEscape)
        assertEquals(0, helperDeniedSymlink.addFdCount)
        assertEquals(0, helperDeniedSymlink.sendContinueFlagsSeen)
        assertEquals(listOf(-ELOOP_ERRNO), helperDeniedSymlink.sendErrors)

        val expiredBefore = runStage2Scenario(LiveStage2Scenario.DenyNotifExpiredBeforeHelper)
        assertEquals(0, expiredBefore.helperOpenCount)

        val expiredAfter = runStage2Scenario(LiveStage2Scenario.DenyNotifExpiredAfterHelperOpened)
        assertEquals(1, expiredAfter.helperOpenCount)
        assertEquals(0, expiredAfter.addFdCount)
        assertEquals(1, expiredAfter.daemonClosedGenericFdCount)
        assertTrue(expiredAfter.lastDaemonGenericFdClosed)
    }

    private fun runStage2Scenario(scenario: LiveStage2Scenario): LiveStage2Outcome {
        val workDir = Files.createTempDirectory(directory, scenario.name)
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val allowedFile = Files.writeString(appDir.resolve("hello.txt"), "live-app-payload")
        val outsideFile = Files.writeString(workDir.resolve("outside.txt"), "forbidden")
        val symlinkEscape = Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")

        val useOpenatBinding = scenario == LiveStage2Scenario.AllowOpenatAtFdcwd || scenario == LiveStage2Scenario.DenyOpenSyscallOnOpenat0
        val syscallNr = when (scenario) {
            LiveStage2Scenario.AllowOpenatAtFdcwd,
            LiveStage2Scenario.AllowLoweredOpenatWithOpen0,
            LiveStage2Scenario.DenyNonAtFdcwd,
            -> Arch.AMD64.openat
            else -> Arch.AMD64.open
        }
        val flagsArg = when (scenario) {
            LiveStage2Scenario.AllowOpen0ZeroFlags -> 0
            LiveStage2Scenario.DenyWriteFlags -> 1
            else -> NativeConstants.O_CLOEXEC
        }
        val modeArg = if (scenario == LiveStage2Scenario.DenyBadMode) 0x1a4L else 0L
        val dirfdArg = when (scenario) {
            LiveStage2Scenario.AllowLoweredOpenatWithOpen0 -> NativeConstants.AT_FDCWD.toLong() and 0xffff_ffffL
            LiveStage2Scenario.AllowOpenatAtFdcwd -> NativeConstants.AT_FDCWD.toLong()
            LiveStage2Scenario.DenyNonAtFdcwd -> 7L
            else -> 0L
        }
        val requestedPath = when (scenario) {
            LiveStage2Scenario.AllowRuntimeSupport -> supportJar.toString()
            LiveStage2Scenario.DenyOutsideRootPath, LiveStage2Scenario.DenyHandlerCannotWidenOutsidePath -> outsideFile.toString()
            LiveStage2Scenario.DenyTraversalPath -> "$appDir/../outside.txt"
            LiveStage2Scenario.HelperDeniesSymlinkEscape -> symlinkEscape.toString()
            else -> allowedFile.toString()
        }

        val handler: ScopingHandler? = when (scenario) {
            LiveStage2Scenario.DenyHandlerReturnsFalse -> { _, _, _ -> false }
            LiveStage2Scenario.DenyHandlerThrows -> { _, _, _ -> throw IllegalStateException("handler denied") }
            LiveStage2Scenario.DenyHandlerCannotWidenOutsidePath -> { _, _, _ -> true }
            else -> null
        }

        val helperOpenCount = AtomicInteger()
        val daemonClosedGenericFds = CopyOnWriteArrayList<FileDescriptor<*, *, *>>()

        val fixture = LiveHelperRelayHarness(safeNative, workDir, helperOpenCount, daemonClosedGenericFds)
        try {
            val target = PreparedStage2Target.compileAndCapture(
                workDir = workDir,
                real = safeNative,
                appDir = appDir,
                supportJar = supportJar,
                helperContext = fixture.context,
                useOpenatBinding = useOpenatBinding,
                handler = handler,
                scenario = scenario,
            )
            try {
                target.publishSession()
                fixture.setup(target.plan, target.sessionFuture, target.binding, target.resources.native)
                target.attachSessionAndStartWorker()
                return target.executeNotification(
                    fixture = fixture,
                    scenario = scenario,
                    syscallNr = syscallNr,
                    dirfdArg = dirfdArg,
                    flagsArg = flagsArg,
                    modeArg = modeArg,
                    requestedPath = requestedPath,
                    helperOpenCount = helperOpenCount,
                    daemonClosedGenericFds = daemonClosedGenericFds,
                )
            } finally {
                target.close()
            }
        } finally {
            fixture.close()
        }
    }

    private class PreparedStage2Target(
        val runtime: ManagedRuntime,
        val loader: URLClassLoader,
        val resources: PreparedOperationResources,
        val policy: CanonicalPolicyArtifact.Worker,
        val plan: PreparedHelperReadPlan,
        val binding: ConfinedBinding,
        val sessionFuture: AtomicReference<ConfinedHelperSession?>,
        val domainInstance: OwnedDomain,
        val frozenScoping: FrozenStackScoping.Live,
        private val workerSlotObj: LiveWorkerSlot,
        private val workerRelease: CountDownLatch,
        private val entry: java.lang.reflect.Method,
        private val boundary: java.lang.reflect.Method,
        private val recording: RecordingCapture,
        private val real: NativeEngine,
        private val useOpenatBinding: Boolean,
    ) : AutoCloseable {
        private var workerThread: Thread? = null
        private val workerOwnerRef = AtomicReference<WorkerOwner?>()
        private val receiptRef = AtomicReference<LiveValidationTransport?>()
        private val invocationRef = AtomicReference<OwnedInvocation<Int>?>()
        private var startPublish: CountDownLatch? = null
        private var taskPublished: CountDownLatch? = null
        private var workerFailureRef: AtomicReference<Throwable?>? = null

        fun publishSession() {
            domainInstance.javaClass
                .getDeclaredField("helperPlan")
                .apply { isAccessible = true }
                .set(domainInstance, plan)
            val retirement = domainInstance.javaClass
                .getDeclaredField("retirement")
                .apply { isAccessible = true }
                .get(domainInstance)
            retirement
                ?.javaClass
                ?.getDeclaredMethod("start")
                ?.apply { isAccessible = true }
                ?.invoke(retirement)
            domainInstance.javaClass
                .getDeclaredField("helperPreparationEnded")
                .apply { isAccessible = true }
                .get(domainInstance)
                .let { latch -> (latch as CountDownLatch).countDown() }
        }

        fun attachSessionAndStartWorker() {
            val session = checkNotNull(sessionFuture.get())
            domainInstance.javaClass
                .getDeclaredField("helperSession")
                .apply { isAccessible = true }
                .set(domainInstance, session)
            val workersObj = domainInstance.javaClass
                .getDeclaredField("liveWorkers")
                .apply { isAccessible = true }
                .get(domainInstance)
            val registerMethod = workersObj.javaClass
                .getDeclaredMethod("register", LiveWorkerSlot::class.java, FrozenStackScoping.Live::class.java)
                .apply { isAccessible = true }

            val registeredLatch = CountDownLatch(1)
            val publishTaskSignal = CountDownLatch(1)
            val taskPublishedLatch = CountDownLatch(1)
            val workerFailure = AtomicReference<Throwable?>()

            val worker = Thread.ofPlatform().name("stage2-live-worker").daemon(true).unstarted {
                RuntimeWorkerContext.enter(domainInstance, frozenScoping)
                try {
                    val registered = registerMethod.invoke(workersObj, workerSlotObj, frozenScoping) as WorkerOwner
                    workerOwnerRef.set(registered)
                    RuntimeWorkerContext.bindLiveWorker(registered)
                    receiptRef.set(domainInstance.liveWorkerAdmission.reserveLiveValidation(workerSlotObj))
                    registeredLatch.countDown()
                    assertTrue(publishTaskSignal.await(5, TimeUnit.SECONDS))
                    checkNotNull(invocationRef.get()).run()
                } catch (problem: Throwable) {
                    workerFailure.set(problem)
                    registeredLatch.countDown()
                    taskPublishedLatch.countDown()
                } finally {
                    RuntimeWorkerContext.exit()
                }
            }
            workerSlotObj.thread = worker
            workerThread = worker
            worker.start()
            assertTrue(registeredLatch.await(5, TimeUnit.SECONDS))
            workerFailure.get()?.let { throw AssertionError("Worker registration failed", it) }

            startPublish = publishTaskSignal
            taskPublished = taskPublishedLatch
            workerFailureRef = workerFailure
        }

        fun executeNotification(
            fixture: LiveHelperRelayHarness,
            scenario: LiveStage2Scenario,
            syscallNr: Int,
            dirfdArg: Long,
            flagsArg: Int,
            modeArg: Long,
            requestedPath: String,
            helperOpenCount: AtomicInteger,
            daemonClosedGenericFds: CopyOnWriteArrayList<FileDescriptor<*, *, *>>,
        ): LiveStage2Outcome {
            val workerOwner = checkNotNull(workerOwnerRef.get())
            val daemonPair = NativeArena.ofConfined().use { arena ->
                val result = real.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, arena.allocate(8))
                result.getFdOrThrow("live daemon socket", FileDescriptorRole.UnixSocket) to
                    result.getFdOrThrow("live receiver socket", FileDescriptorRole.UnixSocket)
            }
            val daemonSocket = daemonPair.first
            val receiverSocket = daemonPair.second
            val listener = real.networking
                .socket(1, 1 or NativeConstants.SOCK_CLOEXEC, 0)
                .getFdOrThrow("stage2 fake listener", FileDescriptorRole.SeccompNotif)
            val preludeDone = CompletableFuture<PreludeOutcome>()
            val preludeThread = Thread.ofPlatform().name("stage2-live-prelude").daemon(true).start {
                try {
                    preludeDone.complete(
                        fixture.control.handle(
                            daemonSocket,
                            PlatformDeadline.afterMillis(5000),
                        ),
                    )
                } catch (problem: Throwable) {
                    preludeDone.completeExceptionally(problem)
                }
            }
            val receipt = checkNotNull(receiptRef.get())

            val corridorTokens = listOf(boundary, entry).map { m ->
                frozenScoping.bootstrap.enrollment.methods
                    .single { it.identity == m }
                    .token
            }
            val frames = corridorTokens.map { LiveFrame(it, 0) }
            val liveBinding = if (useOpenatBinding) LiveBinding.Openat0 else LiveBinding.Open0
            val copyCounter = AtomicInteger()
            recording.copyResult = { leaseArg, expected ->
                val callNum = copyCounter.incrementAndGet()
                val pubId = if (scenario == LiveStage2Scenario.DenySecondCopyChangedPublication && expected != null && callNum >= 2) 99L else 1L
                LiveRead.Available(LiveSnapshot(leaseArg, InvocationId(1L), PublicationId(pubId), liveBinding, frames))
            }

            val permit = domainInstance.javaClass
                .getDeclaredField("liveCancellationPermit")
                .apply { isAccessible = true }
                .get(domainInstance) as LiveCancellationPermit
            val invocation = OwnedInvocation(
                domainInstance,
                Callable {
                    checkNotNull(taskPublished).countDown()
                    workerRelease.await(10, TimeUnit.SECONDS)
                    1
                },
                permit,
            )
            invocationRef.set(invocation)

            val lifetimeType = Class.forName("io.mazewall.enforcer.internal.supervisor.LiveInstallationLifetime")
            val lifetime = lifetimeType
                .getDeclaredConstructor(Thread::class.java, NativeEngine::class.java, LiveValidationTransport::class.java)
                .apply { isAccessible = true }
                .newInstance(checkNotNull(workerThread), real, receipt)

            fun callLifetime(
                name: String,
                vararg values: Any,
            ) = lifetimeType.declaredMethods
                .single { it.name == name && it.parameterCount == values.size }
                .apply { isAccessible = true }
                .invoke(lifetime, *values)

            val ready = CountDownLatch(1)
            val stats = Stage2IoctlStats()

            try {
                receipt.send(receiverSocket, ConfinedDeadline.mint(real) { 5_000_000_000L })
                val outcome = assertIs<PreludeOutcome.LiveListener>(preludeDone.get(5, TimeUnit.SECONDS))
                val admission = assertIs<ConfinedHelperControl.LiveAdmission>(outcome.admission)
                admission.attach(daemonSocket)

                callLifetime("start")
                callLifetime("attach", receiverSocket, ready)
                ConfinedHelperChannel(real, daemonSocket, { false }, { true }).send(
                    byteArrayOf(0xac.toByte()),
                    ConfinedDeadline.mint(real) { 5_000_000_000L },
                )
                assertTrue(ready.await(5, TimeUnit.SECONDS))

                val phaseField = domainInstance.javaClass.getDeclaredField("phase").apply { isAccessible = true }
                phaseField.set(domainInstance, io.mazewall.enforcer.internal.execution.GenerationPhase.Ready)
                @Suppress("UNCHECKED_CAST")
                val pending = domainInstance.javaClass
                    .getDeclaredField("pending")
                    .apply { isAccessible = true }
                    .get(domainInstance) as MutableSet<Any>
                pending.add(invocation)
                checkNotNull(startPublish).countDown()
                assertTrue(checkNotNull(taskPublished).await(5, TimeUnit.SECONDS))
                workerFailureRef?.get()?.let { throw AssertionError("Worker task publish failed", it) }

                NativeArena.ofConfined().use { arena ->
                    val pathSeg = if (scenario == LiveStage2Scenario.DenyNullPathAddress) null else arena.allocateFrom(requestedPath)
                    val pathAddr = pathSeg?.address() ?: 0L
                    val args = when (syscallNr) {
                        Arch.AMD64.openat -> longArrayOf(dirfdArg, pathAddr, flagsArg.toLong(), modeArg, 0L, 0L)
                        else -> longArrayOf(pathAddr, flagsArg.toLong(), modeArg, 0L, 0L, 0L)
                    }
                    val mockNative = object : NativeEngine by real {
                        override val raw = buildStage2MockRaw(real, listener, workerOwner.tid.value, scenario, syscallNr, args, stats)
                    }
                    val replies = SupervisorReplyInterpreter(
                        mockNative,
                        listener,
                        SupervisorExecRewriteExchange(mockNative, daemonSocket),
                        TraceeDescriptorImporter(mockNative),
                    )
                    val handler = LiveListenerHandler(listener, replies, mockNative, admission, authorizeEffects = true)
                    SeccompSessionHandler(daemonSocket, listener, handler, engine = mockNative).use { reactor ->
                        val poll = arena.allocate(Layouts.POLLFD, 2)
                        PollFdSegment.of(poll).setRevents(NativeConstants.POLLIN)
                        val waitEnd = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                        while (stats.addFdCount.get() == 0 && stats.sendCount.get() == 0 && System.nanoTime() < waitEnd) {
                            with(arena) { reactor.handleActiveListener(poll) }
                            LockSupport.parkNanos(1_000_000L)
                        }
                    }
                }
            } finally {
                preludeThread.join(2000)
                workerRelease.countDown()
                workerThread?.join(3000)
                runCatching { callLifetime("closeAndAwait") }
                if (listener.isLiveForIo()) real.fileSystem.close(listener)
                if (daemonSocket.isLiveForIo()) real.fileSystem.close(daemonSocket)
                if (receiverSocket.isLiveForIo()) real.fileSystem.close(receiverSocket)
            }
            val lastDaemonGenericFd = daemonClosedGenericFds.lastOrNull()
            return LiveStage2Outcome(
                addFdCount = stats.addFdCount.get(),
                sendCount = stats.sendCount.get(),
                sendErrors = stats.sendErrors.toList(),
                sendContinueFlagsSeen = stats.sendContinueFlags.get(),
                lastAddFdFlags = stats.lastAddFdFlags.get(),
                lastAddFdNewFlags = stats.lastAddFdNewFlags.get(),
                readThroughInjectedFd = stats.readThroughInjectedFd.get(),
                helperOpenCount = helperOpenCount.get(),
                daemonClosedGenericFdCount = daemonClosedGenericFds.size,
                lastDaemonGenericFdClosed = lastDaemonGenericFd != null && !lastDaemonGenericFd.isLiveForIo(),
            )
        }

        override fun close() {
            workerRelease.countDown()
            workerThread?.join(3000)
            domainInstance.beginDrain()
            domainInstance.awaitRetirement(Deadline.afterDuration(Duration.ofSeconds(5)))
            unregisterDomainFromRuntime()
            runtime.drain(Duration.ofSeconds(5))
            loader.close()
        }

        fun closeWithoutRetirement() {
            workerRelease.countDown()
            workerThread?.join(3000)
            domainInstance.beginDrain()
            domainInstance.awaitRetirement(Deadline.afterDuration(Duration.ofSeconds(5)))
            unregisterDomainFromRuntime()
            plan.close()
            resources.close()
            runtime.drain(Duration.ofSeconds(5))
            loader.close()
        }

        private fun unregisterDomainFromRuntime() {
            val state = ManagedRuntime::class.java
                .getDeclaredField("shared")
                .apply { isAccessible = true }
                .get(runtime)
            val domainsField = state.javaClass.getDeclaredField("domains").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            (domainsField.get(state) as MutableMap<Any, Any>).remove(domainInstance.registrationKey)
        }

        companion object {
            fun compileAndCapture(
                workDir: Path,
                real: NativeEngine,
                appDir: Path,
                supportJar: Path,
                helperContext: SupervisorContext,
                useOpenatBinding: Boolean,
                handler: ScopingHandler?,
                scenario: LiveStage2Scenario,
                customRecording: RecordingCapture = RecordingCapture(completeCapture = true),
            ): PreparedStage2Target {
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
                val artifact = createReviewedStage2Artifact(policy, resources)
                val handlerMap: Map<Syscall, ScopingHandler> = if (handler != null) {
                    mapOf((if (useOpenatBinding) Syscall.OPENAT else Syscall.OPEN) to handler)
                } else {
                    emptyMap()
                }
                customRecording.matchArgumentsResult = { _, _, _ -> matchArgumentsForScenario(scenario) }
                val supportDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("reviewed".toByteArray()))
                val helperSupport = listOf(ReviewedHelperSupport(supportJar, supportDigest))
                val stage2 = captureSyntheticStage2(
                    runtime = runtime,
                    reviewed = artifact,
                    resources = resources,
                    contexts = customRecording.contexts,
                    useOpenatBinding = useOpenatBinding,
                    handlers = handlerMap,
                    helperSupport = helperSupport,
                    helperContext = helperContext,
                )
                val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
                val baseline = HelperSecurityObservation().observeAncestry(pid, Tid(pid.value), HelperSecurityObservation.Lineage.Bootstrap)
                val domain = OwnedDomain(
                    generation = 1L,
                    limits = DomainLimits(1, 1),
                    policy = policy.definition,
                    environment = InstallationEnvironment.capture(),
                    preparedLandlock = null,
                    preparedOperation = resources,
                    name = "live-stage2",
                    scoping = stage2.frozen,
                )
                val slot = attachStage2DomainToRuntime(runtime, domain)
                val helperBinding = HelperBinding(
                    pid,
                    baseline.identity.startTimeTicks,
                    1L,
                    resources.resources.generation,
                    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(policy.toJson().toByteArray())),
                )
                val plan = PreparedHelperReadPlan.capture(
                    policy,
                    resources.resources,
                    helperBinding,
                    helperSupport,
                    HelperSupportLifetime.NoWriters,
                    resources.native,
                    baseline.ancestry,
                )
                return PreparedStage2Target(
                    runtime = runtime,
                    loader = loader,
                    resources = resources,
                    policy = policy,
                    plan = plan,
                    binding = plan.manifest.binding,
                    sessionFuture = AtomicReference(),
                    domainInstance = domain,
                    frozenScoping = stage2.frozen,
                    workerSlotObj = slot,
                    workerRelease = CountDownLatch(1),
                    entry = stage2.entry,
                    boundary = stage2.boundary,
                    recording = customRecording,
                    real = real,
                    useOpenatBinding = useOpenatBinding,
                )
            }

            private fun createReviewedStage2Artifact(
                policy: CanonicalPolicyArtifact.Worker,
                resources: PreparedOperationResources,
            ): ReviewedOperationArtifact {
                val opBinding = OperationBinding(
                    "operation",
                    OperationAdapter.CALLABLE,
                    resources.implementationSha256,
                    resources.resourceGeneration,
                    mapOf("entryPoint" to "call()Ljava/lang/Integer;"),
                )
                val document = OperationPolicyDocument(opBinding, policy, emptySet(), emptyMap())
                return ReviewedOperationArtifact.load(
                    document.toJson(),
                    TrustedPolicyReview("operator", document.sha256(), emptySet()),
                    opBinding,
                )
            }

            private fun matchArgumentsForScenario(scenario: LiveStage2Scenario): LiveArgumentMatch =
                when (scenario) {
                    LiveStage2Scenario.DenyMatchUnavailable -> LiveArgumentMatch.Unavailable
                    LiveStage2Scenario.DenyMatchUnsupported -> LiveArgumentMatch.Unsupported
                    LiveStage2Scenario.DenyMatchCorrupt -> LiveArgumentMatch.Corrupt(
                        LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.IdentityMismatch),
                    )
                    else -> LiveArgumentMatch.Match
                }

            private fun attachStage2DomainToRuntime(
                runtime: ManagedRuntime,
                domain: OwnedDomain,
            ): LiveWorkerSlot {
                val runtimeState = ManagedRuntime::class.java
                    .getDeclaredField("shared")
                    .apply { isAccessible = true }
                    .get(runtime)
                val preparation = runtimeState.javaClass
                    .getDeclaredField("scopingPreparation")
                    .apply { isAccessible = true }
                    .get(runtimeState)
                preparation.javaClass
                    .getDeclaredField("state")
                    .apply { isAccessible = true }
                    .set(
                        preparation,
                        ScopingPreparation.State.DomainOwned(domain),
                    )
                val domainsField = runtimeState.javaClass.getDeclaredField("domains").apply { isAccessible = true }
                @Suppress("UNCHECKED_CAST")
                (domainsField.get(runtimeState) as MutableMap<Any, Any>)[domain.registrationKey] = domain
                val workersObj = domain.javaClass
                    .getDeclaredField("liveWorkers")
                    .apply { isAccessible = true }
                    .get(domain)

                @Suppress("UNCHECKED_CAST")
                return (
                    workersObj.javaClass
                        .getDeclaredField("slots")
                        .apply { isAccessible = true }
                        .get(workersObj) as List<LiveWorkerSlot>
                ).single()
            }
        }
    }

    private companion object {
        const val ELOOP_ERRNO = 40
    }
}
