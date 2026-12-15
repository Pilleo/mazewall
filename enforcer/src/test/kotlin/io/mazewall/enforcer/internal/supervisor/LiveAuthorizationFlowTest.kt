package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.CanonicalPolicyArtifact
import io.mazewall.enforcer.api.ContainedExecutors
import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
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
import io.mazewall.enforcer.internal.execution.Deadline
import io.mazewall.enforcer.internal.execution.FrozenStackScoping
import io.mazewall.enforcer.internal.execution.HelperBinding
import io.mazewall.enforcer.internal.execution.HelperSupportLifetime
import io.mazewall.enforcer.internal.execution.LiveReadTarget
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.LiveWorkerSlot
import io.mazewall.enforcer.internal.execution.OwnedDomain
import io.mazewall.enforcer.internal.execution.OwnedInvocation
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.execution.PreparedResourceSet
import io.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import io.mazewall.enforcer.internal.execution.RuntimeWorkerContext
import io.mazewall.enforcer.internal.execution.ScopingPreparation
import io.mazewall.enforcer.internal.ffi.RealPlatformProvider
import io.mazewall.enforcer.state.ContainerState
import io.mazewall.enforcer.state.ContainmentStateRegistry
import io.mazewall.ffi.IoctlCommand
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.TypedSegment
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.internal.OwnedProcFdReopen
import io.mazewall.ffi.enforcer.internal.PreparedPath
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.enforcer.networking.ConfinedHelperChannel
import io.mazewall.ffi.internal.RecordingCapture
import io.mazewall.ffi.internal.captureSyntheticStage2
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.PollFdSegment
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.platform.engine.InvocationId
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.LiveArgumentMatch
import io.mazewall.platform.engine.LiveBinding
import io.mazewall.platform.engine.LiveFailure
import io.mazewall.platform.engine.LiveFailureReason
import io.mazewall.platform.engine.LiveFailureStatus
import io.mazewall.platform.engine.LiveFrame
import io.mazewall.platform.engine.LiveMatchArguments
import io.mazewall.platform.engine.LiveRead
import io.mazewall.platform.engine.LiveSetup
import io.mazewall.platform.engine.LiveSnapshot
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeFileSystem
import io.mazewall.platform.engine.NativeProcess
import io.mazewall.platform.engine.NativeStackContexts
import io.mazewall.platform.engine.PublicationId
import io.mazewall.platform.engine.RawSyscallOperations
import io.mazewall.platform.engine.TaskLease
import io.mazewall.platform.engine.WorkerOwner
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.SeccompNotification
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
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.time.Duration
import java.util.HexFormat
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream
import javax.tools.ToolProvider
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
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
    fun `LiveObservationProtocol preserves v1 observe and authorization round-trips while rejecting tampering`() {
        val deadline = ConfinedDeadline.mint(realNative) { 5_000_000_000 }
        val openNotif = SeccompNotification(
            id = 42L,
            pid = 999,
            arch = Arch.AUDIT_ARCH_X86_64,
            nr = Arch.AMD64.open,
            args = longArrayOf(0x2000L, NativeConstants.O_CLOEXEC.toLong(), 0L, 0L, 0L, 0L),
        )
        val observeBytes = LiveObservationProtocol.request(openNotif, 1L, deadline)
        val parsedObserve = LiveObservationProtocol.parseRequest(observeBytes, 0L)
        assertEquals(LiveObservationProtocol.REQUEST_OBSERVE, parsedObserve.kind)
        assertEquals(1L, parsedObserve.sequence)
        assertEquals(999, parsedObserve.tid)

        val authBytes = LiveObservationProtocol.authorizationRequest(openNotif, 2L, deadline)
        val parsedAuth = LiveObservationProtocol.parseRequest(authBytes, 1L)
        assertEquals(LiveObservationProtocol.REQUEST_AUTHORIZE, parsedAuth.kind)
        assertEquals(2L, parsedAuth.sequence)
        assertEquals(NativeConstants.O_CLOEXEC, LiveObservationProtocol.expectedOpenFlags(openNotif))

        val version2 = authBytes.copyOf().also { ByteBuffer.wrap(it).putInt(4, 2) }
        assertFailsWith<IllegalArgumentException> { LiveObservationProtocol.parseRequest(version2, 1L) }
        val badKind = authBytes.copyOf().also { ByteBuffer.wrap(it).putInt(8, 3) }
        assertFailsWith<IllegalArgumentException> { LiveObservationProtocol.parseRequest(badKind, 1L) }

        val denyWire = LiveObservationProtocol.authorizationResponse(authBytes, LiveAuthorizationVerdict.Deny)
        assertEquals(LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, denyWire.size)
        val parsedDeny = LiveObservationProtocol.parseAuthorizationHeader(authBytes, denyWire, NativeConstants.O_CLOEXEC)
        assertFalse(parsedDeny.authorized)

        val tamperedDeny = denyWire.copyOf().also { ByteBuffer.wrap(it).putInt(LiveObservationProtocol.REQUEST_BYTES + 4, 1) }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(authBytes, tamperedDeny, NativeConstants.O_CLOEXEC)
        }

        val allowVerdict = LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.Application, 0, "sub/hello.txt", NativeConstants.O_CLOEXEC)
        val allowWire = LiveObservationProtocol.authorizationResponse(authBytes, allowVerdict)
        val header = LiveObservationProtocol.parseAuthorizationHeader(
            authBytes,
            allowWire.copyOfRange(0, LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES),
            NativeConstants.O_CLOEXEC,
        )
        assertTrue(header.authorized)
        assertEquals(
            allowVerdict,
            LiveObservationProtocol.parseAuthorizationVerdict(
                header,
                allowWire.copyOfRange(LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES, allowWire.size),
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationHeader(
                authBytes,
                allowWire.copyOfRange(0, LiveObservationProtocol.AUTHORIZATION_HEADER_BYTES),
                0,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            LiveObservationProtocol.parseAuthorizationVerdict(header, byteArrayOf(0xff.toByte(), 0xfe.toByte()))
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.Application, 0, "../escape", 0)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.RuntimeSupport, 0, ".", 0)
        }
        assertFailsWith<IllegalArgumentException> {
            LiveAuthorizationVerdict.AuthorizeRead(HelperPurpose.RuntimeSupport, 1, "bad.txt", 0)
        }

        val badNotifs = listOf(
            openNotif.copy(arch = Arch.AUDIT_ARCH_AARCH64),
            openNotif.copy(nr = Arch.AMD64.openat2),
            openNotif.copy(args = longArrayOf(0L, NativeConstants.O_CLOEXEC.toLong(), 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, 1L, 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, 0x1_0000_0000L, 0L, 0L, 0L, 0L)),
            openNotif.copy(args = longArrayOf(0x2000L, 0L, 42L, 0L, 0L, 0L)),
            openNotif.copy(nr = Arch.AMD64.openat, args = longArrayOf(5L, 0x2000L, 0L, 0L, 0L, 0L)),
        )
        badNotifs.forEach { bad -> assertNull(LiveObservationProtocol.expectedOpenFlags(bad)) }
    }

    @Test
    fun `PreparedHelperReadPlan resolveLiveRead confines application subtree and support files`() {
        val appRoot = Files.createDirectory(directory.resolve("app"))
        val siblingRoot = Files.createDirectory(directory.resolve("app-evil"))
        val nested = Files.createDirectories(appRoot.resolve("sub"))
        val allowedFile = Files.writeString(nested.resolve("data.txt"), "ok")
        val siblingFile = Files.writeString(siblingRoot.resolve("data.txt"), "bad")
        val outsideFile = Files.writeString(directory.resolve("secret.txt"), "secret")
        val supportFile = Files.writeString(directory.resolve("support.jar"), "support-bytes")
        val digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("support-bytes".toByteArray()))
        val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
        val obs = HelperSecurityObservation().observeAncestry(pid, realNative.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        val worker = WorkerPolicyBuilder
            .denyList(RuntimeProfile.HOTSPOT_JIT)
            .allowFsRead(appRoot)
            .allowFsRead(supportFile)
            .build()
        val artifact = CanonicalPolicyArtifact.worker(RuntimeProfile.HOTSPOT_JIT, worker)
        val resources = PreparedResourceSet.capture(artifact.definition, realNative)
        try {
            val policyDigest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(artifact.toJson().toByteArray()))
            val binding = HelperBinding(pid, obs.identity.startTimeTicks, 7L, resources.generation, policyDigest)
            val plan = PreparedHelperReadPlan.capture(
                artifact,
                resources,
                binding,
                listOf(ReviewedHelperSupport(supportFile, digest)),
                HelperSupportLifetime.NoWriters,
                realNative,
                obs.ancestry,
            )
            assertEquals(LiveReadTarget(HelperPurpose.Application, 0, "sub/data.txt"), plan.resolveLiveRead(allowedFile.toString()))
            assertEquals(LiveReadTarget(HelperPurpose.RuntimeSupport, 1, "."), plan.resolveLiveRead(supportFile.toString()))
            for (rejected in listOf(
                "",
                "sub/data.txt",
                appRoot.toString(),
                "$appRoot/",
                "$appRoot//sub/data.txt",
                "$appRoot/./sub/data.txt",
                "$appRoot/../secret.txt",
                "$appRoot/sub/data.txt\u0000",
                siblingFile.toString(),
                outsideFile.toString(),
            )) {
                assertNull(plan.resolveLiveRead(rejected), "Expected rejection for $rejected")
            }
            plan.close()
            assertNull(plan.resolveLiveRead(allowedFile.toString()))
        } finally {
            resources.close()
        }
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
            scenario = Scenario.AllowOpen0Cloexec,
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
        val cloexecResult = runStage2Scenario(Scenario.AllowOpen0Cloexec)
        assertEquals(1, cloexecResult.addFdCount)
        assertEquals(0, cloexecResult.sendCount)
        assertEquals(NativeConstants.O_CLOEXEC, cloexecResult.lastAddFdNewFlags)
        assertEquals(NativeConstants.SECCOMP_ADDFD_FLAG_SEND.toInt(), cloexecResult.lastAddFdFlags)
        assertEquals("live-app-payload", cloexecResult.readThroughInjectedFd)

        val noCloexecResult = runStage2Scenario(Scenario.AllowOpen0ZeroFlags)
        assertEquals(1, noCloexecResult.addFdCount)
        assertEquals(0, noCloexecResult.sendCount)
        assertEquals(0, noCloexecResult.lastAddFdNewFlags)
        assertEquals("live-app-payload", noCloexecResult.readThroughInjectedFd)

        val openatResult = runStage2Scenario(Scenario.AllowOpenatAtFdcwd)
        assertEquals(1, openatResult.addFdCount)
        assertEquals(0, openatResult.sendCount)
        assertEquals("live-app-payload", openatResult.readThroughInjectedFd)

        val loweredResult = runStage2Scenario(Scenario.AllowLoweredOpenatWithOpen0)
        assertEquals(1, loweredResult.addFdCount)
        assertEquals(0, loweredResult.sendCount)
        assertEquals("live-app-payload", loweredResult.readThroughInjectedFd)

        val supportResult = runStage2Scenario(Scenario.AllowRuntimeSupport)
        assertEquals(1, supportResult.addFdCount)
        assertEquals(0, supportResult.sendCount)
        assertEquals("reviewed", supportResult.readThroughInjectedFd)
    }

    @Test
    fun `Stage 2 Live authorization fails closed across route argument memory path handler snapshot and ID_VALID negatives`() {
        val epermCases = listOf(
            Scenario.DenyWriteFlags,
            Scenario.DenyBadMode,
            Scenario.DenyNonAtFdcwd,
            Scenario.DenyOpenSyscallOnOpenat0,
            Scenario.DenyMatchUnavailable,
            Scenario.DenyMatchUnsupported,
            Scenario.DenyMatchCorrupt,
            Scenario.DenyNullPathAddress,
            Scenario.DenyOutsideRootPath,
            Scenario.DenyTraversalPath,
            Scenario.DenyHandlerReturnsFalse,
            Scenario.DenyHandlerThrows,
            Scenario.DenyHandlerCannotWidenOutsidePath,
            Scenario.DenySecondCopyChangedPublication,
            Scenario.DenyNotifExpiredBeforeHelper,
            Scenario.DenyNotifExpiredAfterHelperOpened,
        )
        epermCases.forEach { scenario ->
            val outcome = runStage2Scenario(scenario)
            assertEquals(0, outcome.addFdCount, "Unexpected ADDFD for $scenario")
            assertEquals(0, outcome.sendContinueFlagsSeen, "CONTINUE forbidden for $scenario")
            assertEquals(listOf(-NativeConstants.EPERM), outcome.sendErrors, "Expected EPERM for $scenario")
        }

        val helperDeniedSymlink = runStage2Scenario(Scenario.HelperDeniesSymlinkEscape)
        assertEquals(0, helperDeniedSymlink.addFdCount)
        assertEquals(0, helperDeniedSymlink.sendContinueFlagsSeen)
        assertEquals(listOf(-ELOOP_ERRNO), helperDeniedSymlink.sendErrors)

        val expiredBefore = runStage2Scenario(Scenario.DenyNotifExpiredBeforeHelper)
        assertEquals(0, expiredBefore.helperOpenCount)

        val expiredAfter = runStage2Scenario(Scenario.DenyNotifExpiredAfterHelperOpened)
        assertEquals(1, expiredAfter.helperOpenCount)
        assertEquals(0, expiredAfter.addFdCount)
        assertEquals(1, expiredAfter.daemonClosedGenericFdCount)
        assertTrue(expiredAfter.lastDaemonGenericFdClosed)
    }

    private enum class Scenario {
        AllowOpen0Cloexec,
        AllowOpen0ZeroFlags,
        AllowOpenatAtFdcwd,
        AllowLoweredOpenatWithOpen0,
        AllowRuntimeSupport,
        DenyWriteFlags,
        DenyBadMode,
        DenyNonAtFdcwd,
        DenyOpenSyscallOnOpenat0,
        DenyMatchUnavailable,
        DenyMatchUnsupported,
        DenyMatchCorrupt,
        DenyNullPathAddress,
        DenyOutsideRootPath,
        DenyTraversalPath,
        DenyHandlerReturnsFalse,
        DenyHandlerThrows,
        DenyHandlerCannotWidenOutsidePath,
        DenySecondCopyChangedPublication,
        DenyNotifExpiredBeforeHelper,
        DenyNotifExpiredAfterHelperOpened,
        HelperDeniesSymlinkEscape,
    }

    private data class ScenarioOutcome(
        val addFdCount: Int,
        val sendCount: Int,
        val sendErrors: List<Int>,
        val sendContinueFlagsSeen: Int,
        val lastAddFdFlags: Int,
        val lastAddFdNewFlags: Int,
        val readThroughInjectedFd: String?,
        val helperOpenCount: Int,
        val daemonClosedGenericFdCount: Int,
        val lastDaemonGenericFdClosed: Boolean,
    )

    private fun runStage2Scenario(scenario: Scenario): ScenarioOutcome {
        val workDir = Files.createTempDirectory(directory, scenario.name)
        val appDir = Files.createDirectory(workDir.resolve("app"))
        val allowedFile = Files.writeString(appDir.resolve("hello.txt"), "live-app-payload")
        val outsideFile = Files.writeString(workDir.resolve("outside.txt"), "forbidden")
        val symlinkEscape = Files.createSymbolicLink(appDir.resolve("escape.txt"), outsideFile)
        val supportJar = Files.writeString(workDir.resolve("support.jar"), "reviewed")

        val useOpenatBinding = scenario == Scenario.AllowOpenatAtFdcwd || scenario == Scenario.DenyOpenSyscallOnOpenat0
        val syscallNr = when (scenario) {
            Scenario.AllowOpenatAtFdcwd, Scenario.AllowLoweredOpenatWithOpen0, Scenario.DenyNonAtFdcwd -> Arch.AMD64.openat
            else -> Arch.AMD64.open
        }
        val flagsArg = when (scenario) {
            Scenario.AllowOpen0ZeroFlags -> 0
            Scenario.DenyWriteFlags -> 1
            else -> NativeConstants.O_CLOEXEC
        }
        val modeArg = if (scenario == Scenario.DenyBadMode) 0x1a4L else 0L
        val dirfdArg = when (scenario) {
            Scenario.AllowLoweredOpenatWithOpen0 -> NativeConstants.AT_FDCWD.toLong() and 0xffff_ffffL
            Scenario.AllowOpenatAtFdcwd -> NativeConstants.AT_FDCWD.toLong()
            Scenario.DenyNonAtFdcwd -> 7L
            else -> 0L
        }
        val requestedPath = when (scenario) {
            Scenario.AllowRuntimeSupport -> supportJar.toString()
            Scenario.DenyOutsideRootPath, Scenario.DenyHandlerCannotWidenOutsidePath -> outsideFile.toString()
            Scenario.DenyTraversalPath -> "$appDir/../outside.txt"
            Scenario.HelperDeniesSymlinkEscape -> symlinkEscape.toString()
            else -> allowedFile.toString()
        }

        val handler: ScopingHandler? = when (scenario) {
            Scenario.DenyHandlerReturnsFalse -> { _, _, _ -> false }
            Scenario.DenyHandlerThrows -> { _, _, _ -> throw IllegalStateException("handler denied") }
            Scenario.DenyHandlerCannotWidenOutsidePath -> { _, _, _ -> true }
            else -> null
        }

        val helperOpenCount = AtomicInteger()
        val daemonClosedGenericFds = CopyOnWriteArrayList<FileDescriptor<*, *, *>>()

        val fixture = HelperRelayHarness(safeNative, workDir, helperOpenCount, daemonClosedGenericFds)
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

    private class HelperRelayHarness(
        val real: NativeEngine,
        workDir: Path,
        private val helperOpenCount: AtomicInteger,
        private val daemonClosedGenericFds: CopyOnWriteArrayList<FileDescriptor<*, *, *>>,
    ) : AutoCloseable {
        private val pid = Pid(Math.toIntExact(ProcessHandle.current().pid()))
        private val bootstrapObs = HelperSecurityObservation().observeAncestry(pid, real.process.gettid(), HelperSecurityObservation.Lineage.Bootstrap)
        private val procFd = PreparedPath.open(Path.of("/proc/self/fd"), real)
        private val reopen = OwnedProcFdReopen(real) { Files.readAttributes(it, BasicFileAttributes::class.java) }
        private val observations = HelperSecurityObservation()
        private val socketPath = workDir.resolve("stage2-helper.sock").toString()
        private val serverSocket = RealSocketManager.createUnixServer(socketPath)
        private val acceptThread = AtomicReference<Thread?>()
        private val acceptedDaemonSockets = CopyOnWriteArrayList<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>>()
        private val helperLoopThread = AtomicReference<Thread?>()
        private val closed = AtomicBoolean(false)

        val native: NativeEngine
        private val daemonChannelNative: NativeEngine
        val context: SupervisorContext
        val control: ConfinedHelperControl
        private val pool: SocketHelperPool

        init {
            val fields = bootstrapObs.ancestry.canonical
                .lineSequence()
                .filter { it.isNotEmpty() }
                .associate { it.substringBefore('=') to it.substringAfter('=') }
            val uid = fields.getValue("uid").split(',')[1].toInt()
            val gid = fields.getValue("gid").split(',')[1].toInt()
            native = object : NativeEngine by real {
                override val raw = object : RawSyscallOperations by real.raw {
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
                            Arch.current().getsockopt.toLong() -> {
                                val data = (a4 as NativeArg.MemoryArg).value
                                data.writeInt(0, pid.value)
                                data.writeInt(4, uid)
                                data.writeInt(8, gid)
                                (a5 as NativeArg.MemoryArg).value.writeInt(0, 12)
                                LinuxNative.SyscallResult.Success(0L)
                            }
                            else -> real.raw.syscall(nr, a1, a2, a3, a4, a5, a6)
                        }
                }
            }
            val helperPair = NativeArena.ofConfined().use { arena ->
                val result = real.networking.socketpair(1, 1 or NativeConstants.SOCK_CLOEXEC, 0, arena.allocate(8))
                result.getFdOrThrow("stage2 helper parent", FileDescriptorRole.UnixSocket) to
                    result.getFdOrThrow("stage2 helper peer", FileDescriptorRole.UnixSocket)
            }
            val parentSide = helperPair.first
            val helperSide = helperPair.second
            daemonChannelNative = object : NativeEngine by native {
                override val fileSystem = object : NativeFileSystem by native.fileSystem {
                    override fun close(fd: FileDescriptor<*, FdState.Open, FdOwnership.Owned>): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                        val result = native.fileSystem.close(fd)
                        if (fd.role == FileDescriptorRole.Generic) {
                            daemonClosedGenericFds.add(fd)
                        }
                        return result
                    }
                }
            }
            val identity = ProcessIdentity(pid, bootstrapObs.identity.startTimeTicks)
            pool = SocketHelperPool(PoolProvisioning.PrestartedConfined) {
                object : SocketHelper {
                    override val confinedIdentity: ProcessIdentity = identity

                    override fun execute(
                        operation: SocketOperation,
                        socket: SupervisorOwnedFd,
                    ): SocketHelperResult = error("Legacy helper unused")

                    override fun runConfined(exchange: ConfinedHelperJob) {
                        val channel = ConfinedHelperChannel(
                            daemonChannelNative,
                            parentSide,
                            { exchange.cancelled || Thread.currentThread().isInterrupted },
                            { true },
                        )
                        val io = ConfinedHelperProcessIo(
                            channel,
                            exchange,
                            {},
                            { _, _ -> },
                            { _, _ -> },
                        )
                        val deadline = ConfinedDeadline.mint(native) { 10_000_000_000L }
                        val serverThread = Thread.ofPlatform().name("stage2-helper-loop").daemon(true).start {
                            runInProcessHelperLoop(helperSide, deadline)
                        }
                        helperLoopThread.set(serverThread)
                        try {
                            while (!exchange.cancelled) {
                                val now = ConfinedDeadline.now(native)
                                val ticket = exchange.poll(now)
                                if (ticket != null) {
                                    io.execute(ticket)
                                } else {
                                    LockSupport.parkNanos(1_000_000L)
                                }
                            }
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                        }
                    }

                    override fun close() {
                        helperLoopThread.get()?.interrupt()
                        helperLoopThread.get()?.join(3000)
                        SupervisorOwnedFd(parentSide, real.fileSystem).close()
                        SupervisorOwnedFd(helperSide, real.fileSystem).close()
                    }
                }
            }
            pool.prewarm()
            val startup = SocketHelperProcess.ConfinedStartup(bootstrapObs, bootstrapObs)
            val helperProcess = MockProcess(pid.value.toLong())
            context = SupervisorContext(
                socketPath,
                workDir,
                helperProcess,
                Thread {},
                startup,
                bootstrapObs,
                SupervisorLogTail(),
            )
            control = ConfinedHelperControl(pool, startup, native, observations)
        }

        fun setup(
            plan: PreparedHelperReadPlan,
            sessionFuture: AtomicReference<ConfinedHelperSession?>,
            binding: ConfinedBinding,
            sessionNative: NativeEngine = real,
        ) {
            val setupStarted = CountDownLatch(1)
            val thread = Thread.ofPlatform().name("stage2-daemon-accept").daemon(true).start {
                setupStarted.countDown()
                try {
                    val accepted = RealSocketManager.accept(serverSocket)
                    acceptedDaemonSockets.add(accepted)
                    control.handle(accepted, PlatformDeadline.afterMillis(10_000))
                } catch (_: Throwable) {
                    // Closed during teardown
                }
            }
            acceptThread.set(thread)
            assertTrue(setupStarted.await(5, TimeUnit.SECONDS))
            val deadline = ConfinedDeadline.mint(native) { 5_000_000_000L }
            val prep = SupervisorInstaller.prepareConfinedHelper(
                plan,
                context,
                sessionNative,
                deadline,
                { sessionFuture.set(it) },
                observations = observations,
            )
            val ready = assertIs<ConfinedHelperPreparation.Ready>(prep)
            assertEquals(binding, ready.binding)
        }

        private fun runInProcessHelperLoop(
            socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
            cap: ConfinedDeadline,
        ) {
            val channel = ConfinedHelperChannel(native, socket, { Thread.currentThread().isInterrupted }, { true })
            val roots = mutableListOf<SupervisorOwnedFd>()
            try {
                var state: ConfinedHelperState = ConfinedHelperState.Unsealed
                while (!Thread.currentThread().isInterrupted && state !is ConfinedHelperState.Terminal) {
                    if (!channel.pollObservationInput(ConfinedDeadline.mint(native) { 25_000_000L })) continue
                    val received = channel.receiveFrame(cap)
                    val transition = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.ParentFrame(received.frame))
                    state = applyHelperTransition(channel, transition, roots, received.localDeadline)
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (_: java.util.concurrent.CancellationException) {
                // Helper loop cancelled during teardown
            } finally {
                roots.asReversed().forEach { it.close() }
            }
        }

        private fun applyHelperTransition(
            channel: ConfinedHelperChannel,
            initial: ConfinedHelperMachine.Transition,
            roots: MutableList<SupervisorOwnedFd>,
            cap: ConfinedDeadline,
        ): ConfinedHelperState {
            var state = initial.state
            var effects = initial.effects
            while (effects.isNotEmpty()) {
                val nextEffects = mutableListOf<ConfinedHelperEffect>()
                for (effect in effects) {
                    when (effect) {
                        is ConfinedHelperEffect.Send -> channel.sendFrame(effect.frame, cap)
                        is ConfinedHelperEffect.Validate -> {
                            val t = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.SetupValidated(effect.manifest.binding, effect.deadline))
                            state = t.state
                            nextEffects += t.effects
                        }
                        is ConfinedHelperEffect.ReceiveRoot -> {
                            val owner = channel.receiveDescriptor(cap)
                            roots += owner
                            val t = ConfinedHelperMachine.evaluate(
                                state,
                                ConfinedHelperEvent.RootAdopted((state as ConfinedHelperState.Receiving).manifest.binding, effect.capability.index, effect.deadline),
                            )
                            state = t.state
                            nextEffects += t.effects
                        }
                        is ConfinedHelperEffect.Seal -> {
                            val t = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.Sealed(effect.manifest.binding, effect.deadline))
                            state = t.state
                            nextEffects += t.effects
                        }
                        is ConfinedHelperEffect.Open -> {
                            val result = openForHelper(roots, effect.request)
                            if (result is SupervisorDescriptorResult.Opened) helperOpenCount.incrementAndGet()
                            val event = when (result) {
                                is SupervisorDescriptorResult.Denied ->
                                    ConfinedHelperEvent.Denied(effect.request.binding, effect.request.id, result.errno, effect.deadline)
                                is SupervisorDescriptorResult.Opened -> {
                                    val opened = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.Opened(effect.request.binding, effect.request.id, effect.deadline))
                                    state = opened.state
                                    opened.effects.forEach { if (it is ConfinedHelperEffect.Send) channel.sendFrame(it.frame, cap) }
                                    val expected = channel.receiveFrame(cap).frame
                                    val t2 = ConfinedHelperMachine.evaluate(state, ConfinedHelperEvent.ParentFrame(expected))
                                    state = t2.state
                                    check(t2.effects.single() is ConfinedHelperEffect.SendResult)
                                    result.descriptor.use { channel.sendDescriptor(it, cap) }
                                    val sentEvent = ConfinedHelperEvent.ResultSent(effect.request.binding, effect.request.id, effect.deadline)
                                    val t3 = ConfinedHelperMachine.evaluate(state, sentEvent)
                                    state = t3.state
                                    nextEffects += t3.effects
                                    null
                                }
                            }
                            if (event != null) {
                                val t = ConfinedHelperMachine.evaluate(state, event)
                                state = t.state
                                nextEffects += t.effects
                            }
                        }
                        is ConfinedHelperEffect.SendResult -> Unit
                        is ConfinedHelperEffect.CommitResult -> {
                            val t = ConfinedHelperMachine.evaluate(
                                state,
                                ConfinedHelperEvent.ReadCompleted((state as ConfinedHelperState.Ready).manifest.binding, effect.id, effect.deadline),
                            )
                            state = t.state
                            nextEffects += t.effects
                        }
                        is ConfinedHelperEffect.Stop -> {
                            val t = ConfinedHelperMachine.evaluate(
                                state,
                                ConfinedHelperEvent.Stopped((state as ConfinedHelperState.Stopping).binding, effect.deadline),
                            )
                            state = t.state
                            nextEffects += t.effects
                        }
                        is ConfinedHelperEffect.Abort -> throw effect.cause
                    }
                }
                effects = nextEffects
            }
            return state
        }

        private fun openForHelper(
            roots: List<SupervisorOwnedFd>,
            request: ConfinedReadRequest,
        ): SupervisorDescriptorResult {
            val root = roots[request.index]
            return when (request.purpose) {
                HelperPurpose.Application -> when (val pin = reopen.acquire(FileDescriptor.withRole(root.handle, FileDescriptorRole.OPath), request.suffix)) {
                    is SupervisorDescriptorResult.Denied -> pin
                    is SupervisorDescriptorResult.Opened -> pin.descriptor.produce {
                        reopen.reopenRegular(pin.descriptor, SupervisorOwnedFd(procFd.descriptor, real.fileSystem))
                    }
                }
                HelperPurpose.RuntimeSupport -> reopen.reopenRegular(root, SupervisorOwnedFd(procFd.descriptor, real.fileSystem))
            }
        }

        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            acceptedDaemonSockets.forEach { if (it.isLiveForIo()) SupervisorOwnedFd(it, real.fileSystem).close() }
            acceptThread.get()?.interrupt()
            acceptThread.get()?.join(3000)
            pool.close()
            if (serverSocket.isLiveForIo()) SupervisorOwnedFd(serverSocket, real.fileSystem).close()
            procFd.close()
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
        private val leaseRef = AtomicReference<TaskLease?>()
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
            fixture: HelperRelayHarness,
            scenario: Scenario,
            syscallNr: Int,
            dirfdArg: Long,
            flagsArg: Int,
            modeArg: Long,
            requestedPath: String,
            helperOpenCount: AtomicInteger,
            daemonClosedGenericFds: CopyOnWriteArrayList<FileDescriptor<*, *, *>>,
        ): ScenarioOutcome {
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
                val pubId = if (scenario == Scenario.DenySecondCopyChangedPublication && expected != null && callNum >= 2) 99L else 1L
                LiveRead.Available(LiveSnapshot(leaseArg, InvocationId(1L), PublicationId(pubId), liveBinding, frames))
            }

            val permit = domainInstance.javaClass
                .getDeclaredField("liveCancellationPermit")
                .apply { isAccessible = true }
                .get(domainInstance)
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
            val addFdCount = AtomicInteger()
            val sendCount = AtomicInteger()
            val sendErrors = CopyOnWriteArrayList<Int>()
            val sendContinueFlags = AtomicInteger()
            val lastAddFdFlags = AtomicInteger(-1)
            val lastAddFdNewFlags = AtomicInteger(-1)
            val readThroughInjectedFd = AtomicReference<String?>()
            val idValidCalls = AtomicInteger()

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
                phaseField.set(domainInstance, phaseField.type.enumConstants.single { (it as Enum<*>).name == "READY" })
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
                    val pathSeg = if (scenario == Scenario.DenyNullPathAddress) null else arena.allocateFrom(requestedPath)
                    val pathAddr = pathSeg?.address() ?: 0L
                    val args = when (syscallNr) {
                        Arch.AMD64.openat -> longArrayOf(dirfdArg, pathAddr, flagsArg.toLong(), modeArg, 0L, 0L)
                        else -> longArrayOf(pathAddr, flagsArg.toLong(), modeArg, 0L, 0L, 0L)
                    }
                    val mockRaw = object : RawSyscallOperations by real.raw {
                        override fun ioctl(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            request: Long,
                            arg: ManagedSegment,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            assertSame(listener, fd)
                            if (request == NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID) {
                                val n = idValidCalls.incrementAndGet()
                                val expired =
                                    (scenario == Scenario.DenyNotifExpiredBeforeHelper && n == 1) ||
                                        (scenario == Scenario.DenyNotifExpiredAfterHelperOpened && n == 2)
                                return if (expired) {
                                    LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                                } else {
                                    LinuxNative.SyscallResult.Success(0L)
                                }
                            }
                            return real.raw.ioctl(fd, request, arg)
                        }

                        override fun <Req, Res> ioctl(
                            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
                            command: IoctlCommand<Req, Res>,
                            arg: Req,
                        ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                            assertSame(listener, fd)
                            val buffer = (arg as TypedSegment<*>).segment
                            return when (command.code) {
                                IoctlCommand.SECCOMP_IOCTL_NOTIF_RECV.code -> {
                                    buffer.writeLong(Layouts.SECCOMP_NOTIF_ID_OFFSET, 77L)
                                    buffer.writeInt(Layouts.SECCOMP_NOTIF_PID_OFFSET, workerOwner.tid.value)
                                    buffer.writeInt(Layouts.SECCOMP_NOTIF_NR_OFFSET, syscallNr)
                                    buffer.writeInt(Layouts.SECCOMP_NOTIF_ARCH_OFFSET, Arch.AUDIT_ARCH_X86_64)
                                    args.forEachIndexed { idx, value -> buffer.writeLong(Layouts.SECCOMP_NOTIF_ARGS_OFFSET + idx * 8L, value) }
                                    LinuxNative.SyscallResult.Success(0L)
                                }
                                IoctlCommand.SECCOMP_IOCTL_NOTIF_ADDFD.code -> {
                                    addFdCount.incrementAndGet()
                                    val srcFd = buffer.readInt(Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET)
                                    val newFlags = buffer.readInt(Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET)
                                    lastAddFdFlags.set(buffer.readInt(Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET))
                                    lastAddFdNewFlags.set(newFlags)
                                    readThroughInjectedFd.set(Files.readString(Path.of("/proc/self/fd/$srcFd")))
                                    LinuxNative.SyscallResult.Success(srcFd.toLong())
                                }
                                IoctlCommand.SECCOMP_IOCTL_NOTIF_SEND.code -> {
                                    sendCount.incrementAndGet()
                                    sendErrors.add(buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET))
                                    sendContinueFlags.addAndGet(buffer.readInt(Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET))
                                    LinuxNative.SyscallResult.Success(0L)
                                }
                                else -> LinuxNative.SyscallResult.Success(0L)
                            }
                        }
                    }
                    val mockNative = object : NativeEngine by real {
                        override val raw = mockRaw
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
                        while (addFdCount.get() == 0 && sendCount.get() == 0 && System.nanoTime() < waitEnd) {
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
            return ScenarioOutcome(
                addFdCount = addFdCount.get(),
                sendCount = sendCount.get(),
                sendErrors = sendErrors.toList(),
                sendContinueFlagsSeen = sendContinueFlags.get(),
                lastAddFdFlags = lastAddFdFlags.get(),
                lastAddFdNewFlags = lastAddFdNewFlags.get(),
                readThroughInjectedFd = readThroughInjectedFd.get(),
                helperOpenCount = helperOpenCount.get(),
                daemonClosedGenericFdCount = daemonClosedGenericFds.size,
                lastDaemonGenericFdClosed = lastDaemonGenericFd != null && !lastDaemonGenericFd.isLiveForIo(),
            )
        }

        override fun close() {
            workerRelease.countDown()
            workerThread?.join(3000)
            domainInstance.beginDrain()
            domainInstance.awaitRetirement(Deadline(Duration.ofSeconds(5)))
            unregisterDomainFromRuntime()
            runtime.drain(Duration.ofSeconds(5))
            loader.close()
        }

        fun closeWithoutRetirement() {
            workerRelease.countDown()
            workerThread?.join(3000)
            domainInstance.beginDrain()
            domainInstance.awaitRetirement(Deadline(Duration.ofSeconds(5)))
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
                scenario: Scenario,
                customRecording: RecordingCapture = RecordingCapture(completeCapture = true),
            ): PreparedStage2Target {
                val srcDir = Files.createDirectory(workDir.resolve("src"))
                val clsDir = Files.createDirectory(workDir.resolve("cls"))
                val source = srcDir.resolve("Stage2Target.java")
                Files.writeString(
                    source,
                    """
                    public class Stage2Target implements java.util.concurrent.Callable<Integer> {
                        @Override public Integer call() { return 1; }
                    }
                    """.trimIndent(),
                )
                val compiler = ToolProvider.getSystemJavaCompiler()
                check(compiler.run(null, null, null, "-d", clsDir.toString(), source.toString()) == 0)
                val jarPath = workDir.resolve("target.jar")
                JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
                    jar.putNextEntry(JarEntry("Stage2Target.class"))
                    jar.write(Files.readAllBytes(clsDir.resolve("Stage2Target.class")))
                    jar.closeEntry()
                }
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
                val document = OperationPolicyDocument(opBinding, policy, emptySet(), emptyMap())
                val artifact = ReviewedOperationArtifact.load(
                    document.toJson(),
                    TrustedPolicyReview("operator", document.sha256(), emptySet()),
                    opBinding,
                )
                val handlerMap: Map<Syscall, ScopingHandler> = if (handler != null) {
                    mapOf((if (useOpenatBinding) Syscall.OPENAT else Syscall.OPEN) to handler)
                } else {
                    emptyMap()
                }
                customRecording.matchArgumentsResult = { _, _, _ ->
                    when (scenario) {
                        Scenario.DenyMatchUnavailable -> LiveArgumentMatch.Unavailable
                        Scenario.DenyMatchUnsupported -> LiveArgumentMatch.Unsupported
                        Scenario.DenyMatchCorrupt -> LiveArgumentMatch.Corrupt(
                            LiveFailure(LiveFailureStatus.Stale, LiveFailureReason.IdentityMismatch),
                        )
                        else -> LiveArgumentMatch.Match
                    }
                }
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
                val workersObj = domain.javaClass
                    .getDeclaredField("liveWorkers")
                    .apply { isAccessible = true }
                    .get(domain)

                @Suppress("UNCHECKED_CAST")
                val slot = (
                    workersObj.javaClass
                        .getDeclaredField("slots")
                        .apply { isAccessible = true }
                        .get(workersObj) as List<LiveWorkerSlot>
                    ).single()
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
        }
    }

    private companion object {
        const val ELOOP_ERRNO = 40
    }
}
