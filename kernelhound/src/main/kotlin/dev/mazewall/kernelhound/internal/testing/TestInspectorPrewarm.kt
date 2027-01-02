@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.EpollEventSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.networking.SocketFdInspector
import dev.mazewall.kernelhound.api.BarrierArrival
import dev.mazewall.kernelhound.api.BarrierControl
import dev.mazewall.kernelhound.api.BarrierControlAction
import dev.mazewall.kernelhound.api.BarrierControlCallable
import dev.mazewall.kernelhound.api.BarrierTimeoutDiagnostics
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FaultInjectionResult
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.GrantedDescriptorIdentity
import dev.mazewall.kernelhound.api.KernelFaultErrno
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ProfilerAssertionError
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatchers
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.socket.ConnectResolution
import dev.mazewall.platform.socket.OpenHowFlagDecoder
import dev.mazewall.platform.socket.SockaddrDecoder
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.io.File
import java.io.IOException
import java.net.URISyntaxException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.jar.JarFile

// @ref: docs/architecture/proposal-testing-profiler.md

private const val TLS_PREWARM_BYTES = 5
private const val PREWARM_EPOLL_EVENT_CAPACITY = 4
private const val PREWARM_ALIGN_8 = 8L
private const val PREWARM_MMAP_SHARED = 0x1
private const val PREWARM_MMAP_WRITE = 0x2
private const val ERRNO_EBUSY = 16
private const val PREWARM_FAULT_ERRNO = 5
private const val PREWARM_EXPIRY_TID = 2
private const val PREWARM_EXPIRY_NR = 3
private const val PREWARM_BARRIER_TIMEOUT_MS = 250L
private const val PREWARM_DESC_TGID = 10
private const val PREWARM_DESC_START_TICKS = 100L

private val PRELOAD_PACKAGE_PREFIXES =
    listOf(
        "dev/mazewall/kernelhound/internal/testing/",
        "dev/mazewall/kernelhound/internal/sbob/",
        "dev/mazewall/kernelhound/api/",
    )

internal fun prewarmInspectorRuntime(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    ResilienceSuiteRecorder.withSuppressedRecording {
        prewarmInspectorRuntimeUnsuppressed(native, arch, fdTable, payloadReader, selfTid)
    }
}

private fun prewarmInspectorRuntimeUnsuppressed(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    preloadPackageClasses()
    val _ = LiveStackCorrelator.readOsThreadComm(selfTid)
    val _ = ActiveTaskRegistry.resolveAtFreeze(selfTid, captureStack = false)
    ActiveTaskRegistry.prewarmCarrierMigrationScoring()
    val _ = LiveStackCorrelator.parseCarrierName("VirtualThread[#1,prewarm]/runnable@ForkJoinPool-1-worker-1")
    val _ = LiveStackCorrelator.isHousekeepingComm("Read-Poller-0")
    val prewarmTop = StackTraceElement("java.io.FileInputStream", "readBytes", "FileInputStream.java", -2)
    val _ = LiveStackFrameClassifier.matchesSyscallNativeFamily(prewarmTop, Syscall.READ)
    val _ = LiveStackFrameClassifier.isIncompatibleSyscallNativeFrame(prewarmTop, Syscall.WRITE)
    val prewarmFfmStack =
        listOf(
            StackTraceElement("java.lang.invoke.LambdaForm\$MH/0x1", "invoke", "LambdaForm\$MH", -1),
            StackTraceElement("jdk.internal.foreign.abi.DowncallStub/0x1", "invoke", null, -1),
            StackTraceElement("com.example.LibEpoll", "epoll_wait", "LibEpoll.java", 1),
        )
    val _ = LiveStackFrameClassifier.isInFfmDowncall(prewarmFfmStack)
    val _ = LiveStackFrameClassifier.effectiveSyscallEntryFrame(prewarmFfmStack)?.let {
        LiveStackFrameClassifier.checkIdlePlatformWaitFrame(it, Syscall.WRITE)
    }
    val _ = LiveStackCorrelator.selectActiveCandidateOutcome(emptyList(), Syscall.WRITE)
    val _ = InternalSnapshotGuard.isActive(0L, -1)
    val _ = FdDescriptorTable.classifyFilePath("/dev/null")
    prewarmBlindSpotRules()
    try {
        val _ = fdTable.inspect(0, FdClassifierConfig())
        val _ = PayloadMemoryReader.looksLikeTlsAppData(ByteArray(TLS_PREWARM_BYTES))
        val _ = LiveStackCorrelator.captureStackTrace(Thread.currentThread())
        val _ = StandardCharsets.ISO_8859_1
        val _ =
            ByteBuffer
                .allocate(1)
                .order(java.nio.ByteOrder.nativeOrder())
        // Instant.now() initializes InstantSource / Clock, which Class.forName(Instant) alone skips.
        val _ = Instant.now()
        prewarmProtocolPaths()
        prewarmSocketAndMemoryPaths(native, arch, fdTable, payloadReader, selfTid)
        prewarmIoEvaluatorPaths(native, arch, fdTable, payloadReader, selfTid)
        prewarmNonBlockingEvaluatorPaths(native, arch, fdTable, payloadReader, selfTid)
        prewarmFaultCoordinatorPaths()
        prewarmWave5Paths()
        dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder
            .prewarmSample()
    } finally {
        fdTable.clear()
    }
    for (cls in PREWARM_CLASSES) {
        val _ = Class.forName(cls.name, true, cls.classLoader)
    }
}

internal fun prewarmPollerFds(
    native: NativeEngine,
    epfd: FileDescriptor<FileDescriptorRole.Epoll, FdState.Open, FdOwnership.Owned>,
    wakeupFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
) {
    NativeArena.ofConfined().use { arena ->
        val events = EpollEventSegment.allocateArray(arena, PREWARM_EPOLL_EVENT_CAPACITY)
        val wakeupBuf = arena.allocate(Long.SIZE_BYTES.toLong(), PREWARM_ALIGN_8)
        val _ = native.subprocess.epollWait(epfd, events.managed, PREWARM_EPOLL_EVENT_CAPACITY, 0)
        if (wakeupFd.isLiveForIo()) {
            wakeupBuf.writeLong(0L, 1L)
            val _ = native.memory.write(wakeupFd, wakeupBuf, Long.SIZE_BYTES.toLong())
            val _ = native.memory.read(wakeupFd, wakeupBuf, Long.SIZE_BYTES.toLong())
        }
    }
}

internal fun prewarmLoomPoller() {
    // Initialize JDK 25 Loom Poller.<clinit> before TSYNC/beforeFds without calling banned Thread.ofVirtual() APIs.
    try {
        val _ = Class.forName("sun.nio.ch.Poller", true, null)
    } catch (_: ClassNotFoundException) {
        // Non-JDK-25 or alternative runtime without sun.nio.ch.Poller.
    } catch (_: LinkageError) {
        // Module encapsulation or unavailable native poller support.
    }
}

internal fun isListenerUnavailableErrno(errno: Int): Boolean =
    errno == ERRNO_EBUSY ||
        errno == NativeConstants.EPERM ||
        errno == NativeConstants.EACCES ||
        errno == NativeConstants.ENOSYS

internal fun formatListenerUnavailableMessage(errno: Int): String {
    val name =
        when (errno) {
            ERRNO_EBUSY -> "EBUSY"
            NativeConstants.EPERM -> "EPERM"
            NativeConstants.EACCES -> "EACCES"
            NativeConstants.ENOSYS -> "ENOSYS"
            else -> "errno=$errno"
        }
    return "seccomp(SECCOMP_FILTER_FLAG_NEW_LISTENER) failed with $name ($errno)"
}

internal fun toolRoutingSuffix(isLinux: Boolean): String =
    if (isLinux) {
        " Alternative tools: Layer 1 ScopedProfiler, BlockHound, datasource-proxy, JFR."
    } else {
        " Alternative tools: BlockHound, datasource-proxy, Lincheck, JFR."
    }

internal fun preloadPackageClasses() {
    val loader = TestInspectorBridge::class.java.classLoader ?: return
    val location =
        TestInspectorBridge::class.java.protectionDomain
            ?.codeSource
            ?.location ?: return
    val file =
        try {
            File(location.toURI())
        } catch (_: URISyntaxException) {
            return
        }
    if (file.isDirectory) {
        preloadFromDirectory(file, loader)
    } else if (file.isFile && file.name.endsWith(".jar")) {
        preloadFromJar(file, loader)
    }
}

private fun preloadFromDirectory(
    root: File,
    loader: ClassLoader,
) {
    for (prefix in PRELOAD_PACKAGE_PREFIXES) {
        val dir = File(root, prefix)
        if (!dir.isDirectory) continue
        dir
            .walkTopDown()
            .filter { it.isFile && it.name.endsWith(".class") }
            .forEach { entry ->
                val rel = entry.relativeTo(root).path.replace(File.separatorChar, '/')
                preloadSingleClass(rel, loader)
            }
    }
}

private fun preloadFromJar(
    jarFile: File,
    loader: ClassLoader,
) {
    try {
        JarFile(jarFile).use { jar ->
            val entries = jar.entries()
            while (entries.hasMoreElements()) {
                val name = entries.nextElement().name
                if (name.endsWith(".class") && PRELOAD_PACKAGE_PREFIXES.any { name.startsWith(it) }) {
                    preloadSingleClass(name, loader)
                }
            }
        }
    } catch (_: IOException) {
        // Best-effort preload; runtime classloading remains available.
    }
}

private val OPTIONAL_BRIDGE_CLASS_ROOTS =
    listOf(
        "dev.mazewall.kernelhound.api.SbobKernelHound",
        "dev.mazewall.kernelhound.api.SbobCapturedExecution",
        "dev.mazewall.kernelhound.api.SbobEscapeAssertionError",
        "dev.mazewall.kernelhound.api.PortalKernelHound",
        "dev.mazewall.kernelhound.internal.testing.CoroutineThreadContextElement",
        "dev.mazewall.kernelhound.internal.testing.CoroutineThreadContextElementKt",
        "dev.mazewall.kernelhound.internal.sbob.SbobReconciliationEnforcer",
    )

private fun isOptionalBridgeClass(binaryName: String): Boolean =
    OPTIONAL_BRIDGE_CLASS_ROOTS.any { root ->
        binaryName == root || binaryName.startsWith("$root$")
    }

private fun preloadSingleClass(
    resourcePath: String,
    loader: ClassLoader,
) {
    val binaryName = resourcePath.removeSuffix(".class").replace('/', '.')
    val optionalBridge = isOptionalBridgeClass(binaryName)
    val shouldInitialize =
        !optionalBridge &&
            (
                binaryName.startsWith("dev.mazewall.kernelhound.internal.testing.") ||
                    binaryName.startsWith("dev.mazewall.kernelhound.api.")
            )
    try {
        val _ = Class.forName(binaryName, shouldInitialize, loader)
    } catch (e: ClassNotFoundException) {
        if (!optionalBridge) throw e
    } catch (e: LinkageError) {
        rethrowUnlessOptionalMissingDependency(optionalBridge, e)
    }
}

private fun rethrowUnlessOptionalMissingDependency(
    optionalBridge: Boolean,
    error: LinkageError,
) {
    val isMissingOptional =
        optionalBridge &&
            (
                error is NoClassDefFoundError ||
                    (error is ExceptionInInitializerError && (error.cause is NoClassDefFoundError || error.cause is ClassNotFoundException))
            )
    if (!isMissingOptional) {
        throw error
    }
}

private fun prewarmProtocolPaths() {
    val _ = TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(1L, CommitDecision.CONTINUE_NO_ACK, 0))
    val _ = TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(1L, CommitDecision.CONTINUE, 0))
    val _ = TestSupervisorProtocol.encodeCommand(SupervisorCommand.ValidateAndCommit(1L, CommitDecision.HOLD_BARRIER, 0))
    val encodedFail =
        TestSupervisorProtocol.encodeCommand(
            SupervisorCommand.ValidateAndCommit(1L, CommitDecision.FAIL_ERRNO, PREWARM_FAULT_ERRNO),
        )
    val _ =
        TestSupervisorProtocol.decodeCommand(
            encodedFail[0],
            encodedFail.copyOfRange(TestSupervisorProtocol.HEADER_SIZE_BYTES, encodedFail.size),
        )
    val syntheticEvents =
        listOf(
            SupervisorEvent.Notification(1L, 0, 0, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT)),
            SupervisorEvent.CommitOk(1L),
            SupervisorEvent.CommitStale(1L),
            SupervisorEvent.FutexCounts(1L, emptyMap()),
            SupervisorEvent.InspectionExpired(1L, PREWARM_EXPIRY_TID, PREWARM_EXPIRY_NR),
        )
    for (event in syntheticEvents) {
        val _ = TestSupervisorProtocol.decodeEventsStream(TestSupervisorProtocol.encodeEvent(event))
    }
    val _ = buildInspectionExpiredViolation(1L, PREWARM_EXPIRY_TID, PREWARM_EXPIRY_NR, "connect")
    val _ = buildInspectionTimeoutAssertion("prewarm", 1, "notif=1, tid=2, syscall=connect, nr=3")
}

private fun prewarmBlindSpotRules() {
    val emptyArgs = LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT)
    val submitArgs = longArrayOf(0L, 1L, 0L, 0L, 0L, 0L)
    val _ = BlindSpotRules.fdArgFor(Syscall.MMAP, emptyArgs)
    val _ = BlindSpotRules.fdArgFor(Syscall.READ, emptyArgs)
    val _ = BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_SETUP, emptyArgs)
    val _ = BlindSpotRules.isIoUringSubmission(Syscall.IO_URING_ENTER, submitArgs)
    val _ = BlindSpotRules.mmapProt(emptyArgs)
    val _ = BlindSpotRules.mmapFlags(emptyArgs)
    val _ = BlindSpotRules.isExemptMmap("/dev/null", 0, 0)
    val _ = BlindSpotRules.isExemptMmap("${System.getProperty("java.home")}/lib/modules", 0, PREWARM_MMAP_READ)
    val _ = BlindSpotRules.isExemptMmap("/tmp/prewarm.dat", PREWARM_MMAP_SHARED, PREWARM_MMAP_WRITE)
    val _ = BlindSpotRules.isExemptMmap("anon_inode:[io_uring]", PREWARM_MMAP_SHARED, PREWARM_MMAP_WRITE, allowIoUring = true)
    val _ = BlindSpotRules.isExecutableFileBackedMmap(0, PREWARM_MMAP_READ)
    val _ = BlindSpotRules.executableMmapViolationReason("/tmp/prewarm.tmp", emptyList())
}

private fun prewarmFaultCoordinatorPaths() {
    val _ = NotifDecision.FailWithErrno(PREWARM_FAULT_ERRNO)
    val _ = KernelFaultErrno.EIO
    val fault =
        SyscallFault
            .builder()
            .matcher(SyscallMatchers.writeFromStack("prewarm"))
            .errno(KernelFaultErrno.EIO)
            .build()
    val coordinator = SyscallFaultCoordinator(fault, onFaultDelivered = { _, _ -> })
    val candidate = PendingFaultCandidate(0, "prewarm", false, "write", null, null)
    val _ = coordinator.tryReserveInjection(1L, candidate)
    coordinator.onCommit(1L, valid = true, abortedByFault = true)
    val _ = coordinator.resultOrThrow(Unit)
    val _ = FaultInjectionArrival(1, 0L, 0, "prewarm", false, "write", PREWARM_FAULT_ERRNO, "EIO", null, null)
    val _ = FaultInjectionResult(Unit, emptyList(), 0, 0)
    val _ = FaultNotTriggeredException(0, 0, "prewarm")
    val prewarmCand = LiveStackCorrelator.ResolvedUnregisteredThread(Thread.currentThread(), listOf(StackTraceElement("prewarm.Cls", "m", null, 1)))
    val prewarmCorr = TaskCorrelation(0L, -1L, "prewarm-pool-", false, false, emptyList(), "prewarm-pool-", null, listOf(prewarmCand, prewarmCand))
    val prewarmCtx = SyscallMatchContext("write", true, null, null, "", false) { emptyList() }
    val _ = SyscallFaultCoordinator.tryMatchAmbiguousPool(fault.matcher, prewarmCtx, prewarmCorr)
}

private fun prewarmWave5Paths() {
    val record = DescendantProcessRecord(PREWARM_DESC_TGID, 1, PREWARM_DESC_START_TICKS, "/bin/sh", "sh", emptyList())
    val _ = DescendantProcessInspector.parseProcStatus("Tgid:\t$PREWARM_DESC_TGID\nPPid:\t1\n")
    val _ = DescendantProcessInspector.parseProcStat("$PREWARM_DESC_TGID (sh) S 1 10 10 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0")
    val _ = DescendantProcessInspector.syntheticFrame(record)
    val orphanViolation = DescendantProcessInspector.buildOrphanedViolation(record, "prewarm")
    val connectFromStack = SyscallMatchers.connectFromStack("prewarm", "call", PREWARM_DB_PORT)
    val connectToPort = SyscallMatchers.connectToPort(PREWARM_DB_PORT)
    val connectCtx = SyscallMatchContext("connect", false, null, null, "", false) { emptyList() }
    val _ = connectFromStack.matches(connectCtx)
    val _ = connectToPort.matches(connectCtx)
    val _ = SyscallBarrierInspection.ruleMaskFor(connectFromStack)
    val _ = SyscallBarrierInspection.ruleMaskFor(connectToPort)
    val _ = SyscallBarrierInspection.shouldInspectSyscall(connectFromStack, Syscall.CONNECT)
    val _ = SyscallBarrierInspection.shouldInspectSyscall(connectToPort, Syscall.CONNECT)
    val _ = SyscallBarrierInspection.isTlsCandidateForMatcher(connectFromStack, null)
    val _ = SyscallBarrierInspection.computeTimeoutConfig(Duration.ofMillis(PREWARM_BARRIER_TIMEOUT_MS))
    val _ = SyscallBarrierInspection.durationToSaturatingNanos(Duration.ofMillis(PREWARM_BARRIER_TIMEOUT_MS))
    val hostFrame = StackTraceElement(PortalTwoDomainSupport.CALLBACK_SCOPE_CLASS, PortalTwoDomainSupport.CALLBACK_SCOPE_HOST_METHOD, null, -1)
    val _ = PortalTwoDomainSupport.findBoundaryDomainInFrames(listOf(hostFrame))
    val _ = PortalTwoDomainSupport.classifyDomain(hasExplicitCallbackDepth = false, checkFramesWhenExplicitDepth = true) { emptyList() }
    val _ = PortalTwoDomainSupport.checkHandleDelta(forbidUnclosedPortalHandles = true, beforeHandles = 0, afterHandles = 1)
    val _ = PortalTwoDomainSupport.tagViolation(orphanViolation, PortalExecutionDomain.HOST_CALLBACK)
    val _ = ViolationDiagnostics.remediationHint(ViolationRule.ORPHANED_SUBPROCESS)
    val _ = ViolationDiagnostics.remediationHint(ViolationRule.UNCLOSED_PORTAL_HANDLE)
}

private val PREWARM_CLASSES: List<Class<*>> =
    listOf(
        Pair::class.java,
        Triple::class.java,
        CopyOnWriteArrayList::class.java,
        Instant::class.java,
        SocketFdInspector::class.java,
        TraceeMemoryReader::class.java,
        ObservedFdMetadata::class.java,
        GrantedDescriptorIdentity::class.java,
        GrantedDescriptorSupport::class.java,
        FdKind::class.java,
        NetworkEndpoint::class.java,
        ConnectResolution.Resolved::class.java,
        ConnectResolution.Failed::class.java,
        ConnectResolution.NotApplicable::class.java,
        ConnectResolution.Reason::class.java,
        SockaddrDecoder::class.java,
        PayloadSample::class.java,
        ZeroCopySyscallInspector::class.java,
        ZeroCopyFdOperands::class.java,
        ZeroCopyFdMetadata::class.java,
        ResolvedFdRole::class.java,
        TaskCorrelation::class.java,
        ViolationRule::class.java,
        ViolationThread::class.java,
        ViolationTiming::class.java,
        KernelViolation::class.java,
        ProfilerAssertionError::class.java,
        MazewallAssertionError::class.java,
        BarrierArrival::class.java,
        BarrierControl::class.java,
        BarrierControlCallable::class.java,
        BarrierControlAction::class.java,
        BarrierTimeoutDiagnostics::class.java,
        BarrierTimeoutException::class.java,
        SyscallBarrierInspection::class.java,
        DescendantProcessInspector::class.java,
        DescendantProcessRecord::class.java,
        PortalTwoDomainSupport::class.java,
        PortalExecutionDomain::class.java,
        KernelFaultErrno::class.java,
        SyscallFault::class.java,
        FaultInjectionArrival::class.java,
        FaultInjectionResult::class.java,
        FaultNotTriggeredException::class.java,
        SyscallMatchContext::class.java,
        StackTraceFormatter::class.java,
        ViolationDiagnostics::class.java,
        NotifDecision.Continue::class.java,
        NotifDecision.ContinueUnstaged::class.java,
        NotifDecision.HoldBarrier::class.java,
        NotifDecision.FailWithErrno::class.java,
        SupervisorCommand.ValidateAndCommit::class.java,
        SupervisorEvent.Notification::class.java,
        SupervisorEvent.CommitOk::class.java,
        SupervisorEvent.CommitStale::class.java,
        SupervisorEvent.FutexCounts::class.java,
        SupervisorEvent.InspectionExpired::class.java,
        LiveStackCorrelator.ResolvedUnregisteredThread::class.java,
        LiveStackCorrelator.UnregisteredThreadResolution.Unique::class.java,
        LiveStackCorrelator.UnregisteredThreadResolution.AmbiguousPool::class.java,
        LiveStackCorrelator.UnregisteredThreadResolution.Unresolved::class.java,
        UnanimousPoolMatch::class.java,
        LiveStackFrameClassifier::class.java,
        IoBoundaryEvaluator::class.java,
        IoBoundaryDiskFilter::class.java,
        IoBoundaryEffectRules::class.java,
        JavaHomePathGuard::class.java,
        IoBoundaryEffectRules.ExecFdLeak::class.java,
        IoBoundaryEffectRules.EffectViolation::class.java,
        IoBoundaryEffectRules.ObservationBuildContext::class.java,
        ExecFdLeakScanner::class.java,
        dev.mazewall.ffi.SocketFamily.Unspec::class.java,
        dev.mazewall.ffi.SocketFamily.Unix::class.java,
        dev.mazewall.ffi.SocketFamily.Inet::class.java,
        dev.mazewall.ffi.SocketFamily.Inet6::class.java,
        dev.mazewall.ffi.SocketFamily.Netlink::class.java,
        dev.mazewall.ffi.SocketFamily.Unknown::class.java,
        dev.mazewall.ffi.DecodedSocketType::class.java,
        dev.mazewall.ffi.SocketSemantics.Stream::class.java,
        dev.mazewall.ffi.SocketSemantics.Datagram::class.java,
        dev.mazewall.ffi.SocketSemantics.Raw::class.java,
        dev.mazewall.ffi.SocketSemantics.Seqpacket::class.java,
        dev.mazewall.ffi.SocketSemantics.Unknown::class.java,
        FdFlagProbe.Flags::class.java,
        FdFlagProbe.Error::class.java,
        IoSocketState::class.java,
        PendingDbCommit::class.java,
        BlindSpotRules::class.java,
        IoSyscallObservation::class.java,
        IoEventMeta::class.java,
        IoEffectMeta::class.java,
        NonBlockingPurityEvaluator::class.java,
        NonBlockingObservation::class.java,
        NonBlockingEventMeta::class.java,
        SyscallFaultCoordinator::class.java,
        PendingFaultCandidate::class.java,
        InternalSnapshotGuard::class.java,
        OpenHowFlagDecoder::class.java,
        dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder::class.java,
        dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder.OpenEvidence::class.java,
        dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder.RecordedFrame::class.java,
        dev.mazewall.kernelhound.internal.sbob.TestObservationRecorder.RecordedEntry::class.java,
    )
