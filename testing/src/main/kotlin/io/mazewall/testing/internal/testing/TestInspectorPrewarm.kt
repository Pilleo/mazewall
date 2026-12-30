@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.EpollEventSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.TraceeMemoryReader
import io.mazewall.ffi.memory.writeInt
import io.mazewall.ffi.memory.writeLong
import io.mazewall.ffi.networking.SocketFdInspector
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.NativeArg
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.internal.decoder.ConnectResolution
import io.mazewall.profiler.internal.decoder.OpenHowFlagDecoder
import io.mazewall.profiler.internal.decoder.SockaddrDecoder
import io.mazewall.testing.api.BarrierArrival
import io.mazewall.testing.api.BarrierTimeoutDiagnostics
import io.mazewall.testing.api.BarrierTimeoutException
import io.mazewall.testing.api.FaultInjectionArrival
import io.mazewall.testing.api.FaultInjectionResult
import io.mazewall.testing.api.FaultNotTriggeredException
import io.mazewall.testing.api.FdKind
import io.mazewall.testing.api.GrantedDescriptorIdentity
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.KernelFaultErrno
import io.mazewall.testing.api.KernelViolation
import io.mazewall.testing.api.MazewallAssertionError
import io.mazewall.testing.api.NonBlockingSpec
import io.mazewall.testing.api.ObservedFdMetadata
import io.mazewall.testing.api.ProfilerAssertionError
import io.mazewall.testing.api.SyscallFault
import io.mazewall.testing.api.SyscallMatchContext
import io.mazewall.testing.api.SyscallMatchers
import io.mazewall.testing.api.ViolationRule
import io.mazewall.testing.api.ViolationThread
import io.mazewall.testing.api.ViolationTiming
import java.io.File
import java.io.IOException
import java.net.URISyntaxException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.jar.JarFile

// @ref: docs/architecture/proposal-testing-profiler.md

private const val TLS_PREWARM_BYTES = 5
private const val PREWARM_PATH_BYTES = 32L
private const val PREWARM_TIMESPEC_BYTES = 16L
private const val PREWARM_SOCKADDR_BYTES = 16
private const val PREWARM_SOCKADDR6_BYTES = 28
private const val SIN_PORT_HI_OFFSET = 2
private const val SIN_PORT_LO_OFFSET = 3
private const val SIN_ADDR_FIRST_OFFSET = 4
private const val SIN_ADDR_LAST_OFFSET = 7
private const val SIN6_ADDR_LAST_OFFSET = 23
private const val SIN6_SCOPE_OFFSET = 24
private const val LOOPBACK_PORT_HI: Byte = 0x15
private const val LOOPBACK_PORT_LO: Byte = 0x38
private const val LOOPBACK_OCTET_127: Byte = 127
private const val LOOPBACK_OCTET_1: Byte = 1
private const val PREWARM_DB_PORT = 5432
private const val PREWARM_HTTPS_PORT = 443
private const val PREWARM_DNS_PORT = 53
private const val PREWARM_EPOLL_EVENT_CAPACITY = 4
private const val PREWARM_ALIGN_8 = 8L
private const val PREWARM_MMAP_SHARED = 0x1
private const val PREWARM_MMAP_WRITE = 0x2
private const val PREWARM_MMAP_READ = 0x1
private const val ERRNO_EBUSY = 16
private const val PREWARM_FAULT_ERRNO = 5
private const val PREWARM_EXPIRY_TID = 2
private const val PREWARM_EXPIRY_NR = 3
private const val PREWARM_PAGE_BYTES = 4096L
private const val PREWARM_ORPHAN_NOTIF_ID = 10L
private const val PREWARM_DB_UNIX_PREFIX = "/tmp/prewarm-db"

private val PRELOAD_PACKAGE_PREFIXES =
    listOf(
        "io/mazewall/testing/internal/testing/",
        "io/mazewall/testing/internal/sbob/",
        "io/mazewall/testing/api/",
    )

internal fun prewarmInspectorRuntime(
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
        io.mazewall.testing.internal.sbob.TestObservationRecorder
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

private fun preloadPackageClasses() {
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

private fun preloadSingleClass(
    resourcePath: String,
    loader: ClassLoader,
) {
    val binaryName = resourcePath.removeSuffix(".class").replace('/', '.')
    val shouldInitialize =
        binaryName.startsWith("io.mazewall.testing.internal.testing.") ||
            binaryName.startsWith("io.mazewall.testing.api.")
    try {
        val _ = Class.forName(binaryName, shouldInitialize, loader)
    } catch (_: ClassNotFoundException) {
        // Optional or stripped class; safe to skip during preload.
    } catch (e: ExceptionInInitializerError) {
        throw e
    } catch (_: LinkageError) {
        // Optional dependency not on classpath; safe to skip during preload.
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

private fun prewarmNonBlockingEvaluatorPaths(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val spec =
        NonBlockingSpec
            .builder()
            .threadNameRegex(Regex(".*"))
            .excludedThreadNameRegex(Regex("^$"))
            .includeUnboundMatchingThreads(true)
            .forbidContendedFutex(true)
            .allowBlockingCallsInside(TestInspectorBridge::class.java, "prewarmNonBlockingEvaluatorPaths")
            .build()
    val evaluator = NonBlockingPurityEvaluator(spec)
    val config = FdClassifierConfig()
    val startNanos = AtomicLong(System.nanoTime())
    for (syscall in PREWARM_NONBLOCKING_SYSCALLS) {
        val args =
            if (syscall == Syscall.POLL) {
                longArrayOf(0L, 0L, 1L, 0L, 0L, 0L)
            } else {
                LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT)
            }
        val ctx =
            InspectedNotifContext(
                notifId = 1L,
                tid = selfTid,
                syscall = syscall,
                syscallNumber = syscall.numberFor(arch),
                args = args,
                native = native,
                fdTable = fdTable,
                payloadReader = payloadReader,
            )
        NonBlockingPurityEvaluator.inspectAndEvaluate(ctx, config, evaluator, spec, startNanos)
    }
    evaluator.onCommit(1L, valid = true)
}

private fun prewarmSocketAndMemoryPaths(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val classifierConfig = FdClassifierConfig(setOf(PREWARM_DB_PORT), setOf(PREWARM_DB_UNIX_PREFIX))
    val warmSock =
        native.raw
            .syscall(
                arch[Syscall.SOCKET].toLong(),
                NativeArg.LongArg(NativeConstants.AF_UNIX.toLong()),
                NativeArg.LongArg((NativeConstants.SOCK_DGRAM or NativeConstants.SOCK_CLOEXEC).toLong()),
                NativeArg.LongArg(0L),
            ).getFdOrThrow("prewarm inspector socket", FileDescriptorRole.UnixSocket)
    try {
        val _ = fdTable.inspectMetadata(warmSock.value, classifierConfig, NetworkEndpoint("127.0.0.1", PREWARM_DB_PORT))
        val _ = fdTable.inspectMetadata(warmSock.value, classifierConfig, NetworkEndpoint("93.184.216.34", PREWARM_HTTPS_PORT))
        val _ = fdTable.inspectMetadata(warmSock.value, classifierConfig, NetworkEndpoint("127.0.0.1", PREWARM_DNS_PORT))
        val _ = fdTable.inspectMetadata(warmSock.value, classifierConfig, NetworkEndpoint("unix:$PREWARM_DB_UNIX_PREFIX.sock", null))
        val flRes = native.raw.fcntl(warmSock, NativeConstants.F_GETFL, 0L)
        if (flRes is io.mazewall.platform.engine.LinuxNative.SyscallResult.Success) {
            val _ = native.raw.fcntl(warmSock, NativeConstants.F_SETFL, flRes.value xor NativeConstants.O_NONBLOCK)
        }
        // Call with explicit target first so canReuse is true and refreshSocketNonBlocking hits its cache-update branch.
        val _ = fdTable.inspectMetadata(warmSock.value, classifierConfig, NetworkEndpoint("127.0.0.1", PREWARM_DB_PORT))
        val _ = fdTable.inspectMetadata(warmSock.value, classifierConfig, connectTarget = null)
    } finally {
        warmSock.close(native.fileSystem)
        fdTable.clear()
    }
    val loopbackSockaddr = buildLoopbackSockaddr()
    NativeArena.ofConfined().use { arena ->
        val pathSeg = arena.allocate(PREWARM_PATH_BYTES)
        val pathBytes = "/dev/null\u0000".toByteArray(StandardCharsets.UTF_8)
        ManagedSegment.copy(pathBytes, 0, pathSeg, 0L, pathBytes.size)
        val sockaddrSeg = arena.allocate(PREWARM_SOCKADDR_BYTES.toLong())
        ManagedSegment.copy(loopbackSockaddr, 0, sockaddrSeg, 0L, loopbackSockaddr.size)
        val _ = with(arena) { payloadReader.readPathOperand(Tid(selfTid), Syscall.OPEN, longArrayOf(pathSeg.address())) }
        val _ =
            with(arena) {
                payloadReader.readSecondaryPathOperand(
                    Tid(selfTid),
                    Syscall.RENAMEAT2,
                    longArrayOf(0L, pathSeg.address(), 0L, pathSeg.address(), 0L, 0L),
                )
            }
        val _ =
            with(arena) {
                payloadReader.readSocketTarget(
                    Tid(selfTid),
                    Syscall.CONNECT,
                    longArrayOf(0L, sockaddrSeg.address(), PREWARM_SOCKADDR_BYTES.toLong(), 0L, 0L, 0L),
                )
            }
        val tsSeg = arena.allocate(PREWARM_TIMESPEC_BYTES)
        tsSeg.writeInt(0L, 0)
        val _ = with(arena) { payloadReader.readTimespecNonZero(Tid(selfTid), tsSeg.address()) }
        val pollSeg = arena.allocate(Layouts.POLLFD_SIZE, PREWARM_ALIGN_8)
        pollSeg.writeInt(Layouts.POLLFD_FD_OFFSET, -1)
        val _ = with(arena) { payloadReader.readPollFds(Tid(selfTid), pollSeg.address(), 1L) }
        val _ = with(arena) { payloadReader.hasPathWriteIntent(Tid(selfTid), Syscall.OPENAT, longArrayOf(0L, 0L, 0L), arch) }
        val _ =
            with(arena) {
                payloadReader.hasFailClosedPathWriteIntent(Tid(selfTid), Syscall.OPENAT2, longArrayOf(0L, 0L, 0L, 0L), arch)
            }
    }
    val _ = SockaddrDecoder.decode(loopbackSockaddr)
    val loopbackSockaddr6 = ByteArray(PREWARM_SOCKADDR6_BYTES)
    ByteBuffer.wrap(loopbackSockaddr6).order(ByteOrder.nativeOrder()).putShort(0, NativeConstants.AF_INET6.toShort())
    loopbackSockaddr6[SIN_PORT_HI_OFFSET] = LOOPBACK_PORT_HI
    loopbackSockaddr6[SIN_PORT_LO_OFFSET] = LOOPBACK_PORT_LO
    loopbackSockaddr6[SIN6_ADDR_LAST_OFFSET] = LOOPBACK_OCTET_1
    val _ = SockaddrDecoder.decode(loopbackSockaddr6)
    loopbackSockaddr6[SIN6_SCOPE_OFFSET] = LOOPBACK_OCTET_1
    val _ = SockaddrDecoder.decode(loopbackSockaddr6)
    val unixPath = "/tmp/p\u0000".toByteArray(StandardCharsets.UTF_8)
    val unixSockaddr = ByteArray(Short.SIZE_BYTES + unixPath.size)
    ByteBuffer.wrap(unixSockaddr).order(ByteOrder.nativeOrder()).putShort(0, NativeConstants.AF_UNIX.toShort())
    unixPath.copyInto(unixSockaddr, destinationOffset = Short.SIZE_BYTES)
    val _ = SockaddrDecoder.decode(unixSockaddr)
    val abstractUnixSockaddr = byteArrayOf(0, 0, 0, 'p'.code.toByte())
    ByteBuffer.wrap(abstractUnixSockaddr).order(ByteOrder.nativeOrder()).putShort(0, NativeConstants.AF_UNIX.toShort())
    val _ = SockaddrDecoder.decode(abstractUnixSockaddr)
}

private fun buildLoopbackSockaddr(): ByteArray {
    val loopbackSockaddr = ByteArray(PREWARM_SOCKADDR_BYTES)
    loopbackSockaddr[0] = NativeConstants.AF_INET.toByte()
    loopbackSockaddr[SIN_PORT_HI_OFFSET] = LOOPBACK_PORT_HI
    loopbackSockaddr[SIN_PORT_LO_OFFSET] = LOOPBACK_PORT_LO
    loopbackSockaddr[SIN_ADDR_FIRST_OFFSET] = LOOPBACK_OCTET_127
    loopbackSockaddr[SIN_ADDR_LAST_OFFSET] = LOOPBACK_OCTET_1
    return loopbackSockaddr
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
}

private fun prewarmIoEvaluatorPaths(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val roPrefixes = listOf("/opt/prewarm-ro")
    val spec =
        IoBoundarySpec
            .builder()
            .dbPorts(PREWARM_DB_PORT)
            .forbidExternalNetwork(true)
            .forbidDnsLookups(true)
            .forbidDiskIo(true)
            .forbidConcurrentFdSharing(true)
            .forbidOrphanedAsyncIo(true)
            .captureStackTraces(true)
            .allowReadOnlyPathPrefixes(roPrefixes)
            .build()
    val evaluator = IoBoundaryEvaluator(spec)
    val corr = TaskCorrelation(0L, -1L, "prewarm", false, false, emptyList(), "prewarm")
    val dbMeta =
        ObservedFdMetadata(
            fd = 0,
            kind = FdKind.DB_SOCKET,
            nonBlocking = true,
            path = null,
            peer = NetworkEndpoint("127.0.0.1", PREWARM_DB_PORT),
            soCookie = 1L,
            device = 1L,
            inode = 1L,
        )
    val obs =
        IoSyscallObservation(
            syscall = Syscall.WRITE,
            syscallNumber = 0,
            fdMeta = dbMeta,
            pathOperand = null,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta = IoEventMeta(tid = 0, notifId = 1L),
        )
    evaluator.evaluateSyscall(obs)
    evaluator.onCommit(1L, valid = true)
    // Exercise evaluateOrphan + formatFdTarget + ORPHANED_ASYNC_IO recording regardless of stdin FD type.
    val orphanObs =
        IoSyscallObservation(
            syscall = Syscall.WRITE,
            syscallNumber = arch[Syscall.WRITE],
            fdMeta = dbMeta,
            pathOperand = null,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = true,
            isScopeAffiliated = true,
            eventMeta = IoEventMeta(tid = 0, notifId = PREWARM_ORPHAN_NOTIF_ID),
        )
    evaluator.evaluateSyscall(orphanObs)
    val _ = evaluator.totalDbRoundtrips()
    prewarmIoDiskAndEffectRules(spec, corr, roPrefixes)
    prewarmIoSocketRotation()
    try {
        if (TestSupervisorLauncher.isLinuxOs()) {
            ActiveTaskRegistry.runInScope { scopeId ->
                val effectiveTid = ActiveTaskRegistry.currentPlatformTidOrNull() ?: selfTid
                prewarmIoHandlerSyscalls(scopeId, spec, native, arch, fdTable, payloadReader, effectiveTid)
            }
        } else {
            prewarmIoHandlerSyscalls(0L, spec, native, arch, fdTable, payloadReader, selfTid)
        }
    } finally {
        fdTable.clear()
    }
}

private fun prewarmIoDiskAndEffectRules(
    spec: IoBoundarySpec,
    corr: TaskCorrelation,
    roPrefixes: List<String>,
) {
    val roObs =
        IoSyscallObservation(
            syscall = Syscall.OPENAT,
            syscallNumber = 0,
            fdMeta = null,
            pathOperand = "/opt/prewarm-ro/file",
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
        )
    val _ = FdDescriptorTable.isUnderDirectoryRoot("/opt/prewarm-ro/file", roPrefixes)
    val _ = IoBoundaryDiskFilter.findForbiddenPath(roObs, writeLike = false, spec = spec, allowedReadOnlyPrefixes = roPrefixes)
    val _ = IoBoundaryDiskFilter.findOffendingRole(roObs, emptyList(), spec, roPrefixes)
    val _ = IoBoundaryDiskFilter.isAllowedReadOnlyMmap("/opt/prewarm-ro/file", 0, PREWARM_MMAP_READ, roPrefixes)
    val _ = IoBoundaryDiskFilter.isAllowedReadWriteMmap("/opt/prewarm-rw/file", listOf("/opt/prewarm-rw"))
    val _ = IoBoundaryDiskFilter.isAllowedGrantedRead(null, isWriteLike = false, allowedGrantedDescriptors = emptySet())
    val _ = IoBoundaryDiskFilter.isAllowedGrantedMmap(null, PREWARM_MMAP_READ, emptySet())
    val _ = IoBoundaryDiskFilter.isAllowedGrantedEmptyPathStat(roObs, writeLike = false, allowedGrantedDescriptors = emptySet())
    val _ = IoBoundaryDiskFilter.isAllowedProcSelfFdReopen(roObs, writeLike = false, allowedGrantedDescriptors = emptySet())
    val _ = IoBoundaryDiskFilter.isAllowedMmap(roObs, "/opt/prewarm-rw/file", roPrefixes, listOf("/opt/prewarm-rw"), emptySet())
    val _ = IoBoundaryDiskFilter.findDiskIoViolation(roObs, emptyList(), writeLike = false, spec, roPrefixes, listOf("/opt/prewarm-rw"))
    val _ = GrantedDescriptorSupport.isEmptyPathStatSyscall(Syscall.FSTATAT, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT))
    val _ = GrantedDescriptorSupport.parseProcSelfFdTarget("/proc/self/fd/0")
    val _ = GrantedDescriptorSupport.isNonZeroIdentity(GrantedDescriptorIdentity(0L, 0L))
    val allRulesSpec =
        IoBoundarySpec
            .builder()
            .forbidDiskWritesOnly(true)
            .forbidProcessExec(true)
            .forbidLeakedExecFds(true)
            .forbidUnixDomainSockets(true)
            .forbidBindListen(true)
            .forbidAccept(true)
            .forbidDatagramSockets(true)
            .forbidNativeLibraryLoads(true)
            .build()
    val _ = IoBoundaryEffectRules.shouldInspectFd(Syscall.BIND)
    val _ = IoBoundaryEffectRules.needsSockaddrFamily(Syscall.BIND, allRulesSpec)
    val _ = IoBoundaryEffectRules.isExternalChildProcess(0)
    val _ = IoBoundaryEffectRules.isSharedLibraryPath("/tmp/libprewarm.so.1.2.3")
    val _ = IoBoundaryEffectRules.isSharedWriteDiskMmap("/tmp/prewarm.dat", PREWARM_MMAP_SHARED, PREWARM_MMAP_WRITE)
    val _ = IoBoundaryEffectRules.evaluate(roObs, emptyList(), writeLike = false, spec = allRulesSpec)
    val _ = IoBoundaryEffectRules.inferDomainFromPeer(NetworkEndpoint("127.0.0.1", PREWARM_DB_PORT))
    val _ = IoBoundaryEffectRules.ExecFdLeak(0, "prewarm")
    val _ = ExecFdLeakScanner.parseFdinfoFlagsOctal("flags:\t02100000\n")
    val _ = IoEffectMeta()
    val _ = FdFlagProbe.Flags(0)
    val _ = FdFlagProbe.Error(0)
    val _ = ViolationDiagnostics.remediationHint(ViolationRule.FORBID_DISK_WRITE)
}

private fun prewarmIoHandlerSyscalls(
    scopeId: Long,
    spec: IoBoundarySpec,
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    effectiveTid: Int,
) {
    val handlerEvaluator = IoBoundaryEvaluator(spec)
    val startNanos = AtomicLong(System.nanoTime())
    val afterClose = AtomicBoolean(false)
    val handler =
        IoBoundaryEvaluator.createHandler(
            scopeId = scopeId,
            classifierConfig = FdClassifierConfig(setOf(PREWARM_DB_PORT), setOf(PREWARM_DB_UNIX_PREFIX)),
            evaluator = handlerEvaluator,
            spec = spec,
            startNanos = startNanos,
            afterClose = afterClose,
        )
    val loopbackSockaddr = buildLoopbackSockaddr()
    NativeArena.ofConfined().use { arena ->
        val sockaddrSeg = arena.allocate(PREWARM_SOCKADDR_BYTES.toLong())
        ManagedSegment.copy(loopbackSockaddr, 0, sockaddrSeg, 0L, loopbackSockaddr.size)
        val pathSeg = arena.allocate(PREWARM_PATH_BYTES)
        val pathBytes = "/tmp/prewarm-disk.dat\u0000".toByteArray(StandardCharsets.UTF_8)
        ManagedSegment.copy(pathBytes, 0, pathSeg, 0L, pathBytes.size)
        val calls =
            listOf(
                Syscall.CONNECT to longArrayOf(0L, sockaddrSeg.address(), PREWARM_SOCKADDR_BYTES.toLong(), 0L, 0L, 0L),
                Syscall.OPENAT to longArrayOf(0L, pathSeg.address(), 0L, 0L, 0L, 0L),
                Syscall.RENAMEAT2 to longArrayOf(0L, pathSeg.address(), 0L, pathSeg.address(), 0L, 0L),
                Syscall.SENDFILE to longArrayOf(0L, 1L, 0L, 0L, 0L, 0L),
                Syscall.MMAP to longArrayOf(0L, PREWARM_PAGE_BYTES, PREWARM_MMAP_WRITE.toLong(), PREWARM_MMAP_SHARED.toLong(), 0L, 0L),
            )
        for ((idx, pair) in calls.withIndex()) {
            val (syscall, args) = pair
            val ctx = InspectedNotifContext(1L + idx, effectiveTid, syscall, arch[syscall], args, native, fdTable, payloadReader)
            val _ = handler.handle(ctx)
        }
        afterClose.set(true)
        val orphanArgs = longArrayOf(0L, 0L, 0L, 0L, 0L, 0L)
        val _ =
            handler.handle(
                InspectedNotifContext(
                    PREWARM_ORPHAN_NOTIF_ID,
                    effectiveTid,
                    Syscall.WRITE,
                    arch[Syscall.WRITE],
                    orphanArgs,
                    native,
                    fdTable,
                    payloadReader,
                ),
            )
        handler.onCommit(1L, valid = true, abortedByFault = false)
        handler.onInspectionExpired(1L, effectiveTid, arch[Syscall.CONNECT], "connect")
    }
}

private fun prewarmIoSocketRotation() {
    val state = IoSocketState()
    val _ = state.enterInFlightAndCheckSharing(1L, "t1", 1, checkSharing = true, trackInFlight = true) { false }
    state.decrementInFlight()
    state.commitAccess(1L, "t1", isWriteLike = true, isReadLike = false) { false }
    val _ = state.enterInFlightAndCheckSharing(1L, "t1", 1, checkSharing = true, trackInFlight = true) { false }
    state.decrementInFlight()
    state.commitAccess(1L, "t1", isWriteLike = false, isReadLike = true) { false }
    val _ = state.enterInFlightAndCheckSharing(2L, "t2", 1, checkSharing = true, trackInFlight = true) { false }
    state.decrementInFlight()
    state.commitAccess(2L, "t2", isWriteLike = true, isReadLike = false) { false }
    val _ = state.snapshotRoundtrips()
    val _ = PendingDbCommit(1L, 1L, "t1", isWriteLike = true, isReadLike = false, trackedInFlight = true)
}

private fun prewarmFaultCoordinatorPaths() {
    val _ = NotifDecision.FailWithErrno(PREWARM_FAULT_ERRNO)
    val _ = KernelFaultErrno.EIO
    val fault = SyscallFault.create(SyscallMatchers.writeFromStack("prewarm"), KernelFaultErrno.EIO)
    val coordinator = SyscallFaultCoordinator(fault)
    val candidate = PendingFaultCandidate(0, "prewarm", false, "write", null, null)
    val _ = coordinator.tryReserveInjection(1L, candidate)
    coordinator.onCommit(1L, valid = true, abortedByFault = true)
    val _ = coordinator.resultOrThrow(Unit)
    val _ = FaultInjectionArrival(1, 0L, 0, "prewarm", false, "write", PREWARM_FAULT_ERRNO, "EIO", null, null)
    val _ = FaultInjectionResult(Unit, emptyList(), 0, 0)
    val _ = FaultNotTriggeredException(0, 0, "prewarm")
}

private val PREWARM_NONBLOCKING_SYSCALLS: List<Syscall> =
    listOf(
        Syscall.PREAD64,
        Syscall.READ,
        Syscall.WRITE,
        Syscall.OPENAT,
        Syscall.CONNECT,
        Syscall.POLL,
        Syscall.NANOSLEEP,
        Syscall.FUTEX,
        Syscall.MMAP,
    )

private val PREWARM_CLASSES: List<Class<*>> =
    listOf(
        Pair::class.java,
        Triple::class.java,
        CopyOnWriteArrayList::class.java,
        Instant::class.java,
        SocketFdInspector::class.java,
        TraceeMemoryReader::class.java,
        ObservedFdMetadata::class.java,
        io.mazewall.testing.api.GrantedDescriptorIdentity::class.java,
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
        BarrierTimeoutDiagnostics::class.java,
        BarrierTimeoutException::class.java,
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
        IoBoundaryEvaluator::class.java,
        IoBoundaryDiskFilter::class.java,
        IoBoundaryEffectRules::class.java,
        IoBoundaryEffectRules.ExecFdLeak::class.java,
        IoBoundaryEffectRules.EffectViolation::class.java,
        IoBoundaryEffectRules.ObservationBuildContext::class.java,
        ExecFdLeakScanner::class.java,
        io.mazewall.ffi.SocketFamily.Unspec::class.java,
        io.mazewall.ffi.SocketFamily.Unix::class.java,
        io.mazewall.ffi.SocketFamily.Inet::class.java,
        io.mazewall.ffi.SocketFamily.Inet6::class.java,
        io.mazewall.ffi.SocketFamily.Netlink::class.java,
        io.mazewall.ffi.SocketFamily.Unknown::class.java,
        io.mazewall.ffi.SocketSemantics.Stream::class.java,
        io.mazewall.ffi.SocketSemantics.Datagram::class.java,
        io.mazewall.ffi.SocketSemantics.Raw::class.java,
        io.mazewall.ffi.SocketSemantics.Seqpacket::class.java,
        io.mazewall.ffi.SocketSemantics.Unknown::class.java,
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
        io.mazewall.testing.api.SbobEscapeAssertionError::class.java,
        io.mazewall.testing.internal.sbob.TestObservationRecorder::class.java,
        io.mazewall.testing.internal.sbob.TestObservationRecorder.OpenEvidence::class.java,
        io.mazewall.testing.internal.sbob.TestObservationRecorder.RecordedFrame::class.java,
        io.mazewall.testing.internal.sbob.TestObservationRecorder.RecordedEntry::class.java,
    )
