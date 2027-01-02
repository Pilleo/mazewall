@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.DecodedOpenFlags
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.kernelhound.api.DescendantPolicy
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.NetworkPolicy
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.RegularFileIdentity
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.socket.SockaddrDecoder
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.InvalidPathException
import java.nio.file.NotLinkException
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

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
internal const val PREWARM_DB_PORT: Int = 5432
private const val PREWARM_HTTPS_PORT = 443
private const val PREWARM_DNS_PORT = 53
private const val PREWARM_ALIGN_8 = 8L
private const val PREWARM_MMAP_SHARED = 0x1
private const val PREWARM_MMAP_WRITE = 0x2
internal const val PREWARM_MMAP_READ: Int = 0x1
private const val PREWARM_PAGE_BYTES = 4096L
private const val PREWARM_ORPHAN_NOTIF_ID = 10L
private const val PREWARM_DB_UNIX_PREFIX = "/tmp/prewarm-db"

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

internal fun prewarmNonBlockingEvaluatorPaths(
    native: NativeEngine,
    arch: Arch,
    fdTable: FdDescriptorTable,
    payloadReader: PayloadMemoryReader,
    selfTid: Int,
) {
    val spec =
        NonBlockingSpec
            .builder()
            .threadNamePattern(".*")
            .excludedThreadNamePattern("^$")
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

internal fun prewarmSocketAndMemoryPaths(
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
        if (flRes is dev.mazewall.platform.engine.LinuxNative.SyscallResult.Success) {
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
    prewarmSockaddrDecoders(loopbackSockaddr)
}

private fun prewarmSockaddrDecoders(loopbackSockaddr: ByteArray) {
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

internal fun prewarmIoEvaluatorPaths(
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
            .diskPolicy(DiskPolicy.Forbidden(allowedReadOnlyPathPrefixes = roPrefixes.toSet()))
            .networkPolicy(
                NetworkPolicy
                    .builder()
                    .trackedPorts(PREWARM_DB_PORT)
                    .forbidExternalTcp()
                    .forbidDns()
                    .build(),
            ).forbidConcurrentFdSharing(true)
            .forbidOrphanedAsyncIo(true)
            .captureStackTraces(true)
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
    val _ = GrantedDescriptorSupport.isNonZeroIdentity(RegularFileIdentity(0L, 0L))
    val allRulesSpec =
        IoBoundarySpec
            .builder()
            .diskPolicy(DiskPolicy.ReadOnly())
            .networkPolicy(NetworkPolicy.denyAll())
            .descendantPolicy(DescendantPolicy.InspectDescendants(forbidLeakedExecFds = true))
            .forbidNativeLibraryLoads(true)
            .build()
    val _ = IoBoundaryEffectRules.shouldInspectFd(Syscall.BIND)
    val _ = IoBoundaryEffectRules.needsSockaddrFamily(Syscall.BIND, allRulesSpec)
    val _ = IoBoundaryEffectRules.needsSockaddrFamily(Syscall.SOCKET, allRulesSpec)
    val _ = IoBoundaryEffectRules.isExternalChildProcess(0)
    val _ = IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, "/bin/true")
    val _ = IoBoundaryEffectRules.isSharedLibraryPath("/tmp/libprewarm.so.1.2.3")
    val javaHome = System.getProperty("java.home").trimEnd('/')
    val _ = IoBoundaryEffectRules.isSafeJavaHomeTraversal("$javaHome/bin/../lib/libnio.so")
    val _ = IoBoundaryEffectRules.isSafeJavaHomeTraversal("$javaHome/../evil.so")
    val _ = IoBoundaryEffectRules.isSharedWriteDiskMmap("/tmp/prewarm.dat", PREWARM_MMAP_SHARED, PREWARM_MMAP_WRITE)
    val _ = IoBoundaryEffectRules.evaluate(roObs, emptyList(), writeLike = false, spec = allRulesSpec)
    prewarmAllowedWritePathGuard(corr)
    val socketDgramObs =
        IoSyscallObservation(
            syscall = Syscall.SOCKET,
            syscallNumber = 0,
            fdMeta = null,
            pathOperand = null,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    effectMeta =
                        IoEffectMeta(
                            socketDomain = NativeConstants.AF_INET,
                            socketType = NativeConstants.SOCK_DGRAM or NativeConstants.SOCK_CLOEXEC,
                        ),
                ),
        )
    val bindDgramObs =
        IoSyscallObservation(
            syscall = Syscall.BIND,
            syscallNumber = 0,
            fdMeta = null,
            pathOperand = null,
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    effectMeta =
                        IoEffectMeta(
                            sockDomain = NativeConstants.AF_INET,
                            sockType = NativeConstants.SOCK_DGRAM,
                        ),
                ),
        )
    val _ = IoBoundaryEffectRules.evaluate(socketDgramObs, emptyList(), writeLike = false, spec = allRulesSpec)
    val _ = IoBoundaryEffectRules.evaluate(bindDgramObs, emptyList(), writeLike = false, spec = allRulesSpec)
    val _ = IoBoundaryEffectRules.inferDomainFromPeer(NetworkEndpoint("127.0.0.1", PREWARM_DB_PORT))
    val _ = IoBoundaryEffectRules.ExecFdLeak(0, "prewarm")
    val _ = ExecFdLeakScanner.parseFdinfoFlagsOctal("flags:\t02100000\n")
    val _ = IoEffectMeta()
    val _ = FdFlagProbe.Flags(0)
    val _ = FdFlagProbe.Error(0)
    val _ = ViolationDiagnostics.remediationHint(ViolationRule.FORBID_DISK_WRITE)
    prewarmErgonomicsAndOracles()
}

private fun prewarmErgonomicsAndOracles() {
    val _ = ViolationDiagnostics.remediationHint(ViolationRule.THREAD_LEAK_DETECTED)
    val _ = JdkRuntimeMetadataPaths.isExemptRead("/etc/java-25-openjdk/net.properties")
    val _ = PathEscapeMemoKey("/opt/prewarm-ro/file", isSecondaryPath = false, readWriteOnly = false)
    val _ = ThreadLeakSnapshot.isBuiltInHousekeeping("Common-Cleaner")
    val _ = LeakedThreadInfo(0L, "prewarm", isDaemon = false, state = Thread.State.RUNNABLE, stackTrace = emptyList())
    val _ = FdOriginTracker().lookup(DescriptorKey(0, 0L, 0L, null))
    val _ = dev.mazewall.kernelhound.api.SyscallMatcher
        .on(
            dev.mazewall.kernelhound.api.SyscallTarget
            .SocketRead(PREWARM_DB_PORT),
            dev.mazewall.kernelhound.api.StackFrameFilter.Matching
                .of("dev.mazewall.Prewarm"),
        )
    val _ = dev.mazewall.kernelhound.api.SyscallMatcher
        .on(
            dev.mazewall.kernelhound.api.SyscallTarget
            .Fsync(),
            dev.mazewall.kernelhound.api.StackFrameFilter.Matching
                .of("dev.mazewall.Prewarm"),
        )
    val _ = dev.mazewall.kernelhound.api.SyscallMatcher
        .on(
            dev.mazewall.kernelhound.api.SyscallTarget
            .Rename(),
            dev.mazewall.kernelhound.api.StackFrameFilter.Matching
                .of("dev.mazewall.Prewarm"),
        )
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

private fun prewarmAllowedWritePathGuard(corr: TaskCorrelation) {
    val rwWriteSpec =
        IoBoundarySpec
            .builder()
            .diskPolicy(DiskPolicy.ReadOnly(allowedWritePathPrefixes = setOf("/opt/prewarm-rw")))
            .build()
    val rwObs =
        IoSyscallObservation(
            syscall = Syscall.OPENAT,
            syscallNumber = 0,
            fdMeta = null,
            pathOperand = "/opt/prewarm-rw/file",
            correlation = corr,
            offsetMillis = 0.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta = IoEventMeta(effectMeta = IoEffectMeta(openFlags = 0L)),
        )
    val _ = AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(Syscall.FCHOWNAT, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT))
    val _ = AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(Syscall.FSTATAT, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT))
    val _ = AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(Syscall.STATX, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT))
    val _ = AllowedWritePathGuard.hasAtSymlinkFollowFlag(Syscall.LINKAT, LongArray(TestSupervisorProtocol.SYSCALL_ARGS_COUNT))
    val _ = AllowedWritePathGuard.followsLeafSymlink(rwObs, isSecondaryPath = false)
    val _ = AllowedWritePathGuard.escapesAllowedPrefixes("/opt/prewarm-rw/file", listOf("/opt/prewarm-rw"), followLeaf = true)
    val _ =
        AllowedWritePathGuard.escapesAllowedPrefixes(
            "/opt/prewarm-rw/sub/link",
            listOf("/opt/prewarm-rw", "/opt/prewarm-real"),
            followLeaf = true,
        ) { p ->
            when (p.toString()) {
                "/opt/prewarm-rw" -> SymlinkProbe.Link(Path.of("/opt/prewarm-real"))
                "/opt/prewarm-real/sub/link" -> SymlinkProbe.Link(Path.of("../ok"))
                "/opt/prewarm-real/ok" -> SymlinkProbe.Error
                else -> SymlinkProbe.NotALink
            }
        }
    val _ = NotLinkException::class.java
    val _ = InvalidPathException::class.java
    val _ = DecodedOpenFlags::class.java
    val _ = IoBoundaryEffectRules.evaluate(rwObs, emptyList(), writeLike = true, spec = rwWriteSpec)
}
