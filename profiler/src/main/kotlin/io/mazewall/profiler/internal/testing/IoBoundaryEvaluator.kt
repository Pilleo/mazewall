@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.IoBoundarySpec
import io.mazewall.profiler.api.KernelViolation
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.SbobEffect
import io.mazewall.profiler.api.ScopeOptions
import io.mazewall.profiler.api.ScopedBillOfBehavior
import io.mazewall.profiler.api.ScopedProfiler
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.api.ViolationThread
import io.mazewall.profiler.api.ViolationTiming
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

internal class IoEventMeta(
    val tid: Int = 0,
    val notifId: Long = 0L,
    val hasPathWriteIntent: Boolean = false,
)

internal class IoSyscallObservation(
    val syscall: ObservedTestSyscall,
    val syscallNumber: Int,
    val fdMeta: ObservedFdMetadata?,
    val pathOperand: String?,
    val correlation: TaskCorrelation,
    val offsetMillis: Double,
    val afterScopeClose: Boolean,
    val concurrentInFlight: Int = 1,
    val isScopeAffiliated: Boolean = true,
    val eventMeta: IoEventMeta = IoEventMeta(),
)

/**
 * Pure decision engine for Features 1 & 2 (`assertIoBoundary`): DB `WRITE -> READ` roundtrips,
 * external network/DNS/disk boundaries, Loom-safe concurrent FD sharing, orphan async I/O, and FD leaks.
 */
internal class IoBoundaryEvaluator(
    private val spec: IoBoundarySpec,
) {
    private val socketStates = ConcurrentHashMap<Long, SocketState>()
    private val touchedFds = ConcurrentHashMap.newKeySet<Long>()
    private val pendingByNotif = ConcurrentHashMap<Long, PendingNotifState>()
    private val violations = CopyOnWriteArrayList<KernelViolation>()

    fun evaluateSyscall(obs: IoSyscallObservation) {
        val fdKey = obs.fdMeta?.let(::socketIdentityKey)
        if (obs.afterScopeClose) {
            evaluateOrphan(obs, fdKey)
            return
        }
        if (!obs.isScopeAffiliated) return
        if (fdKey != null) {
            if (obs.eventMeta.notifId > 0L) {
                pendingState(obs.eventMeta.notifId).touchedFdKey = fdKey
            } else {
                touchedFds.add(fdKey)
            }
        }
        evaluateDns(obs)
        evaluateExternalNetwork(obs)
        evaluateDiskIo(obs)
        if (obs.fdMeta?.kind == FdKind.DB_SOCKET && fdKey != null) {
            evaluateDbSocket(obs, fdKey)
        }
    }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {
        val staged = pendingByNotif.remove(notifId) ?: return
        staged.dbCommit?.let { commit ->
            val state = socketStates.computeIfAbsent(commit.fdKey) { SocketState() }
            if (commit.trackedInFlight) {
                state.decrementInFlight()
            }
            if (valid) {
                state.commitAccess(commit.logicalThreadId, commit.threadName, commit.isWriteLike, commit.isReadLike)
            }
        }
        if (valid) {
            staged.touchedFdKey?.let { touchedFds.add(it) }
            violations.addAll(staged.violations)
        }
    }

    private fun pendingState(notifId: Long): PendingNotifState = pendingByNotif.computeIfAbsent(notifId) { PendingNotifState() }

    fun isTouchedFd(fdMeta: ObservedFdMetadata?): Boolean = fdMeta != null && socketIdentityKey(fdMeta) in touchedFds

    fun totalDbRoundtrips(): Int = socketStates.values.sumOf { it.snapshotRoundtrips() }

    fun violations(): List<KernelViolation> = violations.toList()

    fun finalizeScope(
        tcpBytesDelta: Long,
        beforeDescriptors: Set<DescriptorKey>,
        afterDescriptors: Set<DescriptorKey>,
        unmeasurableByteReasons: List<String> = emptyList(),
    ) {
        val totalRt = totalDbRoundtrips()
        val rtLimit = spec.maxDbRoundtrips
        if (rtLimit != null && totalRt > rtLimit) {
            addSyntheticViolation(
                ViolationRule.MAX_DB_ROUNDTRIPS_EXCEEDED,
                "Observed $totalRt DB roundtrip(s), exceeding limit $rtLimit",
            )
        }
        val bytesLimit = spec.maxDbBytesTransferred
        if (bytesLimit != null) {
            for (reason in unmeasurableByteReasons) {
                addSyntheticViolation(ViolationRule.MAX_DB_BYTES_EXCEEDED, reason)
            }
            if (tcpBytesDelta > bytesLimit) {
                addSyntheticViolation(
                    ViolationRule.MAX_DB_BYTES_EXCEEDED,
                    "Observed $tcpBytesDelta DB TCP byte(s) transferred, exceeding limit $bytesLimit",
                )
            }
        }
        if (spec.forbidFdLeaks) {
            reportLeakedDescriptors(beforeDescriptors, afterDescriptors)
        }
    }

    private fun evaluateOrphan(
        obs: IoSyscallObservation,
        fdKey: Long?,
    ) {
        if (!spec.forbidOrphanedAsyncIo) return
        val related = obs.isScopeAffiliated || (fdKey != null && fdKey in touchedFds)
        if (!related) return
        if (isNetworkOrAppDisk(obs)) {
            val target = ViolationDiagnostics.formatFdTarget(obs.fdMeta, obs.pathOperand)
            val detail =
                if (target != null) {
                    "I/O issued after scope '${spec.scopeName}' closed ($target)"
                } else {
                    "I/O issued after scope '${spec.scopeName}' closed"
                }
            recordViolation(obs, ViolationRule.ORPHANED_ASYNC_IO, detail)
        }
    }

    private fun isNetworkOrAppDisk(obs: IoSyscallObservation): Boolean {
        val kind =
            when {
                obs.fdMeta != null -> obs.fdMeta.kind
                obs.syscall in PATH_DISK_SYSCALLS || obs.pathOperand != null -> FdDescriptorTable.classifyFilePath(obs.pathOperand)
                else -> null
            }
        return when (kind) {
            FdKind.DB_SOCKET,
            FdKind.DNS_SOCKET,
            FdKind.EXTERNAL_NETWORK_SOCKET,
            FdKind.REGULAR_FILE_TEMP,
            FdKind.REGULAR_FILE_APP,
            FdKind.REGULAR_FILE_ETC_RESOLVER,
            -> true
            FdKind.REGULAR_FILE_CLASSPATH -> !spec.ignoreClasspathJars || isDiskWriteLike(obs)
            FdKind.EVENT_LOOP_SELECTOR, FdKind.OTHER, null -> false
        }
    }

    private fun evaluateDns(obs: IoSyscallObservation) {
        if (!spec.forbidDnsLookups) return
        val metaKind = obs.fdMeta?.kind
        val pathKind = if (obs.pathOperand != null) FdDescriptorTable.classifyFilePath(obs.pathOperand) else null
        val isDns =
            metaKind == FdKind.DNS_SOCKET ||
                metaKind == FdKind.REGULAR_FILE_ETC_RESOLVER ||
                pathKind == FdKind.REGULAR_FILE_ETC_RESOLVER
        if (isDns) {
            val target = obs.pathOperand ?: obs.fdMeta?.peer?.toString() ?: obs.fdMeta?.path.orEmpty()
            recordViolation(obs, ViolationRule.FORBID_DNS_LOOKUP, "DNS lookup via $target")
        }
    }

    private fun evaluateExternalNetwork(obs: IoSyscallObservation) {
        if (!spec.forbidExternalNetwork) return
        if (obs.fdMeta?.kind == FdKind.EXTERNAL_NETWORK_SOCKET && obs.syscall in NETWORK_IO_SYSCALLS) {
            val peer = obs.fdMeta.peer?.toString() ?: "unconnected"
            recordViolation(obs, ViolationRule.FORBID_EXTERNAL_NETWORK, "External network access to $peer")
        }
    }

    private fun evaluateDiskIo(obs: IoSyscallObservation) {
        if (!spec.forbidDiskIo) return
        val kind =
            when {
                obs.syscall in PATH_DISK_SYSCALLS -> FdDescriptorTable.classifyFilePath(obs.pathOperand)
                obs.syscall in FD_DISK_SYSCALLS -> obs.fdMeta?.kind
                else -> null
            }
        val forbidden =
            when (kind) {
                FdKind.REGULAR_FILE_APP, FdKind.REGULAR_FILE_TEMP -> true
                FdKind.REGULAR_FILE_CLASSPATH -> !spec.ignoreClasspathJars || isDiskWriteLike(obs)
                FdKind.DB_SOCKET,
                FdKind.DNS_SOCKET,
                FdKind.EXTERNAL_NETWORK_SOCKET,
                FdKind.REGULAR_FILE_ETC_RESOLVER,
                FdKind.EVENT_LOOP_SELECTOR,
                FdKind.OTHER,
                null,
                -> false
            }
        if (forbidden) {
            val path = obs.pathOperand ?: obs.fdMeta?.path ?: "<unreadable-path>"
            recordViolation(obs, ViolationRule.FORBID_DISK_IO, "Disk I/O on $path")
        }
    }

    private fun isDiskWriteLike(obs: IoSyscallObservation): Boolean = obs.eventMeta.hasPathWriteIntent || obs.syscall in DISK_WRITE_SYSCALLS

    private fun evaluateDbSocket(
        obs: IoSyscallObservation,
        fdKey: Long,
    ) {
        val state = socketStates.computeIfAbsent(fdKey) { SocketState() }
        val notifId = obs.eventMeta.notifId
        val isWriteLike = obs.syscall.isWriteLike()
        val isReadLike = obs.syscall.isReadLike()
        val sharingViolation =
            if (notifId > 0L) {
                val staged = pendingState(notifId)
                val shouldTrack = staged.dbCommit == null
                if (shouldTrack) {
                    staged.dbCommit =
                        PendingDbCommit(
                            fdKey = fdKey,
                            logicalThreadId = obs.correlation.logicalThreadId,
                            threadName = obs.correlation.threadName,
                            isWriteLike = isWriteLike,
                            isReadLike = isReadLike,
                            trackedInFlight = true,
                        )
                }
                state.enterInFlightAndCheckSharing(
                    logicalThreadId = obs.correlation.logicalThreadId,
                    threadName = obs.correlation.threadName,
                    concurrentInFlight = obs.concurrentInFlight,
                    checkSharing = spec.forbidConcurrentFdSharing,
                    trackInFlight = shouldTrack,
                )
            } else {
                state.recordAccess(
                    logicalThreadId = obs.correlation.logicalThreadId,
                    threadName = obs.correlation.threadName,
                    isWriteLike = isWriteLike,
                    isReadLike = isReadLike,
                    concurrentInFlight = obs.concurrentInFlight,
                    checkSharing = spec.forbidConcurrentFdSharing,
                    trackInFlight = false,
                )
            }
        if (sharingViolation != null) {
            recordViolation(obs, ViolationRule.CONCURRENT_FD_SHARING, sharingViolation)
        }
    }

    private fun reportLeakedDescriptors(
        before: Set<DescriptorKey>,
        after: Set<DescriptorKey>,
    ) {
        val leaked = after - before
        for (key in leaked) {
            val desc = key.linkTarget ?: "ino=${key.ino}"
            addSyntheticViolation(ViolationRule.FD_LEAK_DETECTED, "Descriptor fd=${key.fd} ($desc) remained open after scope closed")
        }
    }

    private fun recordViolation(
        obs: IoSyscallObservation,
        rule: ViolationRule,
        detail: String,
    ) {
        val violation =
            KernelViolation(
                rule = rule,
                syscallName = obs.syscall.linuxName,
                syscallNumber = obs.syscallNumber,
                thread =
                    ViolationThread(
                        tid = obs.eventMeta.tid,
                        logicalThreadId = obs.correlation.logicalThreadId,
                        threadName = obs.correlation.threadName,
                        isVirtualThread = obs.correlation.isVirtual,
                    ),
                timing = ViolationTiming(obs.offsetMillis, obs.afterScopeClose),
                fdMetadata = obs.fdMeta,
                detail = detail,
                stackTrace = obs.correlation.stackTrace,
            )
        if (obs.eventMeta.notifId > 0L) {
            pendingState(obs.eventMeta.notifId).violations.add(violation)
        } else {
            violations.add(violation)
        }
    }

    private fun addSyntheticViolation(
        rule: ViolationRule,
        detail: String,
    ) {
        val current = Thread.currentThread()
        violations.add(
            KernelViolation(
                rule = rule,
                syscallName = "scope-close",
                syscallNumber = -1,
                thread = ViolationThread(tid = 0, logicalThreadId = current.threadId(), threadName = current.name, isVirtualThread = current.isVirtual),
                timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
                fdMetadata = null,
                detail = detail,
                stackTrace = emptyList(),
            ),
        )
    }

    private fun socketIdentityKey(meta: ObservedFdMetadata): Long =
        when {
            meta.soCookie != 0L -> meta.soCookie
            meta.inode != 0L -> meta.inode
            else -> meta.fd.toLong()
        }

    private enum class IoPhase {
        IDLE,
        WRITE_PHASE,
        READ_PHASE,
    }

    private class PendingDbCommit(
        val fdKey: Long,
        val logicalThreadId: Long,
        val threadName: String,
        val isWriteLike: Boolean,
        val isReadLike: Boolean,
        val trackedInFlight: Boolean,
    )

    private class PendingNotifState(
        val violations: MutableList<KernelViolation> = CopyOnWriteArrayList(),
        var touchedFdKey: Long? = null,
        var dbCommit: PendingDbCommit? = null,
    )

    private class SocketState {
        private val lock = Any()
        private var phase: IoPhase = IoPhase.IDLE
        private var roundtrips: Int = 0
        private var ownerLogicalThreadId: Long = -1L
        private var ownerThreadName: String = ""
        private var inFlightCount: Int = 0

        fun enterInFlightAndCheckSharing(
            logicalThreadId: Long,
            threadName: String,
            concurrentInFlight: Int,
            checkSharing: Boolean,
            trackInFlight: Boolean,
        ): String? =
            synchronized(lock) {
                if (trackInFlight) inFlightCount++
                val observedInFlight = maxOf(concurrentInFlight, inFlightCount)
                sharingDetailLocked(logicalThreadId, threadName, observedInFlight, checkSharing)
            }

        fun commitAccess(
            logicalThreadId: Long,
            threadName: String,
            isWriteLike: Boolean,
            isReadLike: Boolean,
        ) {
            synchronized(lock) {
                updateOwnershipAndPhaseLocked(logicalThreadId, threadName, isWriteLike, isReadLike)
            }
        }

        fun recordAccess(
            logicalThreadId: Long,
            threadName: String,
            isWriteLike: Boolean,
            isReadLike: Boolean,
            concurrentInFlight: Int,
            checkSharing: Boolean,
            trackInFlight: Boolean,
        ): String? =
            synchronized(lock) {
                if (trackInFlight) inFlightCount++
                val observedInFlight = maxOf(concurrentInFlight, inFlightCount)
                val sharingDetail = sharingDetailLocked(logicalThreadId, threadName, observedInFlight, checkSharing)
                updateOwnershipAndPhaseLocked(logicalThreadId, threadName, isWriteLike, isReadLike)
                sharingDetail
            }

        private fun sharingDetailLocked(
            logicalThreadId: Long,
            threadName: String,
            observedInFlight: Int,
            checkSharing: Boolean,
        ): String? =
            when {
                !checkSharing -> null
                observedInFlight > 1 -> formatInFlightDetail(logicalThreadId, threadName, observedInFlight)
                ownerLogicalThreadId != -1L && logicalThreadId != -1L && ownerLogicalThreadId != logicalThreadId ->
                    "DB socket shared across logical threads ${formatOwner(ownerLogicalThreadId, ownerThreadName)} " +
                        "and ${formatOwner(logicalThreadId, threadName)}"
                else -> null
            }

        private fun formatInFlightDetail(
            logicalThreadId: Long,
            threadName: String,
            observedInFlight: Int,
        ): String {
            val currentDesc = formatOwner(logicalThreadId, threadName)
            return if (ownerLogicalThreadId != -1L && ownerLogicalThreadId != logicalThreadId) {
                "Concurrent in-flight syscalls ($observedInFlight) detected on shared DB socket across threads " +
                    "${formatOwner(ownerLogicalThreadId, ownerThreadName)} and $currentDesc"
            } else {
                "Concurrent in-flight syscalls ($observedInFlight) detected on shared DB socket (thread $currentDesc)"
            }
        }

        private fun formatOwner(
            logicalThreadId: Long,
            threadName: String,
        ): String = if (threadName.isNotEmpty()) "'$threadName' (id=$logicalThreadId)" else "id=$logicalThreadId"

        private fun updateOwnershipAndPhaseLocked(
            logicalThreadId: Long,
            threadName: String,
            isWriteLike: Boolean,
            isReadLike: Boolean,
        ) {
            if (logicalThreadId != -1L && ownerLogicalThreadId == -1L) {
                ownerLogicalThreadId = logicalThreadId
                ownerThreadName = threadName
            }
            if (isWriteLike) {
                phase = IoPhase.WRITE_PHASE
            } else if (isReadLike) {
                if (phase == IoPhase.WRITE_PHASE) roundtrips++
                phase = IoPhase.READ_PHASE
            }
        }

        fun decrementInFlight() {
            synchronized(lock) {
                if (inFlightCount > 0) inFlightCount--
            }
        }

        fun snapshotRoundtrips(): Int = synchronized(lock) { roundtrips }
    }

    internal companion object {
        internal fun shouldReadConnectTarget(syscall: ObservedTestSyscall): Boolean =
            syscall == ObservedTestSyscall.CONNECT ||
                syscall == ObservedTestSyscall.SENDTO ||
                syscall == ObservedTestSyscall.SENDMSG

        private val NETWORK_IO_SYSCALLS =
            setOf(
                ObservedTestSyscall.CONNECT,
                ObservedTestSyscall.ACCEPT,
                ObservedTestSyscall.ACCEPT4,
                ObservedTestSyscall.SENDTO,
                ObservedTestSyscall.RECVFROM,
                ObservedTestSyscall.SENDMSG,
                ObservedTestSyscall.RECVMSG,
                ObservedTestSyscall.READ,
                ObservedTestSyscall.WRITE,
                ObservedTestSyscall.READV,
                ObservedTestSyscall.WRITEV,
            )

        private val PATH_DISK_SYSCALLS =
            setOf(
                ObservedTestSyscall.OPEN,
                ObservedTestSyscall.OPENAT,
                ObservedTestSyscall.OPENAT2,
                ObservedTestSyscall.CREAT,
                ObservedTestSyscall.STATX,
                ObservedTestSyscall.NEWFSTATAT,
                ObservedTestSyscall.UNLINK,
                ObservedTestSyscall.UNLINKAT,
            )

        private val FD_DISK_SYSCALLS =
            setOf(
                ObservedTestSyscall.READ,
                ObservedTestSyscall.WRITE,
                ObservedTestSyscall.READV,
                ObservedTestSyscall.WRITEV,
                ObservedTestSyscall.PREAD64,
                ObservedTestSyscall.PWRITE64,
                ObservedTestSyscall.PREADV,
                ObservedTestSyscall.PWRITEV,
                ObservedTestSyscall.PREADV2,
                ObservedTestSyscall.PWRITEV2,
                ObservedTestSyscall.FSYNC,
                ObservedTestSyscall.FDATASYNC,
            )

        private val DISK_WRITE_SYSCALLS =
            setOf(
                ObservedTestSyscall.WRITE,
                ObservedTestSyscall.WRITEV,
                ObservedTestSyscall.PWRITE64,
                ObservedTestSyscall.PWRITEV,
                ObservedTestSyscall.PWRITEV2,
                ObservedTestSyscall.FSYNC,
                ObservedTestSyscall.FDATASYNC,
                ObservedTestSyscall.CREAT,
                ObservedTestSyscall.UNLINK,
                ObservedTestSyscall.UNLINKAT,
            )

        private val FD_ARG_SYSCALLS = NETWORK_IO_SYSCALLS + FD_DISK_SYSCALLS

        fun <T> execute(
            spec: IoBoundarySpec,
            block: () -> T,
        ): T {
            val evaluator = IoBoundaryEvaluator(spec)
            val classifierConfig = FdClassifierConfig(spec.dbPorts, spec.dbUnixPrefixes)
            val afterClose = AtomicBoolean(false)
            val startNanos = AtomicLong(0L)
            val closeNanos = AtomicLong(0L)
            return ActiveTaskRegistry.runInScope { scopeId ->
                val layer1Handle = openLayer1HandleIfNeeded(spec)
                val handler = createHandler(scopeId, classifierConfig, evaluator, spec, startNanos, afterClose, closeNanos)
                try {
                    val outcome = runWithSnapshots(spec, handler, afterClose, startNanos, closeNanos, block)
                    val tcpAccounting = finishTcpScope(layer1Handle, spec.dbPorts)
                    evaluator.finalizeScope(
                        tcpBytesDelta = tcpAccounting.bytesDelta,
                        beforeDescriptors = outcome.beforeFds,
                        afterDescriptors = outcome.afterFds,
                        unmeasurableByteReasons = tcpAccounting.unmeasurableReasons,
                    )
                    val recorded = evaluator.violations()
                    if (recorded.isNotEmpty()) {
                        throw MazewallAssertionError(spec.scopeName, recorded)
                    }
                    outcome.value
                } finally {
                    if (layer1Handle != null) {
                        InternalSnapshotGuard.guarded { layer1Handle.abort() }
                    }
                }
            }
        }

        private class ScopeRunOutcome<T>(
            val value: T,
            val beforeFds: Set<DescriptorKey>,
            val afterFds: Set<DescriptorKey>,
        )

        internal class TcpScopeAccounting(
            val bytesDelta: Long,
            val unmeasurableReasons: List<String> = emptyList(),
        )

        internal fun openLayer1HandleIfNeeded(
            spec: IoBoundarySpec,
            gate: () -> Boolean = { TestProfilerRuntime.checkLayer1ByteBudgetGate(spec.onUnsupportedPlatform) },
            begin: () -> io.mazewall.profiler.api.ScopeHandle = {
                ScopedProfiler.begin(spec.scopeName, ScopeOptions.builder().excludeInJvmListeningSockets(false).build())
            },
        ): io.mazewall.profiler.api.ScopeHandle? =
            if (spec.maxDbBytesTransferred == null || !gate()) {
                null
            } else {
                InternalSnapshotGuard.guarded(begin)
            }

        internal fun createHandler(
            scopeId: Long,
            classifierConfig: FdClassifierConfig,
            evaluator: IoBoundaryEvaluator,
            spec: IoBoundarySpec,
            startNanos: AtomicLong,
            afterClose: AtomicBoolean,
            closeNanos: AtomicLong = AtomicLong(0L),
        ): InspectedNotifHandler =
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision {
                    inspectAndEvaluate(ctx, scopeId, classifierConfig, evaluator, spec, startNanos, afterClose.get(), closeNanos)
                    return NotifDecision.Continue
                }

                override fun onCommit(
                    notifId: Long,
                    valid: Boolean,
                ) {
                    evaluator.onCommit(notifId, valid)
                }
            }

        private fun <T> runWithSnapshots(
            spec: IoBoundarySpec,
            handler: InspectedNotifHandler,
            afterClose: AtomicBoolean,
            startNanos: AtomicLong,
            closeNanos: AtomicLong,
            block: () -> T,
        ): ScopeRunOutcome<T> {
            val beforeFds =
                if (spec.forbidFdLeaks) {
                    // Ensure the persistent supervisor session socket is already open before taking the baseline snapshot.
                    TestProfilerRuntime.snapshotLiveDescriptors(ensureSession = true)
                } else {
                    emptySet()
                }
            val value =
                TestProfilerRuntime.withActiveHandler(
                    ruleMask = TestProfilerRuntime.RULE_IO_BOUNDARY,
                    forwardFutex = false,
                    handler = handler,
                ) {
                    startNanos.set(System.nanoTime())
                    try {
                        block()
                    } finally {
                        closeNanos.set(System.nanoTime())
                        afterClose.set(true)
                        if (spec.forbidOrphanedAsyncIo && !spec.orphanWindow.isZero) {
                            awaitOrphanWindow(spec.orphanWindow.toMillis())
                        }
                    }
                }
            val afterFds =
                if (spec.forbidFdLeaks) {
                    TestProfilerRuntime.snapshotLiveDescriptors()
                } else {
                    emptySet()
                }
            return ScopeRunOutcome(value, beforeFds, afterFds)
        }

        internal fun finishTcpScope(
            handle: io.mazewall.profiler.api.ScopeHandle?,
            dbPorts: Set<Int>,
        ): TcpScopeAccounting =
            if (handle == null) {
                TcpScopeAccounting(0L)
            } else {
                accountTcpBill(InternalSnapshotGuard.guarded { handle.end() }, dbPorts)
            }

        internal fun accountTcpBill(
            bill: ScopedBillOfBehavior,
            dbPorts: Set<Int>,
        ): TcpScopeAccounting {
            var bytesDelta = 0L
            val unmeasurable = ArrayList<String>()
            for (effect in bill.effects) {
                when (effect) {
                    is SbobEffect.TcpTransfer ->
                        if (dbPorts.isEmpty() || effect.remotePort in dbPorts) {
                            bytesDelta += effect.bytesDelta
                        }
                    is SbobEffect.VanishedSocket ->
                        if (dbPorts.isEmpty() || effect.remotePort in dbPorts) {
                            val cookieHex = effect.socketKey.soCookie
                                .toULong()
                                .toString(HEX_RADIX)
                            unmeasurable +=
                                "DB TCP socket ${effect.remoteHost}:${effect.remotePort} " +
                                "(cookie=0x$cookieHex, ino=${effect.socketKey.inode}) " +
                                "vanished mid-scope; byte transfer cannot be bounded (fail-closed)"
                        }
                    is SbobEffect.IoUringActivity ->
                        unmeasurable +=
                            "Observed io_uring descriptor fd=${effect.fd} (${effect.kind}); " +
                            "Layer 1 TCP_INFO byte transfer cannot be bounded (fail-closed)"
                }
            }
            return TcpScopeAccounting(bytesDelta, unmeasurable)
        }

        private fun awaitOrphanWindow(millis: Long) {
            try {
                TimeUnit.MILLISECONDS.sleep(millis.coerceAtLeast(1L))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }

        internal fun inspectAndEvaluate(
            ctx: InspectedNotifContext,
            scopeId: Long,
            classifierConfig: FdClassifierConfig,
            evaluator: IoBoundaryEvaluator,
            spec: IoBoundarySpec,
            startNanos: AtomicLong,
            afterClose: Boolean,
            closeNanos: AtomicLong = AtomicLong(0L),
        ) {
            val initialCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = ctx.tid,
                    captureStack = false,
                    resolveUnregisteredPlatform = false,
                    trappedSyscall = ctx.syscall,
                )
            if (InternalSnapshotGuard.isActive(initialCorr.logicalThreadId, ctx.tid)) return
            val isAffiliated =
                if (afterClose) {
                    ActiveTaskRegistry.isScopeAffiliated(scopeId, initialCorr.logicalThreadId, ctx.tid)
                } else {
                    initialCorr.isTaskActive && ActiveTaskRegistry.isWithinScope(initialCorr.scopeId, scopeId)
                }
            val fdMeta = inspectFdForNotif(ctx, classifierConfig)
            if (!isAffiliated && !(afterClose && evaluator.isTouchedFd(fdMeta))) return
            val corr =
                if (spec.captureStackTraces) {
                    ActiveTaskRegistry.resolveAtFreeze(ctx.tid, initialCorr.osThreadName, trappedSyscall = ctx.syscall)
                } else {
                    initialCorr
                }
            if (InternalSnapshotGuard.isActive(corr.logicalThreadId, ctx.tid)) return
            var path: String? = null
            var pathWriteIntent = false
            if (ctx.syscall in PATH_DISK_SYSCALLS) {
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        path = ctx.payloadReader.readPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args)
                        pathWriteIntent = ctx.payloadReader.hasFailClosedPathWriteIntent(Tid(ctx.tid), ctx.syscall, ctx.args)
                    }
                }
            }
            val offsetMs = computeOffsetMillis(startNanos, closeNanos, afterClose)
            evaluator.evaluateSyscall(
                IoSyscallObservation(
                    syscall = ctx.syscall,
                    syscallNumber = ctx.syscallNumber,
                    fdMeta = fdMeta,
                    pathOperand = path,
                    correlation = corr,
                    offsetMillis = offsetMs,
                    afterScopeClose = afterClose,
                    isScopeAffiliated = isAffiliated,
                    eventMeta = IoEventMeta(tid = ctx.tid, notifId = ctx.notifId, hasPathWriteIntent = pathWriteIntent),
                ),
            )
        }

        private fun inspectFdForNotif(
            ctx: InspectedNotifContext,
            classifierConfig: FdClassifierConfig,
        ): ObservedFdMetadata? {
            if (ctx.syscall !in FD_ARG_SYSCALLS) return null
            val fd = ctx.args.getOrElse(0) { -1L }.toInt()
            val connectTarget =
                if (shouldReadConnectTarget(ctx.syscall)) {
                    NativeArena.ofConfined().use { arena ->
                        with(arena) { ctx.payloadReader.readSocketTarget(Tid(ctx.tid), ctx.syscall, ctx.args) }
                    }
                } else {
                    null
                }
            return ctx.fdTable.inspectMetadata(fd, classifierConfig, connectTarget)
        }

        internal fun computeOffsetMillis(
            startNanos: AtomicLong,
            closeNanos: AtomicLong,
            afterClose: Boolean,
            nowNanos: Long = System.nanoTime(),
        ): Double {
            val anchor =
                if (afterClose) closeNanos.get().takeIf { it > 0L } ?: startNanos.get() else startNanos.get()
            return if (anchor > 0L) ((nowNanos - anchor).coerceAtLeast(0L)) / NANOS_PER_MILLI else 0.0
        }

        private const val HEX_RADIX = 16
        private const val NANOS_PER_MILLI = 1_000_000.0
    }
}
