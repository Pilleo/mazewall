@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.testing.internal.testing

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Syscall
import io.mazewall.testing.api.BarrierArrival
import io.mazewall.testing.api.BarrierReleaseOrder
import io.mazewall.testing.api.BarrierTimeoutDiagnostics
import io.mazewall.testing.api.BarrierTimeoutException
import io.mazewall.testing.api.FdKind
import io.mazewall.testing.api.ObservedFdMetadata
import io.mazewall.testing.api.PathOpenSyscallMatcher
import io.mazewall.testing.api.StackAwareSyscallMatcher
import io.mazewall.testing.api.SyscallBarrier
import io.mazewall.testing.api.SyscallMatchContext
import io.mazewall.testing.api.SyscallMatcher
import io.mazewall.testing.api.ViolationRule
import io.mazewall.testing.api.WriteOnlySyscallMatcher
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-testing-profiler.md

internal interface BarrierReleaseSink {
    fun release(notifIds: LongArray)

    fun scheduleStaggered(
        delayMillis: Long,
        notifIds: LongArray,
    )
}

internal class PendingBarrierArrival(
    val tid: Int,
    val threadName: String,
    val isVirtualThread: Boolean,
    val syscallName: String,
    val target: String?,
    val payloadSnippet: String?,
    val matchedFrame: String?,
)

/**
 * Coordinates multi-party `seccomp_unotify` holds for Feature 4 (`withBarrier`).
 *
 * Arrivals are counted only after `TestSupervisorDaemonMain --fd3` confirms post-read `SECCOMP_IOCTL_NOTIF_ID_VALID`
 * (`onCommit(notifId, true)`). On timeout, all held notifications are released immediately before
 * raising [BarrierTimeoutException] so connection pools and worker threads recover cleanly.
 */
internal class SyscallBarrierCoordinator(
    private val barrier: SyscallBarrier,
    private val releaseSink: BarrierReleaseSink,
) {
    private val lock = Any()
    private val startNanos: Long = System.nanoTime()
    private val pendingCandidates = HashMap<Long, PendingBarrierArrival?>()
    private val heldIds = ArrayList<Long>()
    private var phase: BarrierPhase = BarrierPhase.Waiting
    private var telemetry: BarrierTelemetry = BarrierTelemetry()

    fun recordCandidateSyscall() {
        synchronized(lock) {
            if (phase !is BarrierPhase.Waiting) return
            telemetry = telemetry.copy(observedCandidateSyscalls = telemetry.observedCandidateSyscalls + 1)
        }
    }

    fun recordIoUringSubmission() {
        synchronized(lock) {
            if (phase !is BarrierPhase.Waiting) return
            telemetry = telemetry.copy(ioUringSubmissionsObserved = telemetry.ioUringSubmissionsObserved + 1)
        }
    }

    fun recordTlsSample(observedTls: Boolean) {
        if (!observedTls) return
        synchronized(lock) {
            telemetry = telemetry.copy(tlsObserved = true)
        }
    }

    fun recordNearMiss(
        preview: String?,
        origin: String?,
    ) {
        synchronized(lock) {
            if (phase !is BarrierPhase.Waiting) return
            telemetry =
                telemetry.copy(
                    nonMatchingTargetWrites = telemetry.nonMatchingTargetWrites + 1,
                    lastNearMissPreview = preview ?: telemetry.lastNearMissPreview,
                    lastNearMissOrigin = origin ?: telemetry.lastNearMissOrigin,
                )
        }
    }

    fun onCandidateMatched(
        notifId: Long,
        observedTls: Boolean,
        arrival: PendingBarrierArrival? = null,
    ): Boolean =
        synchronized(lock) {
            if (observedTls) {
                telemetry = telemetry.copy(tlsObserved = true)
            }
            if (phase is BarrierPhase.Waiting) {
                pendingCandidates[notifId] = arrival
                true
            } else {
                false
            }
        }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {
        var releaseNow: LongArray? = null
        var releaseStaggered: LongArray? = null
        synchronized(lock) {
            if (notifId !in pendingCandidates) return
            val pending = pendingCandidates.remove(notifId)
            if (!valid) {
                telemetry = telemetry.copy(staleDrops = telemetry.staleDrops + 1)
                return
            }
            when (phase) {
                BarrierPhase.Waiting -> {
                    val batch = commitWaitingArrivalLocked(notifId, pending)
                    if (batch != null) {
                        when (barrier.releaseOrder) {
                            BarrierReleaseOrder.SIMULTANEOUS -> releaseNow = batch
                            BarrierReleaseOrder.FIFO_STAGGERED -> releaseStaggered = batch
                        }
                    }
                }
                BarrierPhase.Released, is BarrierPhase.TimedOut -> releaseNow = longArrayOf(notifId)
            }
        }
        releaseNow?.let(releaseSink::release)
        releaseStaggered?.let { releaseSink.scheduleStaggered(barrier.staggerDelay.toMillis(), it) }
    }

    fun onInspectionExpired(
        notifId: Long,
        tid: Int = 0,
        syscallNr: Int = -1,
        syscallName: String? = null,
    ) {
        val ctx = formatInspectionExpiredContext(tid, syscallNr, syscallName)
        val sample = ctx?.let { "notif=$notifId, $it" }
        synchronized(lock) {
            pendingCandidates.remove(notifId)
            telemetry =
                telemetry.copy(
                    inspectionTimeouts = telemetry.inspectionTimeouts + 1,
                    firstExpiredSample = telemetry.firstExpiredSample ?: sample,
                )
        }
    }

    private fun commitWaitingArrivalLocked(
        notifId: Long,
        pending: PendingBarrierArrival?,
    ): LongArray? {
        heldIds += notifId
        if (pending != null) {
            recordCommittedArrivalLocked(pending)
        }
        if (heldIds.size < barrier.parties) return null
        phase = BarrierPhase.Released
        val batch = heldIds.toLongArray()
        heldIds.clear()
        return batch
    }

    private fun recordCommittedArrivalLocked(pending: PendingBarrierArrival) {
        val record =
            BarrierArrival(
                partyIndex = heldIds.size,
                elapsedMillis = elapsedMillisSinceStart(),
                tid = pending.tid,
                threadName = pending.threadName,
                isVirtualThread = pending.isVirtualThread,
                syscallName = pending.syscallName,
                target = pending.target,
                payloadSnippet = pending.payloadSnippet,
                matchedFrame = pending.matchedFrame,
            )
        telemetry = telemetry.copy(arrivals = telemetry.arrivals + record)
    }

    fun onTimeout() {
        val toRelease =
            synchronized(lock) {
                if (phase !is BarrierPhase.Waiting) return
                val arrived = heldIds.size
                val elapsedMs = elapsedMillisSinceStart()
                val combined = LongArray(heldIds.size + pendingCandidates.size)
                var idx = 0
                for (id in heldIds) combined[idx++] = id
                for (id in pendingCandidates.keys) combined[idx++] = id
                heldIds.clear()
                pendingCandidates.clear()
                phase = BarrierPhase.TimedOut(arrived, elapsedMs, telemetry)
                combined
            }
        if (toRelease.isNotEmpty()) {
            releaseSink.release(toRelease)
        }
    }

    fun drainAllRemaining() {
        val toRelease =
            synchronized(lock) {
                val combined = LongArray(heldIds.size + pendingCandidates.size)
                var idx = 0
                for (id in heldIds) combined[idx++] = id
                for (id in pendingCandidates.keys) combined[idx++] = id
                heldIds.clear()
                pendingCandidates.clear()
                if (phase is BarrierPhase.Waiting) {
                    phase = BarrierPhase.Released
                }
                combined
            }
        if (toRelease.isNotEmpty()) {
            releaseSink.release(toRelease)
        }
    }

    fun inspectionTimeoutExceptionOrNull(): io.mazewall.testing.api.MazewallAssertionError? =
        synchronized(lock) {
            if (telemetry.inspectionTimeouts == 0) {
                null
            } else {
                buildInspectionTimeoutAssertion("withBarrier", telemetry.inspectionTimeouts, telemetry.firstExpiredSample)
            }
        }

    fun committedArrivals(): List<BarrierArrival> = synchronized(lock) { telemetry.arrivals }

    fun timeoutExceptionOrNull(): BarrierTimeoutException? =
        synchronized(lock) {
            when (val current = phase) {
                BarrierPhase.Released -> null
                is BarrierPhase.TimedOut ->
                    buildTimeoutException(
                        arrived = current.arrived,
                        elapsedMs = current.elapsedMillis,
                        timedOut = true,
                        snapshot = current.telemetry,
                    )
                BarrierPhase.Waiting ->
                    buildTimeoutException(
                        arrived = heldIds.size,
                        elapsedMs = elapsedMillisSinceStart(),
                        timedOut = false,
                        snapshot = telemetry,
                    )
            }
        }

    private fun elapsedMillisSinceStart(): Long = ((System.nanoTime() - startNanos).coerceAtLeast(0L)) / NANOS_PER_MILLI

    private fun buildTimeoutException(
        arrived: Int,
        elapsedMs: Long,
        timedOut: Boolean,
        snapshot: BarrierTelemetry,
    ): BarrierTimeoutException =
        BarrierTimeoutException(
            arrivedParties = arrived,
            expectedParties = barrier.parties,
            observedTlsCiphertext = snapshot.tlsObserved,
            diagnostics =
                BarrierTimeoutDiagnostics(
                    arrivals = snapshot.arrivals,
                    elapsedMillis = elapsedMs,
                    timedOut = timedOut,
                    matcherDescription = ViolationDiagnostics.describeBarrierMatcher(barrier.matcher),
                    releaseDescription = ViolationDiagnostics.describeBarrierRelease(barrier),
                    staleDrops = snapshot.staleDrops,
                    nonMatchingTargetWrites = snapshot.nonMatchingTargetWrites,
                    lastNearMissPreview = snapshot.lastNearMissPreview,
                    lastNearMissOrigin = snapshot.lastNearMissOrigin,
                    isStackAwareMatcher = barrier.matcher is StackAwareSyscallMatcher,
                    observedCandidateSyscalls = snapshot.observedCandidateSyscalls,
                    ioUringSubmissionsObserved = snapshot.ioUringSubmissionsObserved,
                ),
        )

    private data class BarrierTelemetry(
        val tlsObserved: Boolean = false,
        val arrivals: List<BarrierArrival> = emptyList(),
        val staleDrops: Int = 0,
        val nonMatchingTargetWrites: Int = 0,
        val lastNearMissPreview: String? = null,
        val lastNearMissOrigin: String? = null,
        val inspectionTimeouts: Int = 0,
        val firstExpiredSample: String? = null,
        val observedCandidateSyscalls: Int = 0,
        val ioUringSubmissionsObserved: Int = 0,
    )

    private sealed interface BarrierPhase {
        data object Waiting : BarrierPhase

        data object Released : BarrierPhase

        class TimedOut(
            val arrived: Int,
            val elapsedMillis: Long,
            val telemetry: BarrierTelemetry,
        ) : BarrierPhase
    }

    internal companion object {
        private val WRITE_LIKE_SYSCALLS =
            setOf(
                Syscall.WRITE,
                Syscall.WRITEV,
                Syscall.SENDTO,
                Syscall.SENDMSG,
                Syscall.SENDMMSG,
                Syscall.PWRITE64,
                Syscall.PWRITEV,
                Syscall.PWRITEV2,
                Syscall.SENDFILE,
                Syscall.COPY_FILE_RANGE,
                Syscall.SPLICE,
                Syscall.VMSPLICE,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
            )

        private val PATH_SYSCALLS =
            setOf(
                Syscall.OPEN,
                Syscall.OPENAT,
                Syscall.OPENAT2,
                Syscall.CREAT,
                Syscall.STATX,
                Syscall.FSTATAT,
                Syscall.UNLINK,
                Syscall.UNLINKAT,
                Syscall.RENAME,
                Syscall.RENAMEAT,
                Syscall.RENAMEAT2,
                Syscall.MKDIR,
                Syscall.MKDIRAT,
                Syscall.RMDIR,
                Syscall.TRUNCATE,
            )

        private val OPEN_AND_SYNC_SYSCALLS =
            setOf(
                Syscall.SOCKET,
                Syscall.FSYNC,
                Syscall.FDATASYNC,
            )

        private val FD_ARG_SYSCALLS =
            setOf(
                Syscall.CONNECT,
                Syscall.ACCEPT,
                Syscall.ACCEPT4,
                Syscall.SENDTO,
                Syscall.RECVFROM,
                Syscall.SENDMSG,
                Syscall.RECVMSG,
                Syscall.SENDMMSG,
                Syscall.RECVMMSG,
                Syscall.READ,
                Syscall.WRITE,
                Syscall.READV,
                Syscall.WRITEV,
                Syscall.PREAD64,
                Syscall.PWRITE64,
                Syscall.PREADV,
                Syscall.PWRITEV,
                Syscall.PREADV2,
                Syscall.PWRITEV2,
                Syscall.SENDFILE,
                Syscall.COPY_FILE_RANGE,
                Syscall.SPLICE,
                Syscall.VMSPLICE,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
                Syscall.FSYNC,
                Syscall.FDATASYNC,
            )

        private val SOCKET_FD_KINDS =
            setOf(
                FdKind.DB_SOCKET,
                FdKind.DNS_SOCKET,
                FdKind.EXTERNAL_NETWORK_SOCKET,
            )

        internal fun computeTimeoutConfig(timeout: java.time.Duration): Pair<Int, Long> {
            val watchdogTimeoutMs = timeout.toMillis().coerceIn(1L, MAX_HOLD_MS)
            val holdTimeoutMs = watchdogTimeoutMs.coerceIn(MIN_HOLD_MS, MAX_HOLD_MS).toInt()
            return holdTimeoutMs to watchdogTimeoutMs
        }

        fun <T> execute(
            barrier: SyscallBarrier,
            block: () -> T,
        ): T {
            val sink = RuntimeBarrierReleaseSink()
            val coordinator = SyscallBarrierCoordinator(barrier, sink)
            val (holdTimeoutMs, watchdogTimeoutMs) = computeTimeoutConfig(barrier.timeout)
            val config = FdClassifierConfig()
            val handler = createHandler(barrier, coordinator, config, holdTimeoutMs)
            val ruleMask = ruleMaskFor(barrier.matcher)
            val prestartStagger = barrier.releaseOrder == BarrierReleaseOrder.FIFO_STAGGERED && barrier.parties > 1
            prewarmBarrierClasses()
            return ActiveTaskRegistry.runInScope {
                executeWithRunner(
                    coordinator = coordinator,
                    watchdogTimeoutMs = watchdogTimeoutMs,
                    onBeforeHandler = { if (prestartStagger) sink.prestartStaggerWorker() },
                    onFinally = { sink.awaitAndDrain() },
                    withHandler = { body ->
                        TestProfilerRuntime.withActiveHandler(
                            ruleMask = ruleMask,
                            forwardFutex = false,
                            handler = handler,
                            block = body,
                        )
                    },
                    block = block,
                )
            }
        }

        internal fun <T> executeWithRunner(
            coordinator: SyscallBarrierCoordinator,
            watchdogTimeoutMs: Long,
            onBeforeHandler: () -> Unit = {},
            onFinally: () -> Unit = {},
            withHandler: (() -> T) -> T,
            block: () -> T,
        ): T {
            try {
                onBeforeHandler()
                val value =
                    withHandler {
                        val watchdogDone = CountDownLatch(1)
                        val watchdog = startWatchdog(watchdogTimeoutMs, watchdogDone, coordinator)
                        try {
                            block()
                        } finally {
                            watchdogDone.countDown()
                            joinQuietly(watchdog, WATCHDOG_JOIN_MS)
                        }
                    }
                coordinator.inspectionTimeoutExceptionOrNull()?.let { throw it }
                coordinator.timeoutExceptionOrNull()?.let { throw it }
                return value
            } finally {
                coordinator.drainAllRemaining()
                onFinally()
            }
        }

        internal fun ruleMaskFor(matcher: SyscallMatcher): Int =
            when (matcher) {
                is WriteOnlySyscallMatcher -> TestProfilerRuntime.RULE_BARRIER
                is PathOpenSyscallMatcher -> TestProfilerRuntime.RULE_BARRIER or TestProfilerRuntime.RULE_BARRIER_OPEN
                else -> TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING
            }

        internal fun shouldInspectSyscall(
            matcher: SyscallMatcher,
            syscall: Syscall,
        ): Boolean =
            when (matcher) {
                is WriteOnlySyscallMatcher -> syscall in WRITE_LIKE_SYSCALLS
                is PathOpenSyscallMatcher -> syscall in WRITE_LIKE_SYSCALLS || syscall in PATH_SYSCALLS || syscall in OPEN_AND_SYNC_SYSCALLS
                else -> true
            }

        internal fun isTlsCandidateForMatcher(
            matcher: SyscallMatcher,
            fdMeta: ObservedFdMetadata?,
        ): Boolean =
            when {
                fdMeta == null || fdMeta.kind !in SOCKET_FD_KINDS -> false
                matcher is PathOpenSyscallMatcher -> false
                matcher is WriteOnlySyscallMatcher && matcher.targetPort != null -> fdMeta.peer?.port == matcher.targetPort
                else -> true
            }

        private fun prewarmBarrierClasses() {
            val _ = BarrierPhase.TimedOut(0, 0L, BarrierTelemetry())
            val _ = BarrierTimeoutDiagnostics()
            val _ = BarrierTimeoutException(0, 1, false)
            val _ = BarrierArrival(1, 0L, 0, "prewarm", false, "write", null, null, null)
            val _ = PendingBarrierArrival(0, "prewarm", false, "write", null, null, null)
            val _ = NotifDecision.HoldBarrier(MIN_HOLD_MS.toInt())
            val _ = SyscallMatchContext("write", true, null, null, "", false) { emptyList() }
            val _ = RuntimeBarrierReleaseSink()
            val _ = StackTraceFormatter.firstUserFrame(emptyList())
            val _ = ViolationDiagnostics.remediationHint(ViolationRule.FORBID_EXTERNAL_NETWORK)
            val _ = Class.forName(BarrierArrival::class.java.name, true, BarrierArrival::class.java.classLoader)
            val _ = Class.forName(StackTraceFormatter::class.java.name, true, StackTraceFormatter::class.java.classLoader)
            val _ = Class.forName(ViolationDiagnostics::class.java.name, true, ViolationDiagnostics::class.java.classLoader)
        }

        internal fun createHandler(
            barrier: SyscallBarrier,
            coordinator: SyscallBarrierCoordinator,
            config: FdClassifierConfig,
            holdTimeoutMs: Int,
        ): InspectedNotifHandler =
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision = inspectAndDecide(ctx, barrier, coordinator, config, holdTimeoutMs)

                override fun onCommit(
                    notifId: Long,
                    valid: Boolean,
                ) {
                    onCommit(notifId, valid, abortedByFault = false)
                }

                override fun onCommit(
                    notifId: Long,
                    valid: Boolean,
                    abortedByFault: Boolean,
                ) {
                    coordinator.onCommit(notifId, valid = valid && !abortedByFault)
                }

                override fun onInspectionExpired(notifId: Long) {
                    coordinator.onInspectionExpired(notifId)
                }

                override fun onInspectionExpired(
                    notifId: Long,
                    tid: Int,
                    syscallNr: Int,
                    syscallName: String?,
                ) {
                    coordinator.onInspectionExpired(notifId, tid, syscallNr, syscallName)
                }
            }

        private fun inspectFdMetadata(
            ctx: InspectedNotifContext,
            isWrite: Boolean,
            config: FdClassifierConfig,
        ): ObservedFdMetadata? {
            if (!isWrite && ctx.syscall !in FD_ARG_SYSCALLS) return null
            val fd = ctx.args.getOrElse(0) { -1L }.toInt()
            val connectTarget =
                if (IoBoundaryEvaluator.shouldReadConnectTarget(ctx.syscall)) {
                    NativeArena.ofConfined().use { arena ->
                        with(arena) { ctx.payloadReader.readSocketTarget(Tid(ctx.tid), ctx.syscall, ctx.args) }
                    }
                } else {
                    null
                }
            return ctx.fdTable.inspectMetadata(fd, config, connectTarget)
        }

        private fun hasOpenWriteIntent(ctx: InspectedNotifContext): Boolean =
            ctx.syscall in PATH_SYSCALLS &&
                NativeArena.ofConfined().use { arena ->
                    with(arena) { ctx.payloadReader.hasPathWriteIntent(Tid(ctx.tid), ctx.syscall, ctx.args) }
                }

        private class LazyTaskCorrelation(
            private val tid: Int,
            private val trappedSyscall: Syscall,
        ) {
            private var cached: TaskCorrelation? = null
            private var capturedStack: Boolean = false

            fun resolve(captureStack: Boolean): TaskCorrelation {
                val existing = cached
                return if (existing != null && (!captureStack || capturedStack)) {
                    existing
                } else {
                    ActiveTaskRegistry.resolveAtFreeze(tid, captureStack = captureStack, trappedSyscall = trappedSyscall).also {
                        cached = it
                        capturedStack = captureStack
                    }
                }
            }
        }

        internal fun inspectAndDecide(
            ctx: InspectedNotifContext,
            barrier: SyscallBarrier,
            coordinator: SyscallBarrierCoordinator,
            config: FdClassifierConfig,
            holdTimeoutMs: Int,
        ): NotifDecision {
            if (BlindSpotRules.isIoUringSubmission(ctx.syscall, ctx.args)) {
                coordinator.recordIoUringSubmission()
            }
            if (!shouldInspectSyscall(barrier.matcher, ctx.syscall)) return NotifDecision.Continue
            coordinator.recordCandidateSyscall()
            val isWritePayload = ctx.syscall in WRITE_LIKE_SYSCALLS
            val isWriteIntent = isWritePayload || hasOpenWriteIntent(ctx) || ctx.syscall in ZeroCopySyscallInspector.DISK_WRITE_SYSCALLS
            val fdMeta = inspectFdMetadata(ctx, isWritePayload, config)
            val payload = readPayloadIfWrite(ctx, isWritePayload)
            val path = readPathIfPathSyscall(ctx)
            val tls = payload?.looksLikeTlsAppData == true
            val tlsForTarget = tls && isTlsCandidateForMatcher(barrier.matcher, fdMeta)
            if (tlsForTarget) coordinator.recordTlsSample(true)
            val preview = payload?.previewBytes?.let { String(it, StandardCharsets.ISO_8859_1) }.orEmpty()
            val lazyCorr = LazyTaskCorrelation(ctx.tid, ctx.syscall)
            val matchCtx =
                SyscallMatchContext(
                    syscallName = ctx.syscall.linuxName,
                    isWriteLike = isWriteIntent,
                    fdMetadata = fdMeta,
                    pathOperand = path,
                    payloadPreview = preview,
                    looksLikeTlsAppData = tls,
                    stackProvider = { lazyCorr.resolve(captureStack = true).stackTrace },
                )
            return if (barrier.matcher.matches(matchCtx)) {
                val corr = lazyCorr.resolve(captureStack = barrier.matcher is StackAwareSyscallMatcher)
                val arrival = buildPendingArrival(ctx, barrier.matcher, corr, fdMeta, path, payload, matchCtx)
                if (coordinator.onCandidateMatched(ctx.notifId, tlsForTarget, arrival)) {
                    NotifDecision.HoldBarrier(holdTimeoutMs)
                } else {
                    NotifDecision.Continue
                }
            } else {
                recordNearMissIfApplicable(barrier.matcher, coordinator, isWriteIntent, fdMeta, path, payload, matchCtx)
                NotifDecision.Continue
            }
        }

        private fun readPayloadIfWrite(
            ctx: InspectedNotifContext,
            isWritePayload: Boolean,
        ): PayloadSample? =
            if (isWritePayload) {
                NativeArena.ofConfined().use { arena ->
                    with(arena) { ctx.payloadReader.readWritePayload(Tid(ctx.tid), ctx.syscall, ctx.args) }
                }
            } else {
                null
            }

        private fun readPathIfPathSyscall(ctx: InspectedNotifContext): String? =
            if (ctx.syscall in PATH_SYSCALLS) {
                NativeArena.ofConfined().use { arena ->
                    with(arena) { ctx.payloadReader.readPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args) }
                }
            } else {
                null
            }

        private fun buildPendingArrival(
            ctx: InspectedNotifContext,
            matcher: SyscallMatcher,
            corr: TaskCorrelation,
            fdMeta: ObservedFdMetadata?,
            path: String?,
            payload: PayloadSample?,
            matchCtx: SyscallMatchContext,
        ): PendingBarrierArrival {
            val matchedFrame =
                if (matcher is StackAwareSyscallMatcher) {
                    matcher.findMatchingFrame(matchCtx.stackTrace)?.let(StackTraceFormatter::formatFrame)
                } else {
                    null
                }
            return PendingBarrierArrival(
                tid = ctx.tid,
                threadName = corr.threadName,
                isVirtualThread = corr.isVirtual,
                syscallName = ctx.syscall.linuxName,
                target = ViolationDiagnostics.formatFdTarget(fdMeta, path),
                payloadSnippet = payload?.previewBytes?.let(ViolationDiagnostics::formatArrivalPayloadSnippet),
                matchedFrame = matchedFrame,
            )
        }

        private fun recordNearMissIfApplicable(
            matcher: SyscallMatcher,
            coordinator: SyscallBarrierCoordinator,
            isWriteIntent: Boolean,
            fdMeta: ObservedFdMetadata?,
            path: String?,
            payload: PayloadSample?,
            matchCtx: SyscallMatchContext,
        ) {
            if (!isNearMissCandidate(matcher, isWriteIntent, fdMeta, path)) return
            val preview =
                payload?.previewBytes?.takeIf { it.isNotEmpty() }?.let(ViolationDiagnostics::formatNearMissPreview)
                    ?: path?.let { "path=$it" }
            val origin =
                if (matcher is StackAwareSyscallMatcher) {
                    StackTraceFormatter.firstUserFrame(matchCtx.stackTrace)?.let(StackTraceFormatter::formatFrame)
                } else {
                    null
                }
            coordinator.recordNearMiss(preview, origin)
        }

        private fun isNearMissCandidate(
            matcher: SyscallMatcher,
            isWriteIntent: Boolean,
            fdMeta: ObservedFdMetadata?,
            path: String?,
        ): Boolean =
            when {
                !isWriteIntent -> false
                matcher is WriteOnlySyscallMatcher && matcher.targetPort != null -> fdMeta?.peer?.port == matcher.targetPort
                matcher is WriteOnlySyscallMatcher ->
                    fdMeta != null && fdMeta.kind != FdKind.EVENT_LOOP_SELECTOR && fdMeta.kind != FdKind.OTHER
                matcher is PathOpenSyscallMatcher -> path != null || fdMeta?.path != null
                else -> fdMeta != null && fdMeta.kind in SOCKET_FD_KINDS
            }

        private fun startWatchdog(
            timeoutMs: Long,
            done: CountDownLatch,
            coordinator: SyscallBarrierCoordinator,
        ): Thread =
            Thread
                .ofPlatform()
                .daemon(true)
                .inheritInheritableThreadLocals(false)
                .name("mazewall-barrier-watchdog")
                .start {
                    try {
                        if (!done.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                            coordinator.onTimeout()
                        }
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                }

        private fun joinQuietly(
            thread: Thread,
            timeoutMs: Long,
        ) {
            try {
                thread.join(timeoutMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }

        private const val MIN_HOLD_MS = 100L
        private const val MAX_HOLD_MS = 60_000L
        private const val WATCHDOG_JOIN_MS = 1_000L
        private const val NANOS_PER_MILLI = 1_000_000L
    }
}
