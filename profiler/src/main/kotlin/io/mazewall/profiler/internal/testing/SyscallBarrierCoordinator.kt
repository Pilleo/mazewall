@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.BarrierArrival
import io.mazewall.profiler.api.BarrierReleaseOrder
import io.mazewall.profiler.api.BarrierTimeoutDiagnostics
import io.mazewall.profiler.api.BarrierTimeoutException
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.PathOpenSyscallMatcher
import io.mazewall.profiler.api.StackAwareSyscallMatcher
import io.mazewall.profiler.api.SyscallBarrier
import io.mazewall.profiler.api.SyscallMatchContext
import io.mazewall.profiler.api.SyscallMatcher
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.api.WriteOnlySyscallMatcher
import java.nio.charset.StandardCharsets
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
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
 * Arrivals are counted only after `ProfilerDaemon` confirms post-read `SECCOMP_IOCTL_NOTIF_ID_VALID`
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
                ),
        )

    private data class BarrierTelemetry(
        val tlsObserved: Boolean = false,
        val arrivals: List<BarrierArrival> = emptyList(),
        val staleDrops: Int = 0,
        val nonMatchingTargetWrites: Int = 0,
        val lastNearMissPreview: String? = null,
        val lastNearMissOrigin: String? = null,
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
                ObservedTestSyscall.WRITE,
                ObservedTestSyscall.WRITEV,
                ObservedTestSyscall.SENDTO,
                ObservedTestSyscall.SENDMSG,
                ObservedTestSyscall.PWRITE64,
                ObservedTestSyscall.PWRITEV,
                ObservedTestSyscall.PWRITEV2,
            )

        private val PATH_SYSCALLS =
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

        private val FD_ARG_SYSCALLS =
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
                ObservedTestSyscall.PREAD64,
                ObservedTestSyscall.PWRITE64,
                ObservedTestSyscall.PREADV,
                ObservedTestSyscall.PWRITEV,
                ObservedTestSyscall.PREADV2,
                ObservedTestSyscall.PWRITEV2,
                ObservedTestSyscall.FSYNC,
                ObservedTestSyscall.FDATASYNC,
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
            syscall: ObservedTestSyscall,
        ): Boolean =
            when (matcher) {
                is WriteOnlySyscallMatcher -> syscall in WRITE_LIKE_SYSCALLS
                is PathOpenSyscallMatcher -> syscall in WRITE_LIKE_SYSCALLS || syscall in PATH_SYSCALLS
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
                    coordinator.onCommit(notifId, valid)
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
            private val trappedSyscall: ObservedTestSyscall,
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
            if (!shouldInspectSyscall(barrier.matcher, ctx.syscall)) return NotifDecision.Continue
            val isWritePayload = ctx.syscall in WRITE_LIKE_SYSCALLS
            val isWriteIntent = isWritePayload || hasOpenWriteIntent(ctx)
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

    internal class RuntimeBarrierReleaseSink(
        private val releaseFn: (LongArray) -> Unit = TestProfilerRuntime::releaseNotifs,
    ) : BarrierReleaseSink {
        private val stateLock = Any()
        private val staggerSignal = CompletableFuture<Pair<Long, LongArray>>()
        private var staggerThread: Thread? = null
        private var pendingIds: LongArray = LongArray(0)
        private var cancelled: Boolean = false

        override fun release(notifIds: LongArray) = releaseFn(notifIds)

        fun prestartStaggerWorker() {
            val thread = newStaggerThread { runPrestartedWorker() }
            val shouldStart =
                synchronized(stateLock) {
                    (!cancelled && staggerThread == null).also { if (it) staggerThread = thread }
                }
            if (shouldStart) thread.start()
        }

        override fun scheduleStaggered(
            delayMillis: Long,
            notifIds: LongArray,
        ) {
            if (notifIds.isEmpty()) return
            releaseFn(longArrayOf(notifIds[0]))
            if (notifIds.size == 1) return
            val rest = notifIds.copyOfRange(1, notifIds.size)
            var immediateRelease: LongArray? = null
            var threadToStart: Thread? = null
            var signalPrestarted = false
            synchronized(stateLock) {
                if (cancelled) {
                    immediateRelease = rest
                } else {
                    pendingIds = rest
                    val existing = staggerThread
                    if (existing != null) {
                        signalPrestarted = true
                    } else {
                        val thread = newStaggerThread { runStaggeredRelease(delayMillis, rest) }
                        staggerThread = thread
                        threadToStart = thread
                    }
                }
            }
            immediateRelease?.let(releaseFn)
            if (signalPrestarted) staggerSignal.complete(delayMillis to rest) else threadToStart?.start()
        }

        private fun newStaggerThread(task: Runnable): Thread =
            Thread
                .ofPlatform()
                .daemon(true)
                .inheritInheritableThreadLocals(false)
                .name("mazewall-barrier-stagger")
                .unstarted(task)

        private fun runPrestartedWorker() {
            val batch =
                try {
                    staggerSignal.get()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    null
                } catch (_: CancellationException) {
                    null
                } catch (_: ExecutionException) {
                    null
                } ?: return
            runStaggeredRelease(batch.first, batch.second)
        }

        private fun runStaggeredRelease(
            delayMillis: Long,
            rest: LongArray,
        ) {
            for (idx in rest.indices) {
                val isCancelled = synchronized(stateLock) { cancelled }
                if (delayMillis > 0L && !isCancelled) {
                    try {
                        Thread.sleep(delayMillis)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        val remaining = synchronized(stateLock) { takePendingLocked(rest, idx) }
                        if (remaining.isNotEmpty()) releaseFn(remaining)
                        return
                    }
                }
                val toRelease = synchronized(stateLock) { takeNextLocked(rest, idx) }
                if (toRelease.isNotEmpty()) releaseFn(toRelease)
            }
            synchronized(stateLock) { pendingIds = LongArray(0) }
        }

        private fun takeNextLocked(
            rest: LongArray,
            idx: Int,
        ): LongArray {
            if (pendingIds.isEmpty()) return LongArray(0)
            pendingIds = if (idx + 1 < rest.size) rest.copyOfRange(idx + 1, rest.size) else LongArray(0)
            return longArrayOf(rest[idx])
        }

        private fun takePendingLocked(
            rest: LongArray,
            idx: Int,
        ): LongArray {
            if (pendingIds.isEmpty()) return LongArray(0)
            pendingIds = LongArray(0)
            return rest.copyOfRange(idx, rest.size)
        }

        fun awaitAndDrain() {
            val threadToJoin: Thread? =
                synchronized(stateLock) {
                    cancelled = true
                    val existing = staggerThread
                    staggerThread = null
                    existing?.interrupt()
                    existing
                }
            staggerSignal.cancel(false)
            if (threadToJoin != null) joinQuietly(threadToJoin, WATCHDOG_JOIN_MS)
            val leftover =
                synchronized(stateLock) {
                    val remaining = pendingIds
                    pendingIds = LongArray(0)
                    remaining
                }
            if (leftover.isNotEmpty()) releaseFn(leftover)
        }
    }
}
