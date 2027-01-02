@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.BarrierArrival
import dev.mazewall.kernelhound.api.BarrierControl
import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.BarrierTimeoutDiagnostics
import dev.mazewall.kernelhound.api.BarrierTimeoutException
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Static `seccomp_unotify` inspection, near-miss recording, execution runner, and watchdog thread
 * helpers extracted from [SyscallBarrierCoordinator] so both files remain well under size limits.
 */
internal object SyscallBarrierInspection {
    private val PATH_SYSCALLS =
        ZeroCopySyscallInspector.PATH_DISK_SYSCALLS -
            setOf(
                Syscall.CHMOD,
                Syscall.FCHMODAT,
                Syscall.FCHMODAT2,
                Syscall.CHOWN,
                Syscall.LCHOWN,
                Syscall.FCHOWNAT,
                Syscall.LINK,
                Syscall.LINKAT,
                Syscall.SYMLINK,
                Syscall.SYMLINKAT,
            )

    private val OPEN_AND_SYNC_SYSCALLS =
        setOf(Syscall.SOCKET, Syscall.CONNECT, Syscall.FSYNC, Syscall.FDATASYNC)

    private val FD_ARG_SYSCALLS =
        (ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS + ZeroCopySyscallInspector.FD_DISK_SYSCALLS) -
            setOf(Syscall.FCHMOD, Syscall.FCHOWN, Syscall.GETDENTS64)

    private val SOCKET_FD_KINDS =
        setOf(FdKind.DB_SOCKET, FdKind.DNS_SOCKET, FdKind.EXTERNAL_NETWORK_SOCKET)

    private fun isWriteLikeBarrier(syscall: Syscall): Boolean = TestSyscallCatalog.isWriteLike(syscall) && syscall != Syscall.FCHMOD && syscall != Syscall.FCHOWN

    internal const val MIN_HOLD_MS = 100L
    private const val MAX_HOLD_MS = 60_000L
    internal const val WATCHDOG_JOIN_MS = 1_000L
    private const val NANOS_PER_SECOND = 1_000_000_000L

    internal fun computeTimeoutConfig(timeout: Duration): Pair<Int, Long> {
        val watchdogTimeoutMs = timeout.toMillis().coerceIn(1L, MAX_HOLD_MS)
        val holdTimeoutMs = watchdogTimeoutMs.coerceIn(MIN_HOLD_MS, MAX_HOLD_MS).toInt()
        return holdTimeoutMs to watchdogTimeoutMs
    }

    internal fun durationToSaturatingNanos(timeout: Duration): Long {
        val maxSeconds = Long.MAX_VALUE / NANOS_PER_SECOND
        return if (timeout.seconds >= maxSeconds) {
            Long.MAX_VALUE
        } else {
            (timeout.seconds * NANOS_PER_SECOND + timeout.nano).coerceAtLeast(1L)
        }
    }

    internal fun concatIds(
        first: LongArray,
        second: LongArray,
    ): LongArray =
        when {
            first.isEmpty() -> second
            second.isEmpty() -> first
            else -> first + second
        }

    internal fun ruleMaskFor(matcher: SyscallMatcher): Int =
        when (matcher) {
            is SyscallMatcher.Targeted ->
                when (matcher.target) {
                    is SyscallTarget.SocketWrite,
                    is SyscallTarget.AnyWrite,
                    -> TestProfilerRuntime.RULE_BARRIER
                    is SyscallTarget.SocketRead,
                    is SyscallTarget.FileRead,
                    -> TestProfilerRuntime.RULE_BARRIER_READ
                    is SyscallTarget.FileWrite,
                    is SyscallTarget.Open,
                    is SyscallTarget.Connect,
                    is SyscallTarget.Fsync,
                    is SyscallTarget.Rename,
                    -> TestProfilerRuntime.RULE_BARRIER or TestProfilerRuntime.RULE_BARRIER_OPEN
                    SyscallTarget.AnyTrapped ->
                        TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING
                }
            is SyscallMatcher.Custom -> TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING
        }

    internal fun shouldInspectSyscall(
        matcher: SyscallMatcher,
        syscall: Syscall,
    ): Boolean =
        when (matcher) {
            is SyscallMatcher.Targeted ->
                when (matcher.target) {
                    is SyscallTarget.SocketWrite,
                    is SyscallTarget.AnyWrite,
                    -> isWriteLikeBarrier(syscall)
                    is SyscallTarget.SocketRead,
                    is SyscallTarget.FileRead,
                    -> TestSyscallCatalog.isReadLike(syscall)
                    is SyscallTarget.FileWrite,
                    is SyscallTarget.Open,
                    is SyscallTarget.Connect,
                    is SyscallTarget.Fsync,
                    is SyscallTarget.Rename,
                    -> isWriteLikeBarrier(syscall) || syscall in PATH_SYSCALLS || syscall in OPEN_AND_SYNC_SYSCALLS
                    SyscallTarget.AnyTrapped -> true
                }
            is SyscallMatcher.Custom -> true
        }

    internal fun isTlsCandidateForMatcher(
        matcher: SyscallMatcher,
        fdMeta: ObservedFdMetadata?,
    ): Boolean {
        if (fdMeta == null || fdMeta.kind !in SOCKET_FD_KINDS) return false
        return when (matcher) {
            is SyscallMatcher.Targeted ->
                when (val target = matcher.target) {
                    is SyscallTarget.SocketWrite -> target.port == null || fdMeta.peer?.port == target.port
                    is SyscallTarget.AnyWrite,
                    SyscallTarget.AnyTrapped,
                    -> true
                    is SyscallTarget.FileWrite,
                    is SyscallTarget.SocketRead,
                    is SyscallTarget.FileRead,
                    is SyscallTarget.Open,
                    is SyscallTarget.Connect,
                    is SyscallTarget.Fsync,
                    is SyscallTarget.Rename,
                    -> false
                }
            is SyscallMatcher.Custom -> true
        }
    }

    private fun stackFilterOf(matcher: SyscallMatcher): StackFrameFilter =
        when (matcher) {
            is SyscallMatcher.Targeted -> matcher.stackFilter
            is SyscallMatcher.Custom -> StackFrameFilter.AnyFrame
        }

    private fun isStackAware(matcher: SyscallMatcher): Boolean = stackFilterOf(matcher) is StackFrameFilter.Matching

    private fun matchingFrame(
        matcher: SyscallMatcher,
        stack: List<StackTraceElement>,
    ): StackTraceElement? =
        when (val filter = stackFilterOf(matcher)) {
            StackFrameFilter.AnyFrame -> null
            is StackFrameFilter.Matching -> filter.findMatchingFrame(stack)
        }

    private fun stackClassPrefixOrNull(matcher: SyscallMatcher): String? =
        when (val filter = stackFilterOf(matcher)) {
            StackFrameFilter.AnyFrame -> null
            is StackFrameFilter.Matching -> filter.classNamePrefix
        }

    internal fun <T> executeWithControl(
        barrier: SyscallBarrier,
        manualRelease: Boolean,
        block: (BarrierControl) -> T,
    ): T {
        val sink = RuntimeBarrierReleaseSink()
        val coordinator = SyscallBarrierCoordinator(barrier, sink, manualRelease = manualRelease)
        val (holdTimeoutMs, watchdogTimeoutMs) = computeTimeoutConfig(barrier.timeout)
        val config = FdClassifierConfig()
        val handler = createHandler(barrier, coordinator, config, holdTimeoutMs)
        val ruleMask = ruleMaskFor(barrier.matcher)
        val prestartStagger = barrier.releaseOrder == BarrierReleaseOrder.FIFO_STAGGERED && barrier.parties > 1
        prewarmBarrierClasses(coordinator)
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
                block = { block(coordinator.control()) },
            )
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-safety] Preserve primary block failure while folding inspection timeout diagnostics.
    @Suppress("TooGenericExceptionCaught")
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
                try {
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
                } catch (t: Throwable) {
                    coordinator.inspectionTimeoutExceptionOrNull()?.let { timeoutErr ->
                        if (timeoutErr !== t) t.addSuppressed(timeoutErr)
                    }
                    throw t
                }
            val failure = coordinator.inspectionTimeoutExceptionOrNull() ?: coordinator.timeoutExceptionOrNull()
            if (failure != null) throw failure
            return value
        } finally {
            coordinator.drainAllRemaining()
            onFinally()
        }
    }

    internal fun buildTimeoutException(
        barrier: SyscallBarrier,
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
                    isStackAwareMatcher = isStackAware(barrier.matcher),
                    observedCandidateSyscalls = snapshot.observedCandidateSyscalls,
                    ioUringSubmissionsObserved = snapshot.ioUringSubmissionsObserved,
                    dotlessStackClassPrefix =
                        stackClassPrefixOrNull(barrier.matcher)?.takeIf { '.' !in it },
                ),
        )

    private fun prewarmBarrierClasses(coordinator: SyscallBarrierCoordinator) {
        coordinator.prewarmPhaseTypes()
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
        val isWritePayload = isWriteLikeBarrier(ctx.syscall)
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
        val directMatch = barrier.matcher.matches(matchCtx)
        // Short-circuit safety: only inspect ambiguous pool when matcher actually requested stack capture.
        val cachedCorr = lazyCorr.cachedOrNull()
        val poolMatch =
            if (!directMatch && cachedCorr != null) {
                SyscallFaultCoordinator.tryMatchAmbiguousPool(barrier.matcher, matchCtx, cachedCorr)
            } else {
                null
            }
        return if (directMatch || poolMatch != null) {
            val corr = lazyCorr.resolve(captureStack = isStackAware(barrier.matcher))
            val arrival = buildPendingArrival(ctx, barrier.matcher, corr, fdMeta, path, payload, matchCtx, poolMatch)
            if (coordinator.onCandidateMatched(ctx.notifId, tlsForTarget, arrival)) {
                NotifDecision.HoldBarrier(holdTimeoutMs)
            } else {
                NotifDecision.Continue
            }
        } else {
            recordNearMissIfApplicable(barrier.matcher, coordinator, isWriteIntent, fdMeta, path, payload, matchCtx, ctx.syscall)
            NotifDecision.Continue
        }
    }

    internal fun recordNearMissIfApplicable(
        matcher: SyscallMatcher,
        coordinator: SyscallBarrierCoordinator,
        isWriteIntent: Boolean,
        fdMeta: ObservedFdMetadata?,
        path: String?,
        payload: PayloadSample?,
        matchCtx: SyscallMatchContext,
        syscall: Syscall,
    ) {
        if (!isNearMissCandidate(matcher, isWriteIntent, fdMeta, path, syscall)) return
        val isReadTarget =
            matcher is SyscallMatcher.Targeted &&
                (matcher.target is SyscallTarget.SocketRead || matcher.target is SyscallTarget.FileRead)
        val preview =
            payload?.previewBytes?.takeIf { it.isNotEmpty() }?.let(ViolationDiagnostics::formatNearMissPreview)
                ?: path?.let { "path=$it" }
                ?: if (syscall == Syscall.CONNECT || isReadTarget) {
                    fdMeta?.let { ViolationDiagnostics.formatFdTarget(it, null) }
                } else {
                    null
                }
        val origin =
            if (isStackAware(matcher)) {
                StackTraceFormatter.firstUserFrame(matchCtx.stackTrace)?.let(StackTraceFormatter::formatFrame)
            } else {
                null
            }
        coordinator.recordNearMiss(preview, origin)
    }

    internal fun isNearMissCandidate(
        matcher: SyscallMatcher,
        isWriteIntent: Boolean,
        fdMeta: ObservedFdMetadata?,
        path: String?,
        syscall: Syscall? = null,
    ): Boolean =
        when (matcher) {
            is SyscallMatcher.Targeted -> isTargetedNearMiss(matcher.target, isWriteIntent, fdMeta, path, syscall)
            is SyscallMatcher.Custom -> isFallbackNearMiss(isWriteIntent, fdMeta, path, syscall)
        }

    private fun isTargetedNearMiss(
        target: SyscallTarget,
        isWriteIntent: Boolean,
        fdMeta: ObservedFdMetadata?,
        path: String?,
        syscall: Syscall?,
    ): Boolean =
        when (target) {
            is SyscallTarget.SocketWrite -> isWriteIntent && isWriteNearMiss(target.port, fdMeta)
            is SyscallTarget.AnyWrite -> isWriteIntent && isWriteNearMiss(null, fdMeta)
            is SyscallTarget.SocketRead -> isTargetPortOrSocket(target.port, fdMeta)
            is SyscallTarget.FileRead -> path != null || fdMeta?.path != null
            is SyscallTarget.Connect -> isConnectNearMiss(fdMeta, path, syscall)
            is SyscallTarget.FileWrite,
            is SyscallTarget.Open,
            is SyscallTarget.Fsync,
            is SyscallTarget.Rename,
            -> isConnectNearMiss(fdMeta, path, syscall) || (isWriteIntent && (path != null || fdMeta?.path != null))
            SyscallTarget.AnyTrapped -> isFallbackNearMiss(isWriteIntent, fdMeta, path, syscall)
        }

    private fun isFallbackNearMiss(
        isWriteIntent: Boolean,
        fdMeta: ObservedFdMetadata?,
        path: String?,
        syscall: Syscall?,
    ): Boolean = isConnectNearMiss(fdMeta, path, syscall) || (isWriteIntent && fdMeta != null && fdMeta.kind in SOCKET_FD_KINDS)

    private fun isTargetPortOrSocket(
        targetPort: Int?,
        fdMeta: ObservedFdMetadata?,
    ): Boolean =
        if (targetPort != null) {
            fdMeta?.peer?.port == targetPort
        } else {
            fdMeta != null && fdMeta.kind in SOCKET_FD_KINDS
        }

    private fun isWriteNearMiss(
        targetPort: Int?,
        fdMeta: ObservedFdMetadata?,
    ): Boolean =
        if (targetPort != null) {
            fdMeta?.peer?.port == targetPort
        } else {
            fdMeta != null && fdMeta.kind != FdKind.EVENT_LOOP_SELECTOR && fdMeta.kind != FdKind.OTHER
        }

    internal fun startWatchdog(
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

    internal fun joinQuietly(
        thread: Thread,
        timeoutMs: Long,
    ) {
        try {
            thread.join(timeoutMs)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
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
        poolMatch: UnanimousPoolMatch? = null,
    ): PendingBarrierArrival {
        val matchedFrame =
            when {
                poolMatch != null -> poolMatch.matchedFrame
                isStackAware(matcher) ->
                    matchingFrame(matcher, matchCtx.stackTrace)?.let(StackTraceFormatter::formatFrame)
                else -> null
            }
        return PendingBarrierArrival(
            tid = ctx.tid,
            threadName = poolMatch?.threadLabel ?: corr.threadName,
            isVirtualThread = corr.isVirtual,
            syscallName = ctx.syscall.linuxName,
            target = ViolationDiagnostics.formatFdTarget(fdMeta, path),
            payloadSnippet = payload?.previewBytes?.let(ViolationDiagnostics::formatArrivalPayloadSnippet),
            matchedFrame = matchedFrame,
        )
    }

    private class LazyTaskCorrelation(
        private val tid: Int,
        private val trappedSyscall: Syscall,
    ) {
        private var cached: TaskCorrelation? = null
        private var capturedStack: Boolean = false

        fun cachedOrNull(): TaskCorrelation? = if (capturedStack) cached else null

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
}

private fun isConnectNearMiss(
    fdMeta: ObservedFdMetadata?,
    path: String?,
    syscall: Syscall?,
): Boolean = syscall == Syscall.CONNECT && (fdMeta?.peer != null || path != null || fdMeta?.path != null)
