@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.FaultInjectionArrival
import dev.mazewall.kernelhound.api.FaultInjectionResult
import dev.mazewall.kernelhound.api.FaultNotTriggeredException
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import java.nio.charset.StandardCharsets

// @ref: docs/architecture/proposal-testing-profiler.md

internal class PendingFaultCandidate(
    val tid: Int,
    val threadName: String,
    val isVirtualThread: Boolean,
    val syscallName: String,
    val target: String?,
    val matchedFrame: String?,
)

internal class UnanimousPoolMatch(
    val matchedFrame: String?,
    val threadLabel: String,
)

/**
 * Coordinates atomic injection budgets, TOCTOU rollbacks, and pure-ASCII miss diagnostics
 * for negative-`errno` syscall fault injection (`KernelHound.withFault`).
 */
internal class SyscallFaultCoordinator(
    private val fault: SyscallFault,
    private val clockNanos: () -> Long = System::nanoTime,
    private val scopeId: Long = 0L,
    private val onFaultDelivered: (Long, FaultInjectionArrival) -> Unit = ResilienceSuiteRecorder.activeSink,
) {
    internal constructor(
        fault: SyscallFault,
        scopeId: Long,
        resilienceRecorder: ResilienceSuiteRecorder,
    ) : this(
        fault = fault,
        scopeId = scopeId,
        onFaultDelivered = resilienceRecorder::recordFaultDelivered,
    )

    private val lock = Any()
    private val startNanos: Long = clockNanos()
    private val stagedPending = HashMap<Long, PendingFaultCandidate>()
    private val injectedArrivals = ArrayList<FaultInjectionArrival>()
    private var phase: FaultCoordinatorPhase = FaultCoordinatorPhase.Active
    private var telemetry: FaultTelemetry = FaultTelemetry()

    fun recordCandidateSyscall() {
        synchronized(lock) {
            if (phase is FaultCoordinatorPhase.Closed) return
            telemetry = telemetry.copy(observedCandidateSyscalls = telemetry.observedCandidateSyscalls + 1)
        }
    }

    fun recordIoUringSubmission() {
        synchronized(lock) {
            if (phase is FaultCoordinatorPhase.Closed) return
            telemetry = telemetry.copy(ioUringSubmissionsObserved = telemetry.ioUringSubmissionsObserved + 1)
        }
    }

    fun recordNearMiss(
        preview: String?,
        origin: String?,
    ) {
        synchronized(lock) {
            if (phase is FaultCoordinatorPhase.Closed) return
            telemetry =
                telemetry.copy(
                    nonMatchingNearMisses = telemetry.nonMatchingNearMisses + 1,
                    lastNearMissPreview = preview ?: telemetry.lastNearMissPreview,
                    lastNearMissOrigin = origin ?: telemetry.lastNearMissOrigin,
                )
        }
    }

    fun tryReserveInjection(
        notifId: Long,
        candidate: PendingFaultCandidate,
    ): Boolean =
        synchronized(lock) {
            when (
                SyscallFaultMachine.evaluateReservation(
                    phase = phase,
                    skippedOccurrences = telemetry.skippedOccurrences,
                    skipTarget = fault.skipOccurrences,
                    committedCount = injectedArrivals.size,
                    stagedCount = stagedPending.size,
                    maxInjections = fault.maxInjections,
                )
            ) {
                FaultReservationDecision.SkipOccurrence -> {
                    telemetry = telemetry.copy(skippedOccurrences = telemetry.skippedOccurrences + 1)
                    false
                }
                FaultReservationDecision.ExhaustedOrClosed -> false
                FaultReservationDecision.Reserve -> {
                    stagedPending[notifId] = candidate
                    true
                }
            }
        }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean,
    ) {
        val delivered =
            synchronized(lock) {
                val candidate = stagedPending.remove(notifId) ?: return
                if (valid && abortedByFault) {
                    val arrival =
                        FaultInjectionArrival(
                            injectionIndex = injectedArrivals.size + 1,
                            elapsedMillis = ((clockNanos() - startNanos).coerceAtLeast(0L)) / NANOS_PER_MILLI,
                            tid = candidate.tid,
                            threadName = candidate.threadName,
                            isVirtualThread = candidate.isVirtualThread,
                            syscallName = candidate.syscallName,
                            errno = fault.errno,
                            target = candidate.target,
                            matchedFrame = candidate.matchedFrame,
                        )
                    injectedArrivals += arrival
                    arrival
                } else {
                    if (!valid) {
                        telemetry = telemetry.copy(staleDrops = telemetry.staleDrops + 1)
                    }
                    null
                }
            }
        if (delivered != null) {
            onFaultDelivered(scopeId, delivered)
        }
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
            val _ = stagedPending.remove(notifId)
            telemetry =
                telemetry.copy(
                    inspectionExpiredCount = telemetry.inspectionExpiredCount + 1,
                    firstExpiredSample = telemetry.firstExpiredSample ?: sample,
                )
        }
    }

    fun <T> resultOrThrow(value: T): FaultInjectionResult<T> {
        val (arrivals, snapshot) =
            synchronized(lock) {
                phase = SyscallFaultMachine.close(phase)
                injectedArrivals.toList() to telemetry
            }
        if (snapshot.inspectionExpiredCount > 0) {
            throw buildInspectionTimeoutAssertion("withFault", snapshot.inspectionExpiredCount, snapshot.firstExpiredSample)
        }
        if (fault.requireMatched && arrivals.isEmpty()) {
            throw FaultNotTriggeredException(
                skippedOccurrences = snapshot.skippedOccurrences,
                staleDrops = snapshot.staleDrops,
                message = formatNotTriggeredMessage(snapshot),
            )
        }
        return FaultInjectionResult(
            value = value,
            injected = arrivals,
            skippedOccurrences = snapshot.skippedOccurrences,
            staleDrops = snapshot.staleDrops,
        )
    }

    private fun formatNotTriggeredMessage(snapshot: FaultTelemetry): String =
        buildString {
            append("FaultNotTriggeredException: fault ")
            append(fault.errno.displayName)
            append(" (errno=")
            append(fault.errno.code)
            append(") was never injected before the scoped block returned.\n")
            append("Matcher: ").append(ViolationDiagnostics.sanitizeAsciiText(ViolationDiagnostics.describeBarrierMatcher(fault.matcher))).append('\n')
            append("Budget: skipOccurrences=").append(fault.skipOccurrences)
            append(", maxInjections=").append(fault.maxInjections).append('\n')
            append("Observed: candidates=").append(snapshot.observedCandidateSyscalls)
            append(", skipped=").append(snapshot.skippedOccurrences)
            append(", staleDrops=").append(snapshot.staleDrops)
            append(", nearMisses=").append(snapshot.nonMatchingNearMisses).append('\n')
            snapshot.lastNearMissPreview?.let { append("Last near miss: ").append(ViolationDiagnostics.sanitizeAsciiText(it)).append('\n') }
            snapshot.lastNearMissOrigin?.let { append("Last origin: ").append(ViolationDiagnostics.sanitizeAsciiText(it)).append('\n') }
            append(diagnoseNotTriggered(snapshot))
        }.trimEnd()

    private fun diagnoseNotTriggered(snapshot: FaultTelemetry): String =
        when {
            snapshot.ioUringSubmissionsObserved > 0 ->
                "Diagnosis: Observed ${snapshot.ioUringSubmissionsObserved} io_uring submission syscall(s); " +
                    "seccomp_unotify cannot fault io_uring SQE/CQE ring entries. Switch transport to epoll/NIO."
            snapshot.staleDrops > 0 ->
                "Diagnosis: ${snapshot.staleDrops} matched candidate(s) became stale (CommitStale) or failed reply before kernel delivery."
            snapshot.skippedOccurrences > 0 ->
                "Diagnosis: Skipped ${snapshot.skippedOccurrences} matched occurrence(s) (skipOccurrences=${fault.skipOccurrences}) " +
                    "before block returned; ensure the scoped block invokes the target syscall more than skipOccurrences times."
            snapshot.observedCandidateSyscalls == 0 ->
                "Diagnosis: Observed 0 candidate syscalls in scope " +
                    "(check onlyWithinScopeTasks=${fault.onlyWithinScopeTasks}, KernelHound.wrap(...), and whether work reached the kernel)."
            else -> {
                val base =
                    "Diagnosis: No candidate syscall satisfied the matcher predicate " +
                        "(ignoreJvmAndClasspathReads=${fault.ignoreJvmAndClasspathReads}); inspect near-miss details above."
                val dotlessPrefix =
                    if (snapshot.nonMatchingNearMisses > 0) {
                        stackClassPrefixOrNull(fault.matcher)?.takeIf { '.' !in it }
                    } else {
                        null
                    }
                if (dotlessPrefix != null) {
                    "$base\n${ViolationDiagnostics.formatDotlessPrefixHint(dotlessPrefix)}"
                } else {
                    base
                }
            }
        }

    private data class FaultTelemetry(
        val skippedOccurrences: Int = 0,
        val staleDrops: Int = 0,
        val observedCandidateSyscalls: Int = 0,
        val nonMatchingNearMisses: Int = 0,
        val lastNearMissPreview: String? = null,
        val lastNearMissOrigin: String? = null,
        val ioUringSubmissionsObserved: Int = 0,
        val inspectionExpiredCount: Int = 0,
        val firstExpiredSample: String? = null,
    )

    internal companion object {
        private const val NANOS_PER_MILLI = 1_000_000L

        private val FD_ARG_SYSCALLS: Set<Syscall> =
            ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS + ZeroCopySyscallInspector.FD_DISK_SYSCALLS

        private val OPEN_LIKE_SYSCALLS: Set<Syscall> =
            setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2, Syscall.CREAT, Syscall.SOCKET, Syscall.CONNECT)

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

        internal fun ruleMaskFor(matcher: SyscallMatcher): Int =
            when (matcher) {
                is SyscallMatcher.Targeted ->
                    when (matcher.target) {
                        is SyscallTarget.SocketRead,
                        is SyscallTarget.FileRead,
                        -> TestProfilerRuntime.RULE_BARRIER_READ
                        is SyscallTarget.SocketWrite,
                        is SyscallTarget.AnyWrite,
                        is SyscallTarget.FileWrite,
                        is SyscallTarget.Open,
                        is SyscallTarget.Connect,
                        is SyscallTarget.Fsync,
                        is SyscallTarget.Rename,
                        -> TestProfilerRuntime.RULE_IO_BOUNDARY
                        SyscallTarget.AnyTrapped ->
                            TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING
                    }
                is SyscallMatcher.Custom -> TestProfilerRuntime.RULE_IO_BOUNDARY or TestProfilerRuntime.RULE_NON_BLOCKING
            }

        fun <T> execute(
            fault: SyscallFault,
            block: () -> T,
        ): FaultInjectionResult<T> =
            ActiveTaskRegistry.runInScope { scopeId ->
                val coordinator = SyscallFaultCoordinator(fault, scopeId = scopeId)
                val handler = createHandler(fault, coordinator, scopeId, FdClassifierConfig())
                val value =
                    TestProfilerRuntime.withActiveHandler(
                        ruleMask = ruleMaskFor(fault.matcher),
                        forwardFutex = false,
                        resetFutexCounts = false,
                        handler = handler,
                        block = block,
                    )
                coordinator.resultOrThrow(value)
            }

        internal fun createHandler(
            fault: SyscallFault,
            coordinator: SyscallFaultCoordinator,
            scopeId: Long,
            config: FdClassifierConfig,
        ): InspectedNotifHandler =
            object : InspectedNotifHandler {
                override fun handle(ctx: InspectedNotifContext): NotifDecision = inspectAndDecide(ctx, fault, coordinator, scopeId, config)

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
                    coordinator.onCommit(notifId, valid, abortedByFault)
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

        internal fun shouldInspectSyscall(
            matcher: SyscallMatcher,
            syscall: Syscall,
        ): Boolean =
            when (matcher) {
                is SyscallMatcher.Targeted ->
                    when (matcher.target) {
                        is SyscallTarget.SocketWrite,
                        is SyscallTarget.AnyWrite,
                        -> TestSyscallCatalog.isWriteLike(syscall)
                        is SyscallTarget.SocketRead,
                        is SyscallTarget.FileRead,
                        -> TestSyscallCatalog.isReadLike(syscall)
                        is SyscallTarget.FileWrite,
                        is SyscallTarget.Open,
                        is SyscallTarget.Connect,
                        is SyscallTarget.Fsync,
                        is SyscallTarget.Rename,
                        ->
                            TestSyscallCatalog.isWriteLike(syscall) ||
                                syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS ||
                                syscall in ZeroCopySyscallInspector.DISK_WRITE_SYSCALLS ||
                                syscall in OPEN_LIKE_SYSCALLS
                        SyscallTarget.AnyTrapped -> true
                    }
                is SyscallMatcher.Custom -> true
            }

        internal fun isIgnoredJvmOrClasspathRead(
            isWriteIntent: Boolean,
            fdMeta: ObservedFdMetadata?,
            path: String?,
            mmapFlags: Int = 0,
            mmapProt: Int = 0,
            isMmap: Boolean = false,
        ): Boolean {
            if (isWriteIntent || (isMmap && BlindSpotRules.isSharedWriteMmap(mmapFlags, mmapProt))) return false
            val candidatePath = path ?: fdMeta?.path
            if (candidatePath != null && hasParentTraversal(candidatePath)) return false
            val fdKind = fdMeta?.kind ?: candidatePath?.let(FdDescriptorTable::classifyFilePath)
            val runtimeExempt = candidatePath != null && isSafeExemptRuntimeRead(candidatePath, mmapFlags, mmapProt, isMmap)
            return fdKind == FdKind.REGULAR_FILE_CLASSPATH || runtimeExempt
        }

        private fun isSafeExemptRuntimeRead(
            path: String,
            mmapFlags: Int,
            mmapProt: Int,
            isMmap: Boolean,
        ): Boolean {
            val exempt =
                if (isMmap) {
                    BlindSpotRules.isExemptMmap(path, flags = mmapFlags, prot = mmapProt)
                } else {
                    BlindSpotRules.isExemptMmap(path, flags = 0, prot = 0)
                }
            if (!exempt) return false
            val base = path.substringAfterLast('/')
            return if (".so." in path && !path.endsWith(".so")) {
                isVersionedSharedLibraryBasename(base)
            } else {
                true
            }
        }

        private fun isVersionedSharedLibraryBasename(base: String): Boolean {
            if (".so." !in base) return false
            val suffix = base.substringAfter(".so.")
            return suffix.isNotEmpty() && !suffix.endsWith('.') && suffix.all { it.isDigit() || it == '.' }
        }

        private fun hasParentTraversal(path: String): Boolean = path == ".." || path.startsWith("../") || path.endsWith("/..") || "/../" in path

        internal fun inspectAndDecide(
            ctx: InspectedNotifContext,
            fault: SyscallFault,
            coordinator: SyscallFaultCoordinator,
            scopeId: Long,
            config: FdClassifierConfig,
        ): NotifDecision {
            val resolveUnregistered = !fault.onlyWithinScopeTasks
            val initialCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = ctx.tid,
                    captureStack = false,
                    resolveUnregisteredPlatform = resolveUnregistered,
                    trappedSyscall = ctx.syscall,
                )
            val excludedByGuardOrScope =
                InternalSnapshotGuard.isActive(initialCorr.logicalThreadId, ctx.tid) ||
                    (
                        fault.onlyWithinScopeTasks &&
                            (!initialCorr.isTaskActive || !ActiveTaskRegistry.isWithinScope(initialCorr.scopeId, scopeId))
                    )
            return if (excludedByGuardOrScope) {
                NotifDecision.ContinueUnstaged
            } else {
                inspectScopedSyscall(ctx, fault, coordinator, config, initialCorr, resolveUnregistered)
            }
        }

        private fun inspectScopedSyscall(
            ctx: InspectedNotifContext,
            fault: SyscallFault,
            coordinator: SyscallFaultCoordinator,
            config: FdClassifierConfig,
            initialCorr: TaskCorrelation,
            resolveUnregistered: Boolean,
        ): NotifDecision {
            if (BlindSpotRules.isIoUringSubmission(ctx.syscall, ctx.args)) {
                coordinator.recordIoUringSubmission()
            }
            if (!shouldInspectSyscall(fault.matcher, ctx.syscall)) return NotifDecision.ContinueUnstaged
            coordinator.recordCandidateSyscall()
            val (path, secondaryPath, pathWriteIntent) = ZeroCopySyscallInspector.readPathOperandsIfNeeded(ctx)
            val isMmap = ctx.syscall == Syscall.MMAP
            val mmapFlags = if (isMmap) BlindSpotRules.mmapFlags(ctx.args) else 0
            val mmapProt = if (isMmap) BlindSpotRules.mmapProt(ctx.args) else 0
            val isWritePayload = TestSyscallCatalog.isWriteLike(ctx.syscall)
            val isWriteIntent =
                isWritePayload ||
                    pathWriteIntent ||
                    ctx.syscall in ZeroCopySyscallInspector.DISK_WRITE_SYSCALLS ||
                    (isMmap && BlindSpotRules.isSharedWriteMmap(mmapFlags, mmapProt))
            val zeroCopyFds = ZeroCopySyscallInspector.inspectZeroCopyIfApplicable(ctx, config)
            // For zero-copy dual-FD writes, inspect outFdMeta directly so an unresolved destination never falls back to inFdMeta.
            val fdMeta = if (zeroCopyFds != null) zeroCopyFds.outFdMeta else inspectFdMetadata(ctx, config)
            val effectivePath = path ?: secondaryPath
            if (
                fault.ignoreJvmAndClasspathReads &&
                isIgnoredJvmOrClasspathRead(isWriteIntent, fdMeta, effectivePath, mmapFlags, mmapProt, isMmap)
            ) {
                return NotifDecision.ContinueUnstaged
            }
            return decideWithStackCache(
                ctx,
                fault,
                coordinator,
                initialCorr,
                fdMeta,
                effectivePath,
                isWritePayload,
                isWriteIntent,
                resolveUnregistered,
            )
        }

        private fun decideWithStackCache(
            ctx: InspectedNotifContext,
            fault: SyscallFault,
            coordinator: SyscallFaultCoordinator,
            initialCorr: TaskCorrelation,
            fdMeta: ObservedFdMetadata?,
            effectivePath: String?,
            isWritePayload: Boolean,
            isWriteIntent: Boolean,
            resolveUnregistered: Boolean,
        ): NotifDecision {
            var cachedStackCorr: TaskCorrelation? = null
            val resolveWithStack: () -> TaskCorrelation = {
                cachedStackCorr
                    ?: ActiveTaskRegistry
                        .resolveAtFreeze(
                            tid = ctx.tid,
                            osThreadNameOverride = initialCorr.osThreadName,
                            captureStack = true,
                            resolveUnregisteredPlatform = resolveUnregistered,
                            trappedSyscall = ctx.syscall,
                        ).also { cachedStackCorr = it }
            }
            val payload = readPayloadIfWrite(ctx, isWritePayload)
            val matchCtx =
                SyscallMatchContext(
                    syscallName = ctx.syscall.linuxName,
                    isWriteLike = isWriteIntent,
                    fdMetadata = fdMeta,
                    pathOperand = effectivePath,
                    payloadPreview = payload?.previewBytes?.let { String(it, StandardCharsets.ISO_8859_1) }.orEmpty(),
                    looksLikeTlsAppData = payload?.looksLikeTlsAppData == true,
                    stackProvider = { resolveWithStack().stackTrace },
                )
            return evaluateMatch(ctx, fault, coordinator, initialCorr, fdMeta, effectivePath, payload, matchCtx, { cachedStackCorr }) {
                cachedStackCorr ?: initialCorr
            }
        }

        internal fun tryMatchAmbiguousPool(
            matcher: SyscallMatcher,
            baseCtx: SyscallMatchContext,
            corr: TaskCorrelation,
        ): UnanimousPoolMatch? {
            val candidates = corr.ambiguousPoolCandidates
            if (corr.stackTrace.isNotEmpty() || candidates.isEmpty()) return null
            for (cand in candidates) {
                val candCtx =
                    SyscallMatchContext(
                        syscallName = baseCtx.syscallName,
                        isWriteLike = baseCtx.isWriteLike,
                        fdMetadata = baseCtx.fdMetadata,
                        pathOperand = baseCtx.pathOperand,
                        payloadPreview = baseCtx.payloadPreview,
                        looksLikeTlsAppData = baseCtx.looksLikeTlsAppData,
                        stackProvider = { cand.stackTrace },
                    )
                if (!matcher.matches(candCtx)) return null
            }
            val matchedFrame =
                if (isStackAware(matcher)) {
                    candidates.firstNotNullOfOrNull { cand ->
                        matchingFrame(matcher, cand.stackTrace)?.let(StackTraceFormatter::formatFrame)
                    }
                } else {
                    null
                }
            val baseName = corr.osThreadName ?: corr.threadName
            return UnanimousPoolMatch(
                matchedFrame = matchedFrame,
                threadLabel = "$baseName* (pool=${candidates.size})",
            )
        }

        internal fun evaluateMatchForTest(
            ctx: InspectedNotifContext,
            fault: SyscallFault,
            coordinator: SyscallFaultCoordinator,
            initialCorr: TaskCorrelation,
            fdMeta: ObservedFdMetadata?,
            path: String?,
            payload: PayloadSample?,
            matchCtx: SyscallMatchContext,
            cachedCorrelationOrNull: () -> TaskCorrelation?,
            matchedCorrelation: () -> TaskCorrelation,
        ): NotifDecision =
            evaluateMatch(
                ctx,
                fault,
                coordinator,
                initialCorr,
                fdMeta,
                path,
                payload,
                matchCtx,
                cachedCorrelationOrNull,
                matchedCorrelation,
            )

        private fun evaluateMatch(
            ctx: InspectedNotifContext,
            fault: SyscallFault,
            coordinator: SyscallFaultCoordinator,
            initialCorr: TaskCorrelation,
            fdMeta: ObservedFdMetadata?,
            path: String?,
            payload: PayloadSample?,
            matchCtx: SyscallMatchContext,
            cachedCorrelationOrNull: () -> TaskCorrelation?,
            matchedCorrelation: () -> TaskCorrelation,
        ): NotifDecision {
            val matcher = fault.matcher
            val directMatch = matcher.matches(matchCtx)
            // Short-circuit safety: only inspect ambiguous pool when matcher actually requested stack capture.
            val cachedCorr = cachedCorrelationOrNull()
            val poolMatch =
                if (!directMatch && cachedCorr != null) {
                    tryMatchAmbiguousPool(matcher, matchCtx, cachedCorr)
                } else {
                    null
                }
            if (!directMatch && poolMatch == null) {
                recordEvaluateNearMiss(matcher, coordinator, fdMeta, path, payload, cachedCorr)
                return NotifDecision.ContinueUnstaged
            }
            val matchedFrame =
                when {
                    poolMatch != null -> poolMatch.matchedFrame
                    isStackAware(matcher) ->
                        matchingFrame(matcher, matchCtx.stackTrace)?.let(StackTraceFormatter::formatFrame)
                    else -> null
                }
            val matchedCorr = if (isStackAware(matcher)) matchedCorrelation() else initialCorr
            val candidate =
                PendingFaultCandidate(
                    tid = ctx.tid,
                    threadName = poolMatch?.threadLabel ?: matchedCorr.threadName,
                    isVirtualThread = matchedCorr.isVirtual,
                    syscallName = ctx.syscall.linuxName,
                    target = ViolationDiagnostics.formatFdTarget(fdMeta, path),
                    matchedFrame = matchedFrame,
                )
            return if (coordinator.tryReserveInjection(ctx.notifId, candidate)) {
                NotifDecision.FailWithErrno(fault.errno.code)
            } else {
                NotifDecision.ContinueUnstaged
            }
        }

        private fun recordEvaluateNearMiss(
            matcher: SyscallMatcher,
            coordinator: SyscallFaultCoordinator,
            fdMeta: ObservedFdMetadata?,
            path: String?,
            payload: PayloadSample?,
            cachedCorr: TaskCorrelation?,
        ) {
            val preview =
                payload?.previewBytes?.takeIf { it.isNotEmpty() }?.let(ViolationDiagnostics::formatNearMissPreview)
                    ?: path?.let { "path=$it" }
                    ?: fdMeta?.let { ViolationDiagnostics.formatFdTarget(it, null) }
            val origin =
                if (isStackAware(matcher)) {
                    cachedCorr?.stackTrace?.let(StackTraceFormatter::firstUserFrame)?.let(StackTraceFormatter::formatFrame)
                } else {
                    null
                }
            coordinator.recordNearMiss(preview, origin)
        }

        private fun inspectFdMetadata(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
        ): ObservedFdMetadata? {
            if (ctx.syscall != Syscall.MMAP && ctx.syscall !in FD_ARG_SYSCALLS) return null
            val fd = BlindSpotRules.fdArgFor(ctx.syscall, ctx.args)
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
    }
}
