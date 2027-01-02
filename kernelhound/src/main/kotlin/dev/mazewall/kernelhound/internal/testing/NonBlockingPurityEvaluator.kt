@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

internal class NonBlockingEventMeta(
    val tid: Int = 0,
    val notifId: Long = 0L,
    val offsetMillis: Double = 0.0,
    val hasPathWriteIntent: Boolean = false,
    val isIoUringSubmission: Boolean = false,
    val mmapFlags: Int = 0,
    val mmapProt: Int = 0,
)

internal class NonBlockingObservation(
    val syscall: Syscall,
    val syscallNumber: Int,
    val fdMeta: ObservedFdMetadata?,
    val pathOperand: String?,
    val pollHasNonZeroTimeout: Boolean,
    val correlation: TaskCorrelation,
    val eventMeta: NonBlockingEventMeta = NonBlockingEventMeta(),
    val secondaryPathOperand: String? = null,
    val zeroCopyFds: ZeroCopyFdMetadata? = null,
) {
    fun withCorrelation(updated: TaskCorrelation): NonBlockingObservation =
        NonBlockingObservation(
            syscall = syscall,
            syscallNumber = syscallNumber,
            fdMeta = fdMeta,
            pathOperand = pathOperand,
            pollHasNonZeroTimeout = pollHasNonZeroTimeout,
            correlation = updated,
            eventMeta = eventMeta,
            secondaryPathOperand = secondaryPathOperand,
            zeroCopyFds = zeroCopyFds,
        )
}

/**
 * Pure decision engine for Feature 3 (`assertNonBlockingThreads`): detects blocking regular-file I/O,
 * non-`O_NONBLOCK` sockets, native sleeps, blocking polls, and optional contended `futex` waits on active workers.
 */
internal class NonBlockingPurityEvaluator(
    private val spec: NonBlockingSpec,
    private val scopeId: Long = ANY_SCOPE_ID,
) {
    private val pendingByNotif = ConcurrentHashMap<Long, MutableList<KernelViolation>>()
    private val violations = CopyOnWriteArrayList<KernelViolation>()
    private val allowedMethodsByClass: Map<String, Set<String>> =
        spec.allowedBlockingCalls
            .groupBy({ it.className }, { it.methodName })
            .mapValues { (_, methods) -> HashSet(methods) }

    fun evaluateSyscall(
        obs: NonBlockingObservation,
        trustMonitoredPrefix: Boolean = false,
    ) {
        if (!trustMonitoredPrefix && !isMonitoredActiveThread(obs.correlation)) return
        val (rule, detail, fdOverride) = classifyViolationWithFd(obs) ?: return
        if (isAllowedByCallSite(rule, obs.correlation.stackTrace)) return
        recordViolation(obs, rule, detail, fdOverride ?: obs.fdMeta)
    }

    internal fun isAllowedByCallSite(
        rule: ViolationRule,
        stackTrace: List<StackTraceElement>,
    ): Boolean =
        rule != ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD &&
            allowedMethodsByClass.isNotEmpty() &&
            stackTrace.any { frame -> allowedMethodsByClass[frame.className]?.contains(frame.methodName) == true }

    internal fun hasPending(notifId: Long): Boolean = notifId > 0L && pendingByNotif.containsKey(notifId)

    internal fun classifyViolation(obs: NonBlockingObservation): Pair<ViolationRule, String>? = classifyViolationWithFd(obs)?.let { (rule, detail, _) -> rule to detail }

    private fun classifyViolationWithFd(obs: NonBlockingObservation): Triple<ViolationRule, String, ObservedFdMetadata?>? =
        classifyBlindSpot(obs)?.let { Triple(it.first, it.second, obs.fdMeta) }
            ?: classifySleepOrFutex(obs)?.let { Triple(it.first, it.second, obs.fdMeta) }
            ?: classifyPoll(obs)?.let { Triple(it.first, it.second, obs.fdMeta) }
            ?: classifyDiskIoWithFd(obs)
            ?: classifySocketIoWithFd(obs)

    private fun classifyBlindSpot(obs: NonBlockingObservation): Pair<ViolationRule, String>? =
        when {
            !spec.allowIoUring && obs.eventMeta.isIoUringSubmission ->
                ViolationRule.UNOBSERVABLE_IO_URING_BYPASS to
                    "io_uring submission syscall ${obs.syscall.linuxName} bypasses seccomp_unotify inspection"
            !spec.allowFileBackedMmap && obs.syscall == Syscall.MMAP -> {
                val path = obs.pathOperand ?: obs.fdMeta?.path
                when (val disposition = BlindSpotRules.classifyMmap(path, obs.eventMeta.mmapFlags, obs.eventMeta.mmapProt, allowIoUring = spec.allowIoUring)) {
                    MmapDisposition.Exempt -> null
                    is MmapDisposition.RequireAllowedPath ->
                        ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP to
                            "File-backed mmap(2) on ${path ?: "<unreadable-path>"}"
                    is MmapDisposition.ForbiddenSharedWrite ->
                        ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP to
                            "Writable shared file-backed mmap(2) on ${path ?: "<unreadable-path>"}"
                    is MmapDisposition.ForbiddenExecutable ->
                        ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP to
                            "Executable file-backed mmap(2) (${disposition.reason})"
                }
            }
            else -> null
        }

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {
        val staged = pendingByNotif.remove(notifId) ?: return
        if (valid) {
            violations.addAll(staged)
        }
    }

    fun onInspectionExpired(
        notifId: Long,
        tid: Int = 0,
        syscallNr: Int = -1,
        syscallName: String? = null,
    ) {
        pendingByNotif.remove(notifId)
        violations.add(buildInspectionExpiredViolation(notifId, tid, syscallNr, syscallName))
    }

    fun violations(): List<KernelViolation> = violations.toList()

    internal fun isTaskActiveForScope(corr: TaskCorrelation): Boolean {
        val inScope = scopeId == ANY_SCOPE_ID || ActiveTaskRegistry.isWithinScope(corr.scopeId, scopeId)
        return corr.isTaskActive && inScope
    }

    internal fun isMonitoredActiveThread(corr: TaskCorrelation): Boolean {
        val activeOrUnbound = isTaskActiveForScope(corr) || spec.includeUnboundMatchingThreads
        val excluded =
            matchesExcluded(corr.carrierThreadName) ||
                matchesExcluded(corr.osThreadName) ||
                matchesExcluded(corr.threadName)
        if (!activeOrUnbound || excluded) return false
        val primaryName = corr.carrierThreadName ?: corr.threadName
        return spec.threadNamePattern.matcher(primaryName).matches() ||
            (corr.osThreadName != null && spec.threadNamePattern.matcher(corr.osThreadName).matches())
    }

    internal fun matchesExcluded(name: String?): Boolean = name != null && spec.excludedThreadNamePattern.matcher(name).matches()

    private fun classifySleepOrFutex(obs: NonBlockingObservation): Pair<ViolationRule, String>? =
        when (obs.syscall) {
            Syscall.NANOSLEEP,
            Syscall.CLOCK_NANOSLEEP,
            -> ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD to "Native sleep syscall on non-blocking thread"
            Syscall.FUTEX,
            Syscall.FUTEX_WAITV,
            ->
                if (spec.forbidContendedFutex && isTaskActiveForScope(obs.correlation)) {
                    ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD to "Contended futex wait on non-blocking thread"
                } else {
                    null
                }
            else -> null
        }

    private fun classifyPoll(obs: NonBlockingObservation): Pair<ViolationRule, String>? {
        val isPollSyscall = obs.syscall in BLOCKING_POLL_SYSCALLS
        return if (isPollSyscall && obs.pollHasNonZeroTimeout && obs.fdMeta?.kind != FdKind.EVENT_LOOP_SELECTOR) {
            ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD to "Blocking poll wait with non-zero timeout"
        } else {
            null
        }
    }

    internal fun recordPreExistingIoUringFds(fds: List<Int>) {
        recordPreExistingIoUringViolations(fds.map(ZeroCopySyscallInspector::preExistingIoUringViolation))
    }

    internal fun recordPreExistingIoUringViolations(found: List<KernelViolation>) {
        violations.addAll(found)
    }

    private fun classifyDiskIoWithFd(obs: NonBlockingObservation): Triple<ViolationRule, String, ObservedFdMetadata?>? =
        findForbiddenDiskPathAndFd(obs)?.let { (path, meta) ->
            Triple(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD, "Blocking file I/O on $path", meta)
        }

    private fun findForbiddenDiskPathAndFd(obs: NonBlockingObservation): Pair<String, ObservedFdMetadata?>? =
        when {
            obs.syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS -> findForbiddenPathOperand(obs)?.let { it to null }
            obs.syscall !in ZeroCopySyscallInspector.FD_DISK_SYSCALLS -> null
            obs.zeroCopyFds != null ->
                obs.zeroCopyFds
                    .toRoles()
                    .firstOrNull { role ->
                        isForbiddenDiskKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, role.meta), role.isWriteRole)
                    }?.let { (it.meta.path ?: obs.pathOperand ?: "<unreadable-path>") to it.meta }
            isForbiddenDiskKind(ZeroCopySyscallInspector.classifyDiskFdKind(obs.syscall, obs.fdMeta), isObsDiskWriteLike(obs)) ->
                (obs.pathOperand ?: obs.fdMeta?.path ?: "<unreadable-path>") to obs.fdMeta
            else -> null
        }

    private fun findForbiddenPathOperand(obs: NonBlockingObservation): String? {
        val writeLike = isObsDiskWriteLike(obs)
        return when {
            isForbiddenDiskKind(FdDescriptorTable.classifyFilePath(obs.pathOperand), writeLike) ->
                obs.pathOperand ?: "<unreadable-path>"
            obs.secondaryPathOperand != null &&
                isForbiddenDiskKind(FdDescriptorTable.classifyFilePath(obs.secondaryPathOperand), writeLike) ->
                obs.secondaryPathOperand
            else -> null
        }
    }

    private fun isObsDiskWriteLike(obs: NonBlockingObservation): Boolean = obs.eventMeta.hasPathWriteIntent || obs.syscall in ZeroCopySyscallInspector.DISK_WRITE_SYSCALLS

    private fun isForbiddenDiskKind(
        kind: FdKind?,
        isWriteLike: Boolean,
    ): Boolean =
        when (kind) {
            FdKind.REGULAR_FILE_APP, FdKind.REGULAR_FILE_TEMP, FdKind.REGULAR_FILE_ETC_RESOLVER -> true
            FdKind.REGULAR_FILE_CLASSPATH -> !spec.ignoreClasspathJars || isWriteLike
            FdKind.DB_SOCKET, FdKind.DNS_SOCKET, FdKind.EXTERNAL_NETWORK_SOCKET, FdKind.EVENT_LOOP_SELECTOR, FdKind.OTHER, null -> false
        }

    private fun classifySocketIoWithFd(obs: NonBlockingObservation): Triple<ViolationRule, String, ObservedFdMetadata?>? {
        if (obs.syscall !in ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS) return null
        val candidates = obs.zeroCopyFds?.toUniqueList() ?: listOfNotNull(obs.fdMeta)
        for (meta in candidates) {
            val isSocket =
                when (meta.kind) {
                    FdKind.DB_SOCKET, FdKind.DNS_SOCKET, FdKind.EXTERNAL_NETWORK_SOCKET -> true
                    FdKind.REGULAR_FILE_CLASSPATH,
                    FdKind.REGULAR_FILE_TEMP,
                    FdKind.REGULAR_FILE_ETC_RESOLVER,
                    FdKind.REGULAR_FILE_APP,
                    FdKind.EVENT_LOOP_SELECTOR,
                    FdKind.OTHER,
                    -> false
                }
            if (isSocket && !meta.nonBlocking) {
                val peer = meta.peer?.toString() ?: "unconnected"
                return Triple(ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD, "Blocking socket I/O (O_NONBLOCK=false) on $peer", meta)
            }
        }
        return null
    }

    private fun recordViolation(
        obs: NonBlockingObservation,
        rule: ViolationRule,
        detail: String,
        fdMetaOverride: ObservedFdMetadata? = obs.fdMeta,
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
                timing = ViolationTiming(obs.eventMeta.offsetMillis, afterScopeClose = false),
                fdMetadata = fdMetaOverride,
                detail = detail,
                stackTrace = if (spec.captureStackTraces) obs.correlation.stackTrace else emptyList(),
            )
        if (obs.eventMeta.notifId > 0L) {
            pendingByNotif.computeIfAbsent(obs.eventMeta.notifId) { CopyOnWriteArrayList() }.add(violation)
        } else {
            violations.add(violation)
        }
    }

    internal companion object {
        private val IGNORED_SELECTOR_SYSCALLS =
            setOf(
                Syscall.EPOLL_WAIT,
                Syscall.EPOLL_PWAIT,
                Syscall.EPOLL_PWAIT2,
            )

        private val BLOCKING_POLL_SYSCALLS =
            setOf(
                Syscall.POLL,
                Syscall.PPOLL,
                Syscall.SELECT,
                Syscall.PSELECT6,
            )

        private const val ANY_SCOPE_ID = 0L
        private const val LINUX_COMM_MAX_LEN = 15

        private val FD_ARG_SYSCALLS =
            ZeroCopySyscallInspector.BASE_NETWORK_IO_SYSCALLS + ZeroCopySyscallInspector.FD_DISK_SYSCALLS

        private class Phase1Candidate(
            val correlation: TaskCorrelation,
            val needsFullNameDisambiguation: Boolean,
        )

        fun <T> execute(
            spec: NonBlockingSpec,
            block: () -> T,
        ): T =
            ActiveTaskRegistry.runInScope { scopeId ->
                val evaluator = NonBlockingPurityEvaluator(spec, scopeId = scopeId)
                if (!spec.allowIoUring) {
                    evaluator.recordPreExistingIoUringViolations(ZeroCopySyscallInspector.scanPreExistingIoUringViolations())
                }
                val startNanos = AtomicLong(0L)
                val config = FdClassifierConfig()
                val handler =
                    object : InspectedNotifHandler {
                        override fun handle(ctx: InspectedNotifContext): NotifDecision {
                            inspectAndEvaluate(ctx, config, evaluator, spec, startNanos)
                            return if (evaluator.hasPending(ctx.notifId)) NotifDecision.Continue else NotifDecision.ContinueUnstaged
                        }

                        override fun onCommit(
                            notifId: Long,
                            valid: Boolean,
                        ) {
                            evaluator.onCommit(notifId, valid)
                        }

                        override fun onInspectionExpired(notifId: Long) {
                            evaluator.onInspectionExpired(notifId)
                        }

                        override fun onInspectionExpired(
                            notifId: Long,
                            tid: Int,
                            syscallNr: Int,
                            syscallName: String?,
                        ) {
                            evaluator.onInspectionExpired(notifId, tid, syscallNr, syscallName)
                        }
                    }
                val value =
                    TestProfilerRuntime.withActiveHandler(
                        ruleMask = TestProfilerRuntime.RULE_NON_BLOCKING,
                        forwardFutex = spec.forbidContendedFutex,
                        handler = handler,
                    ) {
                        startNanos.set(System.nanoTime())
                        block()
                    }
                val recorded = evaluator.violations()
                if (recorded.isNotEmpty()) {
                    throw MazewallAssertionError(spec.scopeName, recorded)
                }
                value
            }

        internal fun inspectAndEvaluate(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
            evaluator: NonBlockingPurityEvaluator,
            spec: NonBlockingSpec,
            startNanos: AtomicLong,
        ) {
            if (ctx.syscall in IGNORED_SELECTOR_SYSCALLS) return
            val isFutex = ctx.syscall == Syscall.FUTEX || ctx.syscall == Syscall.FUTEX_WAITV
            val phase1 = resolvePhase1Candidate(ctx, evaluator, spec, isFutex) ?: return
            val provisional = buildProvisionalObservation(ctx, config, startNanos, phase1.correlation)
            if (evaluator.classifyViolation(provisional) == null) return
            val finalCorr = resolveFinalCorrelation(ctx, spec, isFutex, phase1)
            if (!InternalSnapshotGuard.isActive(finalCorr.logicalThreadId, ctx.tid)) {
                val trustPrefix =
                    phase1.needsFullNameDisambiguation &&
                        !evaluator.isMonitoredActiveThread(finalCorr) &&
                        isAllMonitoredTruncatedPool(ctx.tid, finalCorr, spec, evaluator)
                evaluator.evaluateSyscall(provisional.withCorrelation(finalCorr), trustMonitoredPrefix = trustPrefix)
            }
        }

        private fun resolvePhase1Candidate(
            ctx: InspectedNotifContext,
            evaluator: NonBlockingPurityEvaluator,
            spec: NonBlockingSpec,
            isFutex: Boolean,
        ): Phase1Candidate? {
            val initialCorr =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = ctx.tid,
                    captureStack = false,
                    resolveUnregisteredPlatform = spec.includeUnboundMatchingThreads && !isFutex,
                    trappedSyscall = ctx.syscall,
                )
            if (InternalSnapshotGuard.isActive(initialCorr.logicalThreadId, ctx.tid)) return null
            if (isFutex && !evaluator.isTaskActiveForScope(initialCorr)) return null
            val initialMonitored = evaluator.isMonitoredActiveThread(initialCorr)
            val needsDisambiguation =
                !initialMonitored && isPotentialTruncatedUnboundMatch(ctx.tid, initialCorr, spec, isFutex, evaluator)
            return if (initialMonitored || needsDisambiguation) {
                Phase1Candidate(initialCorr, needsFullNameDisambiguation = needsDisambiguation)
            } else {
                null
            }
        }

        private fun isPotentialTruncatedUnboundMatch(
            tid: Int,
            corr: TaskCorrelation,
            spec: NonBlockingSpec,
            isFutex: Boolean,
            evaluator: NonBlockingPurityEvaluator,
        ): Boolean {
            val osName = corr.osThreadName ?: return false
            val eligible =
                spec.includeUnboundMatchingThreads &&
                    !isFutex &&
                    !corr.isTaskActive &&
                    corr.logicalThreadId == -1L &&
                    corr.carrierThreadName == null &&
                    osName.length == LINUX_COMM_MAX_LEN
            return eligible &&
                !evaluator.matchesExcluded(osName) &&
                LiveStackCorrelator.hasMatchingUnboundThreadPrefix(
                    osName = osName,
                    regex = spec.threadNamePattern.toRegex(),
                    excludeThreads = ActiveTaskRegistry.boundPlatformThreads(),
                    excludedThreadNames = ActiveTaskRegistry.carrierNamesForOtherTids(tid),
                )
        }

        private fun isAllMonitoredTruncatedPool(
            tid: Int,
            corr: TaskCorrelation,
            spec: NonBlockingSpec,
            evaluator: NonBlockingPurityEvaluator,
        ): Boolean {
            val osName = corr.osThreadName ?: return false
            val unresolvedTruncated =
                corr.logicalThreadId == -1L &&
                    corr.carrierThreadName == null &&
                    osName.length == LINUX_COMM_MAX_LEN
            return unresolvedTruncated &&
                !evaluator.matchesExcluded(osName) &&
                LiveStackCorrelator.allUnboundPrefixThreadsMonitored(
                    osName = osName,
                    includeRegex = spec.threadNamePattern.toRegex(),
                    excludeRegex = spec.excludedThreadNamePattern.toRegex(),
                    excludeThreads = ActiveTaskRegistry.boundPlatformThreads(),
                    excludedThreadNames = ActiveTaskRegistry.carrierNamesForOtherTids(tid),
                )
        }

        private fun resolveFinalCorrelation(
            ctx: InspectedNotifContext,
            spec: NonBlockingSpec,
            isFutex: Boolean,
            phase1: Phase1Candidate,
        ): TaskCorrelation {
            val needsPhase2 =
                ((spec.captureStackTraces || spec.allowedBlockingCalls.isNotEmpty()) && !isFutex) ||
                    phase1.needsFullNameDisambiguation
            if (!needsPhase2) return phase1.correlation
            return ActiveTaskRegistry.resolveAtFreeze(
                tid = ctx.tid,
                osThreadNameOverride = phase1.correlation.osThreadName,
                captureStack = true,
                resolveUnregisteredPlatform = spec.includeUnboundMatchingThreads && !isFutex,
                trappedSyscall = ctx.syscall,
            )
        }

        private fun buildProvisionalObservation(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
            startNanos: AtomicLong,
            corr: TaskCorrelation,
        ): NonBlockingObservation {
            val pollNonZero = hasNonZeroPollTimeout(ctx)
            val zeroCopyFds =
                if (ZeroCopySyscallInspector.isZeroCopySyscall(ctx.syscall)) {
                    ZeroCopySyscallInspector.inspectDualFds(ctx.syscall, ctx.args, ctx.fdTable, config)
                } else {
                    null
                }
            val fdMeta = if (zeroCopyFds != null) zeroCopyFds.primaryMeta() else resolveObservationFdMetadata(ctx, config, pollNonZero)
            var path: String? = null
            var secondaryPath: String? = null
            var pathWriteIntent = false
            if (ctx.syscall in ZeroCopySyscallInspector.PATH_DISK_SYSCALLS) {
                NativeArena.ofConfined().use { arena ->
                    with(arena) {
                        path = ctx.payloadReader.readPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args)
                        secondaryPath = ctx.payloadReader.readSecondaryPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args)
                        pathWriteIntent = ctx.payloadReader.hasFailClosedPathWriteIntent(Tid(ctx.tid), ctx.syscall, ctx.args)
                    }
                }
            }
            val started = startNanos.get()
            val offsetMs = if (started > 0L) (System.nanoTime() - started) / NANOS_PER_MILLI else 0.0
            val isMmap = ctx.syscall == Syscall.MMAP
            return NonBlockingObservation(
                syscall = ctx.syscall,
                syscallNumber = ctx.syscallNumber,
                fdMeta = fdMeta,
                pathOperand = path,
                pollHasNonZeroTimeout = pollNonZero,
                correlation = corr,
                eventMeta =
                    NonBlockingEventMeta(
                        tid = ctx.tid,
                        notifId = ctx.notifId,
                        offsetMillis = offsetMs,
                        hasPathWriteIntent = pathWriteIntent,
                        isIoUringSubmission = BlindSpotRules.isIoUringSubmission(ctx.syscall, ctx.args),
                        mmapFlags = if (isMmap) BlindSpotRules.mmapFlags(ctx.args) else 0,
                        mmapProt = if (isMmap) BlindSpotRules.mmapProt(ctx.args) else 0,
                    ),
                secondaryPathOperand = secondaryPath,
                zeroCopyFds = zeroCopyFds,
            )
        }

        private fun resolveObservationFdMetadata(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
            pollNonZero: Boolean,
        ): ObservedFdMetadata? =
            when {
                ctx.syscall == Syscall.MMAP || ctx.syscall in FD_ARG_SYSCALLS ->
                    ctx.fdTable.inspectMetadata(BlindSpotRules.fdArgFor(ctx.syscall, ctx.args), config)
                pollNonZero && ctx.syscall in BLOCKING_POLL_SYSCALLS -> resolveBlockingPollFdMetadata(ctx, config)
                else -> null
            }

        private fun resolveBlockingPollFdMetadata(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
        ): ObservedFdMetadata? {
            val fds = readPolledFdList(ctx)
            if (fds == null || fds.isEmpty()) return null
            var result: ObservedFdMetadata? = null
            for (fd in fds) {
                val meta = ctx.fdTable.inspectMetadata(fd, config)
                if (meta == null || meta.kind != FdKind.EVENT_LOOP_SELECTOR) {
                    result = meta
                    break
                }
                if (result == null) result = meta
            }
            return result
        }

        private fun readPolledFdList(ctx: InspectedNotifContext): IntArray? =
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    when (ctx.syscall) {
                        Syscall.POLL, Syscall.PPOLL ->
                            ctx.payloadReader.readPollFds(Tid(ctx.tid), ctx.args.getOrElse(0) { 0L }, ctx.args.getOrElse(1) { 0L })
                        Syscall.SELECT, Syscall.PSELECT6 ->
                            ctx.payloadReader.readSelectFds(
                                Tid(ctx.tid),
                                ctx.args.getOrElse(0) { 0L },
                                ctx.args.getOrElse(1) { 0L },
                                ctx.args.getOrElse(2) { 0L },
                                ctx.args.getOrElse(SELECT_EXCEPTFDS_ARG_IDX) { 0L },
                            )
                        else -> null
                    }
                }
            }

        private fun hasNonZeroPollTimeout(ctx: InspectedNotifContext): Boolean =
            when (ctx.syscall) {
                Syscall.POLL -> ctx.args.getOrElse(POLL_TIMEOUT_ARG_IDX) { 0L }.toInt() != 0
                Syscall.PPOLL -> readTimeoutArgNonZero(ctx, PPOLL_TIMEOUT_ARG_IDX)
                Syscall.SELECT, Syscall.PSELECT6 -> readTimeoutArgNonZero(ctx, SELECT_TIMEOUT_ARG_IDX)
                else -> false
            }

        private fun readTimeoutArgNonZero(
            ctx: InspectedNotifContext,
            argIdx: Int,
        ): Boolean =
            NativeArena.ofConfined().use { arena ->
                with(arena) {
                    ctx.payloadReader.readTimespecNonZero(Tid(ctx.tid), ctx.args.getOrElse(argIdx) { 0L })
                }
            }

        private const val POLL_TIMEOUT_ARG_IDX = 2
        private const val PPOLL_TIMEOUT_ARG_IDX = 2
        private const val SELECT_EXCEPTFDS_ARG_IDX = 3
        private const val SELECT_TIMEOUT_ARG_IDX = 4
        private const val NANOS_PER_MILLI = 1_000_000.0
    }
}
