@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.FdKind
import io.mazewall.profiler.api.KernelViolation
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.NonBlockingSpec
import io.mazewall.profiler.api.ObservedFdMetadata
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.api.ViolationThread
import io.mazewall.profiler.api.ViolationTiming
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

internal class NonBlockingEventMeta(
    val tid: Int = 0,
    val notifId: Long = 0L,
    val offsetMillis: Double = 0.0,
    val hasPathWriteIntent: Boolean = false,
)

internal class NonBlockingObservation(
    val syscall: ObservedTestSyscall,
    val syscallNumber: Int,
    val fdMeta: ObservedFdMetadata?,
    val pathOperand: String?,
    val pollHasNonZeroTimeout: Boolean,
    val correlation: TaskCorrelation,
    val eventMeta: NonBlockingEventMeta = NonBlockingEventMeta(),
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

    fun evaluateSyscall(
        obs: NonBlockingObservation,
        trustMonitoredPrefix: Boolean = false,
    ) {
        if (!trustMonitoredPrefix && !isMonitoredActiveThread(obs.correlation)) return
        val match = classifyViolation(obs) ?: return
        recordViolation(obs, match.first, match.second)
    }

    internal fun classifyViolation(obs: NonBlockingObservation): Pair<ViolationRule, String>? =
        classifySleepOrFutex(obs)
            ?: classifyPoll(obs)
            ?: classifyDiskIo(obs)
            ?: classifySocketIo(obs)

    fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {
        val staged = pendingByNotif.remove(notifId) ?: return
        if (valid) {
            violations.addAll(staged)
        }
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
        return spec.threadNameRegex.matches(primaryName) ||
            (corr.osThreadName != null && spec.threadNameRegex.matches(corr.osThreadName))
    }

    internal fun matchesExcluded(name: String?): Boolean = name != null && spec.excludedThreadNameRegex.matches(name)

    private fun classifySleepOrFutex(obs: NonBlockingObservation): Pair<ViolationRule, String>? =
        when (obs.syscall) {
            ObservedTestSyscall.NANOSLEEP,
            ObservedTestSyscall.CLOCK_NANOSLEEP,
            -> ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD to "Native sleep syscall on non-blocking thread"
            ObservedTestSyscall.FUTEX,
            ObservedTestSyscall.FUTEX_WAITV,
            ->
                if (spec.forbidContendedFutex && isTaskActiveForScope(obs.correlation)) {
                    ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD to "Contended futex wait on non-blocking thread"
                } else {
                    null
                }
            ObservedTestSyscall.SOCKET,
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
            ObservedTestSyscall.OPEN,
            ObservedTestSyscall.OPENAT,
            ObservedTestSyscall.OPENAT2,
            ObservedTestSyscall.CREAT,
            ObservedTestSyscall.PREAD64,
            ObservedTestSyscall.PWRITE64,
            ObservedTestSyscall.PREADV,
            ObservedTestSyscall.PWRITEV,
            ObservedTestSyscall.PREADV2,
            ObservedTestSyscall.PWRITEV2,
            ObservedTestSyscall.FSYNC,
            ObservedTestSyscall.FDATASYNC,
            ObservedTestSyscall.STATX,
            ObservedTestSyscall.NEWFSTATAT,
            ObservedTestSyscall.UNLINK,
            ObservedTestSyscall.UNLINKAT,
            ObservedTestSyscall.POLL,
            ObservedTestSyscall.PPOLL,
            ObservedTestSyscall.SELECT,
            ObservedTestSyscall.PSELECT6,
            ObservedTestSyscall.EPOLL_WAIT,
            ObservedTestSyscall.EPOLL_PWAIT,
            ObservedTestSyscall.EPOLL_PWAIT2,
            -> null
        }

    private fun classifyPoll(obs: NonBlockingObservation): Pair<ViolationRule, String>? {
        val isPollSyscall = obs.syscall in BLOCKING_POLL_SYSCALLS
        return if (isPollSyscall && obs.pollHasNonZeroTimeout && obs.fdMeta?.kind != FdKind.EVENT_LOOP_SELECTOR) {
            ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD to "Blocking poll wait with non-zero timeout"
        } else {
            null
        }
    }

    private fun classifyDiskIo(obs: NonBlockingObservation): Pair<ViolationRule, String>? {
        val kind =
            when {
                obs.syscall in PATH_DISK_SYSCALLS -> FdDescriptorTable.classifyFilePath(obs.pathOperand)
                obs.syscall in FD_DISK_SYSCALLS -> obs.fdMeta?.kind
                else -> null
            }
        val forbidden =
            when (kind) {
                FdKind.REGULAR_FILE_APP, FdKind.REGULAR_FILE_TEMP, FdKind.REGULAR_FILE_ETC_RESOLVER -> true
                FdKind.REGULAR_FILE_CLASSPATH ->
                    !spec.ignoreClasspathJars || obs.eventMeta.hasPathWriteIntent || obs.syscall in DISK_WRITE_SYSCALLS
                FdKind.DB_SOCKET, FdKind.DNS_SOCKET, FdKind.EXTERNAL_NETWORK_SOCKET, FdKind.EVENT_LOOP_SELECTOR, FdKind.OTHER, null -> false
            }
        return if (forbidden) {
            val target = obs.pathOperand ?: obs.fdMeta?.path ?: "<unreadable-path>"
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD to "Blocking file I/O on $target"
        } else {
            null
        }
    }

    private fun classifySocketIo(obs: NonBlockingObservation): Pair<ViolationRule, String>? {
        if (obs.syscall !in SOCKET_IO_SYSCALLS) return null
        val meta = obs.fdMeta ?: return null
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
        return if (isSocket && !meta.nonBlocking) {
            val peer = meta.peer?.toString() ?: "unconnected"
            ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD to "Blocking socket I/O (O_NONBLOCK=false) on $peer"
        } else {
            null
        }
    }

    private fun recordViolation(
        obs: NonBlockingObservation,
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
                timing = ViolationTiming(obs.eventMeta.offsetMillis, afterScopeClose = false),
                fdMetadata = obs.fdMeta,
                detail = detail,
                stackTrace = obs.correlation.stackTrace,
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
                ObservedTestSyscall.EPOLL_WAIT,
                ObservedTestSyscall.EPOLL_PWAIT,
                ObservedTestSyscall.EPOLL_PWAIT2,
            )

        private val BLOCKING_POLL_SYSCALLS =
            setOf(
                ObservedTestSyscall.POLL,
                ObservedTestSyscall.PPOLL,
                ObservedTestSyscall.SELECT,
                ObservedTestSyscall.PSELECT6,
            )

        private val SOCKET_IO_SYSCALLS =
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

        private const val ANY_SCOPE_ID = 0L
        private const val LINUX_COMM_MAX_LEN = 15

        private val FD_ARG_SYSCALLS = SOCKET_IO_SYSCALLS + FD_DISK_SYSCALLS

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
                val startNanos = AtomicLong(0L)
                val config = FdClassifierConfig()
                val handler =
                    object : InspectedNotifHandler {
                        override fun handle(ctx: InspectedNotifContext): NotifDecision {
                            inspectAndEvaluate(ctx, config, evaluator, spec, startNanos)
                            return NotifDecision.Continue
                        }

                        override fun onCommit(
                            notifId: Long,
                            valid: Boolean,
                        ) {
                            evaluator.onCommit(notifId, valid)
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
            val isFutex = ctx.syscall == ObservedTestSyscall.FUTEX || ctx.syscall == ObservedTestSyscall.FUTEX_WAITV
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
                    corr.carrierThreadName == null &&
                    osName.length == LINUX_COMM_MAX_LEN
            return eligible &&
                !evaluator.matchesExcluded(osName) &&
                LiveStackCorrelator.hasMatchingUnboundThreadPrefix(
                    osName = osName,
                    regex = spec.threadNameRegex,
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
                    includeRegex = spec.threadNameRegex,
                    excludeRegex = spec.excludedThreadNameRegex,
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
            val needsPhase2 = (spec.captureStackTraces && !isFutex) || phase1.needsFullNameDisambiguation
            if (!needsPhase2) return phase1.correlation
            val resolved =
                ActiveTaskRegistry.resolveAtFreeze(
                    tid = ctx.tid,
                    osThreadNameOverride = phase1.correlation.osThreadName,
                    captureStack = true,
                    resolveUnregisteredPlatform = spec.includeUnboundMatchingThreads && !isFutex,
                    trappedSyscall = ctx.syscall,
                )
            return if (spec.captureStackTraces) resolved else resolved.withoutStackTrace()
        }

        private fun buildProvisionalObservation(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
            startNanos: AtomicLong,
            corr: TaskCorrelation,
        ): NonBlockingObservation {
            val pollNonZero = hasNonZeroPollTimeout(ctx)
            val fdMeta = resolveObservationFdMetadata(ctx, config, pollNonZero)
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
            val started = startNanos.get()
            val offsetMs = if (started > 0L) (System.nanoTime() - started) / NANOS_PER_MILLI else 0.0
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
                    ),
            )
        }

        private fun resolveObservationFdMetadata(
            ctx: InspectedNotifContext,
            config: FdClassifierConfig,
            pollNonZero: Boolean,
        ): ObservedFdMetadata? =
            when {
                ctx.syscall in FD_ARG_SYSCALLS -> ctx.fdTable.inspectMetadata(ctx.args.getOrElse(0) { -1L }.toInt(), config)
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
                        ObservedTestSyscall.POLL, ObservedTestSyscall.PPOLL ->
                            ctx.payloadReader.readPollFds(Tid(ctx.tid), ctx.args.getOrElse(0) { 0L }, ctx.args.getOrElse(1) { 0L })
                        ObservedTestSyscall.SELECT, ObservedTestSyscall.PSELECT6 ->
                            ctx.payloadReader.readSelectFds(
                                Tid(ctx.tid),
                                ctx.args.getOrElse(0) { 0L },
                                ctx.args.getOrElse(1) { 0L },
                                ctx.args.getOrElse(2) { 0L },
                                ctx.args.getOrElse(SELECT_EXCEPTFDS_ARG_IDX) { 0L },
                            )
                        ObservedTestSyscall.SOCKET,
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
                        ObservedTestSyscall.OPEN,
                        ObservedTestSyscall.OPENAT,
                        ObservedTestSyscall.OPENAT2,
                        ObservedTestSyscall.CREAT,
                        ObservedTestSyscall.PREAD64,
                        ObservedTestSyscall.PWRITE64,
                        ObservedTestSyscall.PREADV,
                        ObservedTestSyscall.PWRITEV,
                        ObservedTestSyscall.PREADV2,
                        ObservedTestSyscall.PWRITEV2,
                        ObservedTestSyscall.FSYNC,
                        ObservedTestSyscall.FDATASYNC,
                        ObservedTestSyscall.STATX,
                        ObservedTestSyscall.NEWFSTATAT,
                        ObservedTestSyscall.UNLINK,
                        ObservedTestSyscall.UNLINKAT,
                        ObservedTestSyscall.FUTEX,
                        ObservedTestSyscall.FUTEX_WAITV,
                        ObservedTestSyscall.NANOSLEEP,
                        ObservedTestSyscall.CLOCK_NANOSLEEP,
                        ObservedTestSyscall.EPOLL_WAIT,
                        ObservedTestSyscall.EPOLL_PWAIT,
                        ObservedTestSyscall.EPOLL_PWAIT2,
                        -> null
                    }
                }
            }

        private fun hasNonZeroPollTimeout(ctx: InspectedNotifContext): Boolean =
            when (ctx.syscall) {
                ObservedTestSyscall.POLL -> ctx.args.getOrElse(POLL_TIMEOUT_ARG_IDX) { 0L }.toInt() != 0
                ObservedTestSyscall.PPOLL -> readTimeoutArgNonZero(ctx, PPOLL_TIMEOUT_ARG_IDX)
                ObservedTestSyscall.SELECT, ObservedTestSyscall.PSELECT6 -> readTimeoutArgNonZero(ctx, SELECT_TIMEOUT_ARG_IDX)
                ObservedTestSyscall.SOCKET,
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
                ObservedTestSyscall.OPEN,
                ObservedTestSyscall.OPENAT,
                ObservedTestSyscall.OPENAT2,
                ObservedTestSyscall.CREAT,
                ObservedTestSyscall.PREAD64,
                ObservedTestSyscall.PWRITE64,
                ObservedTestSyscall.PREADV,
                ObservedTestSyscall.PWRITEV,
                ObservedTestSyscall.PREADV2,
                ObservedTestSyscall.PWRITEV2,
                ObservedTestSyscall.FSYNC,
                ObservedTestSyscall.FDATASYNC,
                ObservedTestSyscall.STATX,
                ObservedTestSyscall.NEWFSTATAT,
                ObservedTestSyscall.UNLINK,
                ObservedTestSyscall.UNLINKAT,
                ObservedTestSyscall.FUTEX,
                ObservedTestSyscall.FUTEX_WAITV,
                ObservedTestSyscall.NANOSLEEP,
                ObservedTestSyscall.CLOCK_NANOSLEEP,
                ObservedTestSyscall.EPOLL_WAIT,
                ObservedTestSyscall.EPOLL_PWAIT,
                ObservedTestSyscall.EPOLL_PWAIT2,
                -> false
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
