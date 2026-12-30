@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.profiler.api.KernelViolation
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.ViolationRule
import io.mazewall.profiler.api.ViolationThread
import io.mazewall.profiler.api.ViolationTiming
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

// @ref: docs/architecture/proposal-testing-profiler.md

internal fun joinBarrierThreadQuietly(
    thread: Thread,
    timeoutMs: Long,
) {
    try {
        thread.join(timeoutMs)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

internal fun formatInspectionExpiredContext(
    tid: Int,
    syscallNr: Int,
    syscallName: String?,
): String? {
    if (tid <= 0 && syscallNr < 0 && syscallName == null) return null
    val parts = ArrayList<String>(2)
    if (tid > 0) parts += "tid=$tid"
    when {
        syscallName != null && syscallNr >= 0 -> {
            parts += "syscall=${ViolationDiagnostics.sanitizeAsciiText(syscallName)}"
            parts += "nr=$syscallNr"
        }
        syscallName != null -> parts += "syscall=${ViolationDiagnostics.sanitizeAsciiText(syscallName)}"
        syscallNr >= 0 -> parts += "syscall=nr=$syscallNr"
    }
    return parts.joinToString(", ")
}

internal fun buildInspectionExpiredViolation(
    notifId: Long,
    tid: Int = 0,
    syscallNr: Int = -1,
    syscallName: String? = null,
): KernelViolation {
    val current = Thread.currentThread()
    val ctx = formatInspectionExpiredContext(tid, syscallNr, syscallName)
    val detail =
        if (ctx != null) {
            "Syscall notification $notifId ($ctx) exceeded 5 s daemon deadline, released uninspected, report as Mazewall bug"
        } else {
            "Syscall notification $notifId exceeded 5 s daemon deadline, released uninspected, report as Mazewall bug"
        }
    return KernelViolation(
        rule = ViolationRule.INSPECTION_TIMEOUT,
        syscallName = syscallName?.let(ViolationDiagnostics::sanitizeAsciiText) ?: "inspection-timeout",
        syscallNumber = syscallNr,
        thread =
            ViolationThread(
                tid = tid.coerceAtLeast(0),
                logicalThreadId = current.threadId(),
                threadName = current.name,
                isVirtualThread = current.isVirtual,
            ),
        timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
        fdMetadata = null,
        detail = detail,
        stackTrace = emptyList(),
    )
}

internal fun buildSyntheticScopeViolation(
    rule: ViolationRule,
    detail: String,
): KernelViolation {
    val current = Thread.currentThread()
    return KernelViolation(
        rule = rule,
        syscallName = "scope-close",
        syscallNumber = -1,
        thread = ViolationThread(tid = 0, logicalThreadId = current.threadId(), threadName = current.name, isVirtualThread = current.isVirtual),
        timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
        fdMetadata = null,
        detail = detail,
        stackTrace = emptyList(),
    )
}

internal fun buildInspectionTimeoutAssertion(
    scopeName: String,
    timeoutCount: Int,
    expiredSample: String? = null,
): MazewallAssertionError {
    val current = Thread.currentThread()
    val sampleSuffix = expiredSample?.let { " (first: ${ViolationDiagnostics.sanitizeAsciiText(it)})" }.orEmpty()
    val detail =
        "$timeoutCount syscall notification(s) exceeded 5 s daemon deadline$sampleSuffix, " +
            "released uninspected, report as Mazewall bug"
    return MazewallAssertionError(
        scopeName = scopeName,
        violations =
            listOf(
                KernelViolation(
                    rule = ViolationRule.INSPECTION_TIMEOUT,
                    syscallName = "inspection-timeout",
                    syscallNumber = -1,
                    thread =
                        ViolationThread(
                            tid = 0,
                            logicalThreadId = current.threadId(),
                            threadName = current.name,
                            isVirtualThread = current.isVirtual,
                        ),
                    timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = true),
                    fdMetadata = null,
                    detail = detail,
                    stackTrace = emptyList(),
                ),
            ),
    )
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
        if (threadToJoin != null) joinBarrierThreadQuietly(threadToJoin, WATCHDOG_JOIN_MS)
        val leftover =
            synchronized(stateLock) {
                val remaining = pendingIds
                pendingIds = LongArray(0)
                remaining
            }
        if (leftover.isNotEmpty()) releaseFn(leftover)
    }

    private companion object {
        private const val WATCHDOG_JOIN_MS = 1_000L
    }
}
