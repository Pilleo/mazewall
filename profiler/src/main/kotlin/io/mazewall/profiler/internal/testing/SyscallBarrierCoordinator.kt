@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.testing

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.api.BarrierReleaseOrder
import io.mazewall.profiler.api.BarrierTimeoutException
import io.mazewall.profiler.api.SyscallBarrier
import io.mazewall.profiler.api.SyscallMatchContext
import io.mazewall.profiler.api.WriteOnlySyscallMatcher
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

internal interface BarrierReleaseSink {
    fun release(notifIds: LongArray)

    fun scheduleStaggered(
        delayMillis: Long,
        notifIds: LongArray,
    )
}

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
    private val pendingHolds = HashSet<Long>()
    private val heldIds = ArrayList<Long>()
    private var phase: BarrierPhase = BarrierPhase.Waiting
    private var tlsObserved: Boolean = false

    fun recordTlsSample(observedTls: Boolean) {
        if (!observedTls) return
        synchronized(lock) {
            tlsObserved = true
        }
    }

    fun onCandidateMatched(
        notifId: Long,
        observedTls: Boolean,
    ): Boolean =
        synchronized(lock) {
            if (observedTls) tlsObserved = true
            if (phase is BarrierPhase.Waiting) {
                pendingHolds.add(notifId)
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
            if (!pendingHolds.remove(notifId)) return
            if (!valid) return
            when (phase) {
                BarrierPhase.Waiting -> {
                    heldIds += notifId
                    if (heldIds.size >= barrier.parties) {
                        phase = BarrierPhase.Released
                        val batch = heldIds.toLongArray()
                        heldIds.clear()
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

    fun onTimeout() {
        val toRelease =
            synchronized(lock) {
                if (phase !is BarrierPhase.Waiting) return
                val arrived = heldIds.size
                val tls = tlsObserved
                val combined = LongArray(heldIds.size + pendingHolds.size)
                var idx = 0
                for (id in heldIds) combined[idx++] = id
                for (id in pendingHolds) combined[idx++] = id
                heldIds.clear()
                pendingHolds.clear()
                phase = BarrierPhase.TimedOut(arrived, tls)
                combined
            }
        if (toRelease.isNotEmpty()) {
            releaseSink.release(toRelease)
        }
    }

    fun drainAllRemaining() {
        val toRelease =
            synchronized(lock) {
                val combined = LongArray(heldIds.size + pendingHolds.size)
                var idx = 0
                for (id in heldIds) combined[idx++] = id
                for (id in pendingHolds) combined[idx++] = id
                heldIds.clear()
                pendingHolds.clear()
                if (phase is BarrierPhase.Waiting) {
                    phase = BarrierPhase.Released
                }
                combined
            }
        if (toRelease.isNotEmpty()) {
            releaseSink.release(toRelease)
        }
    }

    fun timeoutExceptionOrNull(): BarrierTimeoutException? =
        synchronized(lock) {
            when (val current = phase) {
                is BarrierPhase.TimedOut -> BarrierTimeoutException(current.arrived, barrier.parties, current.tlsDetected)
                BarrierPhase.Waiting, BarrierPhase.Released -> null
            }
        }

    private sealed interface BarrierPhase {
        data object Waiting : BarrierPhase

        data object Released : BarrierPhase

        class TimedOut(
            val arrived: Int,
            val tlsDetected: Boolean,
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
            )

        fun <T> execute(
            barrier: SyscallBarrier,
            block: () -> T,
        ): T {
            val sink = RuntimeBarrierReleaseSink()
            val coordinator = SyscallBarrierCoordinator(barrier, sink)
            val holdTimeoutMs =
                barrier.timeout
                    .toMillis()
                    .coerceIn(MIN_HOLD_MS, MAX_HOLD_MS)
                    .toInt()
            val config = FdClassifierConfig()
            val handler = createHandler(barrier, coordinator, config, holdTimeoutMs)
            val ruleMask =
                if (barrier.matcher is WriteOnlySyscallMatcher) {
                    TestProfilerRuntime.RULE_BARRIER
                } else {
                    TestProfilerRuntime.RULE_BARRIER or TestProfilerRuntime.RULE_BARRIER_OPEN
                }
            prewarmBarrierClasses()
            val watchdogTimeoutMs = barrier.timeout.toMillis().coerceAtLeast(1L)
            try {
                val value =
                    TestProfilerRuntime.withActiveHandler(
                        ruleMask = ruleMask,
                        forwardFutex = false,
                        handler = handler,
                    ) {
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
                sink.awaitAndDrain()
            }
        }

        private fun prewarmBarrierClasses() {
            val _ = BarrierPhase.TimedOut(0, false)
            val _ = BarrierTimeoutException(0, 1, false)
            val _ = NotifDecision.HoldBarrier(MIN_HOLD_MS.toInt())
            val _ = SyscallMatchContext("write", true, null, null, "", false) { emptyList() }
            val _ = RuntimeBarrierReleaseSink()
        }

        private fun createHandler(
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

        private fun inspectAndDecide(
            ctx: InspectedNotifContext,
            barrier: SyscallBarrier,
            coordinator: SyscallBarrierCoordinator,
            config: FdClassifierConfig,
            holdTimeoutMs: Int,
        ): NotifDecision {
            val isWrite = ctx.syscall in WRITE_LIKE_SYSCALLS
            val isPath = ctx.syscall in PATH_SYSCALLS
            if (!isWrite && !isPath) return NotifDecision.Continue

            val fdMeta =
                if (isWrite) {
                    val fd = ctx.args.getOrElse(0) { -1L }.toInt()
                    ctx.fdTable.inspectMetadata(fd, config)
                } else {
                    null
                }
            val payload =
                if (isWrite) {
                    NativeArena.ofConfined().use { arena ->
                        with(arena) { ctx.payloadReader.readWritePayload(Tid(ctx.tid), ctx.syscall, ctx.args) }
                    }
                } else {
                    null
                }
            val path =
                if (isPath) {
                    NativeArena.ofConfined().use { arena ->
                        with(arena) { ctx.payloadReader.readPathOperand(Tid(ctx.tid), ctx.syscall, ctx.args) }
                    }
                } else {
                    null
                }
            val tls = payload?.looksLikeTlsAppData == true
            if (tls) coordinator.recordTlsSample(true)
            val preview = payload?.previewBytes?.let { String(it, StandardCharsets.ISO_8859_1) }.orEmpty()
            val matchCtx =
                SyscallMatchContext(
                    syscallName = ctx.syscall.linuxName,
                    isWriteLike = isWrite,
                    fdMetadata = fdMeta,
                    pathOperand = path,
                    payloadPreview = preview,
                    looksLikeTlsAppData = tls,
                    stackProvider = { ActiveTaskRegistry.resolveAtFreeze(ctx.tid, captureStack = true).stackTrace },
                )
            return if (barrier.matcher.matches(matchCtx) && coordinator.onCandidateMatched(ctx.notifId, tls)) {
                NotifDecision.HoldBarrier(holdTimeoutMs)
            } else {
                NotifDecision.Continue
            }
        }

        private fun startWatchdog(
            timeoutMs: Long,
            done: CountDownLatch,
            coordinator: SyscallBarrierCoordinator,
        ): Thread =
            Thread
                .ofPlatform()
                .daemon(true)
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
    }

    private class RuntimeBarrierReleaseSink : BarrierReleaseSink {
        private val staggerThread = AtomicReference<Thread?>(null)
        private val pendingIds = AtomicReference<LongArray>(LongArray(0))
        private val cancelled = AtomicBoolean(false)

        override fun release(notifIds: LongArray) {
            TestProfilerRuntime.releaseNotifs(notifIds)
        }

        override fun scheduleStaggered(
            delayMillis: Long,
            notifIds: LongArray,
        ) {
            if (notifIds.isEmpty()) return
            TestProfilerRuntime.releaseNotifs(longArrayOf(notifIds[0]))
            if (notifIds.size == 1) return
            val rest = notifIds.copyOfRange(1, notifIds.size)
            pendingIds.set(rest)
            val thread =
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("mazewall-barrier-stagger")
                    .start { runStaggeredRelease(delayMillis, rest) }
            staggerThread.set(thread)
        }

        private fun runStaggeredRelease(
            delayMillis: Long,
            rest: LongArray,
        ) {
            for (idx in rest.indices) {
                if (delayMillis > 0L && !cancelled.get()) {
                    try {
                        Thread.sleep(delayMillis)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        TestProfilerRuntime.releaseNotifs(rest.copyOfRange(idx, rest.size))
                        return
                    }
                }
                TestProfilerRuntime.releaseNotifs(longArrayOf(rest[idx]))
            }
            pendingIds.set(LongArray(0))
        }

        fun awaitAndDrain() {
            cancelled.set(true)
            val thread = staggerThread.getAndSet(null)
            if (thread != null) {
                thread.interrupt()
                joinQuietly(thread, WATCHDOG_JOIN_MS)
            }
            val leftover = pendingIds.getAndSet(LongArray(0))
            if (leftover.isNotEmpty()) {
                TestProfilerRuntime.releaseNotifs(leftover)
            }
        }
    }
}
