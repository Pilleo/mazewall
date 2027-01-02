@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.ContentionBudgetResult
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.IntThrowingConsumer
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import java.lang.management.ManagementFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Executes warmed concurrent worker bursts under zero-IPC BPF-filtered `futex` counting.
 *
 * Uses pure user-space spin gates (`AtomicInteger` / `AtomicBoolean` / `Thread.onSpinWait`) between
 * warmup, measurement, and daemon counter query so barrier parking never pollutes `futexWaitCount`.
 */
internal object ContentionBudgetRunner {
    private const val PHASE_TIMEOUT_SECONDS = 30L
    private const val WORKER_JOIN_MILLIS = 5_000L
    private const val NANOS_PER_MILLI = 1_000_000.0

    fun execute(
        spec: ContentionBudgetSpec,
        work: IntThrowingConsumer,
    ): ContentionBudgetResult = executeWithRuntime(spec, work)

    internal fun executeWithRuntime(
        spec: ContentionBudgetSpec,
        work: IntThrowingConsumer,
        runExclusive: (() -> ContentionBudgetResult) -> ContentionBudgetResult = { TestProfilerRuntime.withExclusiveScope(it) },
        updateMode: (Int, Boolean, Boolean) -> Unit = TestProfilerRuntime::updateCurrentScopeMode,
        queryCounts: (List<Int>) -> Map<Int, Long> = TestProfilerRuntime::queryFutexCounts,
    ): ContentionBudgetResult =
        runExclusive {
            val state = BurstState(spec.workers)
            val threads = startWorkers(spec, work, state)
            val counts: Map<Int, Long>
            try {
                updateMode(0, false, false)
                state.awaitStarted()
                state.advance(BurstPhase.Starting, BurstPhase.Warmup)
                state.awaitReadyForMeasured()
                updateMode(TestProfilerRuntime.RULE_CONTENTION, false, true)
                state.advance(BurstPhase.Warmup, BurstPhase.Measured)
                state.awaitFinishedMeasured()
                updateMode(0, false, false)
                counts = queryCounts(state.workerTids.toList())
                state.advance(BurstPhase.Measured, BurstPhase.Done)
            } finally {
                state.releaseAll()
                updateMode(0, false, false)
                joinAll(threads)
            }
            state.failureOrNull()?.let { throw it }
            buildAndVerifyResult(spec, state, counts)
        }

    private fun startWorkers(
        spec: ContentionBudgetSpec,
        work: IntThrowingConsumer,
        state: BurstState,
    ): List<Thread> {
        val threadMx = ManagementFactory.getThreadMXBean()
        val cpuSupported = threadMx.isCurrentThreadCpuTimeSupported
        return List(spec.workers) { idx ->
            Thread
                .ofPlatform()
                .daemon(true)
                .name("mazewall-contention-worker-$idx")
                .start { runWorker(idx, spec, work, state, threadMx, cpuSupported) }
        }
    }

    // SUPPRESSION-RATIONALE: [daemon-boundary] Worker thread must capture any failure and wake coordinator instead of stranding the burst.
    @Suppress("TooGenericExceptionCaught")
    private fun runWorker(
        idx: Int,
        spec: ContentionBudgetSpec,
        work: IntThrowingConsumer,
        state: BurstState,
        threadMx: java.lang.management.ThreadMXBean,
        cpuSupported: Boolean,
    ) {
        try {
            state.workerTids[idx] =
                LinuxNative
                    .snapshot()
                    .process
                    .gettid()
                    .value
            state.workersStarted.incrementAndGet()
            if (!state.awaitPhase(BurstPhase.Warmup)) return
            repeat(spec.warmupIterations) { work.accept(idx) }
            state.readyForMeasured.incrementAndGet()
            if (!state.awaitPhase(BurstPhase.Measured)) return
            val cpuStart = if (cpuSupported) threadMx.currentThreadCpuTime else 0L
            val wallStart = System.nanoTime()
            repeat(spec.measuredIterations) { work.accept(idx) }
            state.wallNanos[idx] = (System.nanoTime() - wallStart).coerceAtLeast(0L)
            state.cpuNanos[idx] = if (cpuSupported) (threadMx.currentThreadCpuTime - cpuStart).coerceAtLeast(0L) else 0L
            state.finishedMeasured.incrementAndGet()
            val _ = state.awaitPhase(BurstPhase.Done)
        } catch (t: Error) {
            state.recordFailure(t)
            throw t
        } catch (t: Exception) {
            state.recordFailure(t)
        }
    }

    private fun buildAndVerifyResult(
        spec: ContentionBudgetSpec,
        state: BurstState,
        counts: Map<Int, Long>,
    ): ContentionBudgetResult {
        val perWorker = LinkedHashMap<Int, Long>(spec.workers)
        var totalWaits = 0L
        var totalWall = 0L
        var totalCpu = 0L
        for (idx in 0 until spec.workers) {
            val tid = state.workerTids[idx]
            val waits = counts[tid] ?: 0L
            perWorker[tid] = waits
            totalWaits += waits
            totalWall += state.wallNanos[idx]
            totalCpu += state.cpuNanos[idx]
        }
        val result = ContentionBudgetResult(totalWaits, perWorker, totalWall, totalCpu)
        if (totalWaits > spec.maxFutexWaits) {
            val arch = Arch.current()
            val perWorkerSummary =
                perWorker.entries.joinToString(separator = ", ", prefix = "[", postfix = "]") { (tid, waits) ->
                    "tid-$tid:$waits"
                }
            val detail =
                "Observed $totalWaits contended futex wait(s) across ${spec.workers} workers " +
                    "(budget=${spec.maxFutexWaits}, wall=${formatMs(totalWall)}ms, " +
                    "cpu=${formatMs(totalCpu)}ms, estOffCpu=${formatMs(result.estimatedOffCpuNanos)}ms, " +
                    "perWorker=$perWorkerSummary)"
            val violation =
                KernelViolation(
                    rule = ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED,
                    syscallName = Syscall.FUTEX.linuxName,
                    syscallNumber = Syscall.FUTEX.numberFor(arch),
                    thread =
                        ViolationThread(
                            tid =
                                LinuxNative
                                    .snapshot()
                                    .process
                                    .gettid()
                                    .value,
                            logicalThreadId = Thread.currentThread().threadId(),
                            threadName = Thread.currentThread().name,
                            isVirtualThread = Thread.currentThread().isVirtual,
                        ),
                    timing = ViolationTiming(offsetMillis = totalWall / NANOS_PER_MILLI, afterScopeClose = false),
                    fdMetadata = null,
                    detail = detail,
                    stackTrace = emptyList(),
                )
            throw MazewallAssertionError(spec.scopeName, listOf(violation))
        }
        return result
    }

    private fun formatMs(nanos: Long): String = "%.2f".format(java.util.Locale.ROOT, nanos / NANOS_PER_MILLI)

    private fun joinAll(threads: List<Thread>) {
        for (thread in threads) {
            try {
                thread.join(WORKER_JOIN_MILLIS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private sealed interface BurstPhase {
        data object Starting : BurstPhase

        data object Warmup : BurstPhase

        data object Measured : BurstPhase

        data object Done : BurstPhase

        class Aborted(
            val cause: Throwable,
        ) : BurstPhase
    }

    private class BurstState(
        private val workers: Int,
    ) {
        val workerTids = IntArray(workers)
        val wallNanos = LongArray(workers)
        val cpuNanos = LongArray(workers)
        val workersStarted = AtomicInteger(0)
        val readyForMeasured = AtomicInteger(0)
        val finishedMeasured = AtomicInteger(0)
        private val phase = AtomicReference<BurstPhase>(BurstPhase.Starting)

        fun recordFailure(error: Throwable) {
            val _ = phase.updateAndGet { current -> if (current is BurstPhase.Aborted) current else BurstPhase.Aborted(error) }
        }

        fun failureOrNull(): Throwable? =
            when (val current = phase.get()) {
                is BurstPhase.Aborted -> current.cause
                BurstPhase.Starting, BurstPhase.Warmup, BurstPhase.Measured, BurstPhase.Done -> null
            }

        fun advance(
            expected: BurstPhase,
            next: BurstPhase,
        ) {
            while (true) {
                val current = phase.get()
                if (current is BurstPhase.Aborted) return
                if (current === expected) {
                    if (phase.compareAndSet(expected, next)) return
                } else {
                    error("Invalid BurstPhase transition: expected=$expected, actual=$current, target=$next")
                }
            }
        }

        fun awaitPhase(target: BurstPhase): Boolean {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(PHASE_TIMEOUT_SECONDS)
            while (System.nanoTime() < deadline) {
                when (phase.get()) {
                    target -> return true
                    is BurstPhase.Aborted, BurstPhase.Done -> return false
                    BurstPhase.Starting, BurstPhase.Warmup, BurstPhase.Measured -> Thread.onSpinWait()
                }
            }
            return false
        }

        fun awaitStarted() {
            awaitCount(workersStarted, "worker startup")
        }

        fun awaitReadyForMeasured() {
            awaitCount(readyForMeasured, "warmup completion")
        }

        fun awaitFinishedMeasured() {
            awaitCount(finishedMeasured, "measured burst completion")
        }

        fun releaseAll() {
            val _ = phase.updateAndGet { current -> if (current is BurstPhase.Aborted) current else BurstPhase.Done }
        }

        private fun awaitCount(
            counter: AtomicInteger,
            phaseName: String,
        ) {
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(PHASE_TIMEOUT_SECONDS)
            while (counter.get() < workers && phase.get() !is BurstPhase.Aborted && System.nanoTime() < deadline) {
                Thread.onSpinWait()
            }
            if (phase.get() is BurstPhase.Aborted) return
            if (counter.get() < workers) {
                val timeoutError = IllegalStateException("Timed out waiting for $phaseName (${counter.get()}/$workers workers)")
                recordFailure(timeoutError)
                throw timeoutError
            }
        }
    }
}
