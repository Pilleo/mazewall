@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.ContentionBudgetResult
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.LongAdder
import java.util.concurrent.locks.ReentrantLock
import kotlin.test.fail

@NeedsFreshJvm
class TestProfilerContentionKernelTest : BaseIntegrationTest() {
    @Test
    fun `8-worker burst trips futex contention budget on contended ReentrantLock while lock-free LongAdder passes`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "contentionBody")
    }

    fun contentionBody() {
        try {
            // Fair lock forbids non-fair barging when FUTEX_WAKE bypasses seccomp while FUTEX_WAIT pays USER_NOTIF overhead.
            val lock = ReentrantLock(true)
            val budget = 25L
            val err = expectContendedBudgetExceeded(lock, budget)
            assertTrue(
                err.violations.any { it.rule == ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED },
                "Expected FUTEX_CONTENTION_BUDGET_EXCEEDED in ${err.message}",
            )

            val adder = LongAdder()
            val clean =
                KernelHound.assertContentionBudget(
                    ContentionBudgetSpec
                        .builder()
                        .workers(8)
                        .warmupIterations(2)
                        .measuredIterations(1)
                        .maxFutexWaits(budget)
                        .build(),
                ) { _ ->
                    repeat(200) {
                        adder.increment()
                    }
                }
            assertNotNull(clean)
            assertTrue(clean!!.futexWaitCount <= budget, "Expected <= $budget futex waits for LongAdder, got ${clean.futexWaitCount} (${clean.perWorkerFutexWaits})")
            assertTrue(clean.totalWallTimeNanos > 0L)
            assertEquals(8 * 3 * 200L, adder.sum())
        } finally {
            KernelHound.shutdown()
        }
    }

    private fun expectContendedBudgetExceeded(
        lock: ReentrantLock,
        budget: Long,
    ): MazewallAssertionError {
        val unexpected =
            try {
                runContendedLockBurst(lock, budget)
            } catch (err: MazewallAssertionError) {
                return err
            }
        val detail =
            if (unexpected == null) {
                "null result (platform skipped)"
            } else {
                "futexWaitCount=${unexpected.futexWaitCount}, perWorkerFutexWaits=${unexpected.perWorkerFutexWaits}, " +
                    "totalWallTimeNanos=${unexpected.totalWallTimeNanos}"
            }
        fail("Expected MazewallAssertionError (> $budget futex waits), but burst passed with $detail")
    }

    private fun runContendedLockBurst(
        lock: ReentrantLock,
        budget: Long,
    ): ContentionBudgetResult? {
        val burstIterations = 200
        val holdNanos = 50_000L
        return KernelHound.assertContentionBudget(
            ContentionBudgetSpec
                .builder()
                .workers(8)
                .warmupIterations(2)
                .measuredIterations(1)
                .maxFutexWaits(budget)
                .build(),
        ) { _ ->
            repeat(burstIterations) {
                lock.lock()
                try {
                    spinNanos(durationNanos = holdNanos)
                } finally {
                    lock.unlock()
                }
            }
        }
    }

    private fun spinNanos(durationNanos: Long) {
        val end = System.nanoTime() + durationNanos
        while (System.nanoTime() < end) {
            Thread.onSpinWait()
        }
    }
}
