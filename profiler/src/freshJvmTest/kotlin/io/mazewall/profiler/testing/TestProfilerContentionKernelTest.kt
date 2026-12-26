@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.profiler.api.MazewallAssertionError
import io.mazewall.profiler.api.TestProfiler
import io.mazewall.profiler.api.ViolationRule
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.concurrent.atomic.LongAdder
import java.util.concurrent.locks.ReentrantLock

@NeedsFreshJvm
class TestProfilerContentionKernelTest : BaseIntegrationTest() {
    @Test
    fun `8-worker burst trips futex contention budget on contended ReentrantLock while lock-free LongAdder passes`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "contentionBody")
    }

    fun contentionBody() {
        try {
            val lock = ReentrantLock()
            val budget = 25L
            val err =
                assertThrows<MazewallAssertionError> {
                    TestProfiler.assertContentionBudget(
                        workers = 8,
                        warmupIterations = 2,
                        measuredIterations = 1,
                        maxFutexWaits = budget,
                    ) { _ ->
                        repeat(200) {
                            lock.lock()
                            try {
                                spinNanos(10_000L)
                            } finally {
                                lock.unlock()
                            }
                        }
                    }
                }
            assertTrue(
                err.violations.any { it.rule == ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED },
                "Expected FUTEX_CONTENTION_BUDGET_EXCEEDED in ${err.message}",
            )

            val adder = LongAdder()
            val clean =
                TestProfiler.assertContentionBudget(
                    workers = 8,
                    warmupIterations = 2,
                    measuredIterations = 1,
                    maxFutexWaits = budget,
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
            TestProfiler.shutdown()
        }
    }

    private fun spinNanos(durationNanos: Long) {
        val end = System.nanoTime() + durationNanos
        while (System.nanoTime() < end) {
            Thread.onSpinWait()
        }
    }
}
