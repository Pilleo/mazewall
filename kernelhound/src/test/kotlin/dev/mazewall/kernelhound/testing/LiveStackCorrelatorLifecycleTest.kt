@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.internal.testing.LiveStackCorrelator
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Collections
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.LockSupport

// @ref: docs/architecture/proposal-testing-profiler.md

class LiveStackCorrelatorLifecycleTest {
    private val releaseHooks = Collections.synchronizedList(ArrayList<CountDownLatch>())

    @AfterEach
    fun tearDown() {
        synchronized(releaseHooks) {
            for (latch in releaseHooks) {
                latch.countDown()
            }
            releaseHooks.clear()
        }
        LiveStackCorrelator.resetForTest()
    }

    @Test
    fun `16 concurrent ensureSamplerStarted callers spawn strictly one sampler thread and return identical tid`() {
        val callerCount = 16
        val barrier = CyclicBarrier(callerCount)
        val enteredTid = CountDownLatch(1)
        val releaseTid = CountDownLatch(1).also { releaseHooks += it }
        val providerCalls = AtomicInteger(0)
        val tids = Collections.synchronizedList(ArrayList<Int>())
        val failures = Collections.synchronizedList(ArrayList<Throwable>())
        val done = CountDownLatch(callerCount)

        val callers =
            List(callerCount) { idx ->
                Thread.ofPlatform().name("sampler-start-$idx").start {
                    try {
                        barrier.await(5L, TimeUnit.SECONDS)
                        val tid =
                            LiveStackCorrelator.startSamplerWithTidProvider {
                                providerCalls.incrementAndGet()
                                enteredTid.countDown()
                                releaseTid.await(5L, TimeUnit.SECONDS)
                                77_701
                            }
                        tids += tid
                    } catch (t: Error) {
                        failures += t
                        throw t
                    } catch (t: Exception) {
                        failures += t
                    } finally {
                        done.countDown()
                    }
                }
            }

        assertTrue(enteredTid.await(5L, TimeUnit.SECONDS), "Expected tidProvider to start")
        val liveSamplerCount =
            Thread
                .getAllStackTraces()
                .keys
                .count { it.name == SAMPLER_THREAD_NAME && it.isAlive }
        assertEquals(1, liveSamplerCount, "Expected strictly one live sampler thread during concurrent startup")
        releaseTid.countDown()
        assertTrue(done.await(5L, TimeUnit.SECONDS), "Expected all 16 startup callers to complete")
        callers.forEach { it.join(2_000L) }
        assertTrue(failures.isEmpty(), "Unexpected startup failures: $failures")
        assertEquals(1, providerCalls.get(), "Expected single-flight tidProvider invocation")
        assertEquals(callerCount, tids.size)
        assertTrue(tids.all { it == 77_701 }, "Expected identical tid across all callers, got: $tids")
    }

    @Test
    fun `timeout, interruption, and bounded queue saturation clean up queued requests without retaining targets`() {
        val gate = CountDownLatch(1).also { releaseHooks += it }
        val tid =
            LiveStackCorrelator.startSamplerForTest(
                tidProvider = { 88_801 },
                onBeforeTake = { gate.await(5L, TimeUnit.SECONDS) },
            )
        assertEquals(88_801, tid)

        // 1. Timeout removes request from queue.
        val timedOut = LiveStackCorrelator.captureStackTrace(Thread.currentThread(), timeoutMs = 20L)
        assertTrue(timedOut.isEmpty())
        assertEquals(0, LiveStackCorrelator.samplerQueueSize())

        // 2. Interruption removes request from queue and preserves interrupt status.
        val interruptSeen = AtomicBoolean(false)
        val interruptedResult = AtomicReference<List<StackTraceElement>?>(null)
        val interruptCaller =
            Thread.ofPlatform().name("capture-interrupt-caller").start {
                interruptedResult.set(LiveStackCorrelator.captureStackTrace(Thread.currentThread(), timeoutMs = 5_000L))
                interruptSeen.set(Thread.currentThread().isInterrupted)
            }
        assertTrue(awaitQueueSize(1, timeoutMs = 2_000L), "Expected request to enter bounded queue")
        interruptCaller.interrupt()
        interruptCaller.join(2_000L)
        assertFalse(interruptCaller.isAlive)
        assertTrue(interruptSeen.get(), "Expected InterruptedException handler to preserve interrupt flag")
        assertTrue(interruptedResult.get().orEmpty().isEmpty())
        assertEquals(0, LiveStackCorrelator.samplerQueueSize())

        // 3. Filling bounded queue (256) drops 257th call cleanly; shutdown cancels all queued callers immediately.
        val waitersDone = CountDownLatch(QUEUE_CAPACITY)
        val waiterResults = Collections.synchronizedList(ArrayList<List<StackTraceElement>>())
        val waiters =
            List(QUEUE_CAPACITY) { idx ->
                Thread.ofVirtual().name("queue-fill-$idx").start {
                    waiterResults += LiveStackCorrelator.captureStackTrace(Thread.currentThread(), timeoutMs = 5_000L)
                    waitersDone.countDown()
                }
            }
        assertTrue(awaitQueueSize(QUEUE_CAPACITY, timeoutMs = 3_000L), "Expected bounded queue to saturate at $QUEUE_CAPACITY")

        val overflowStart = System.nanoTime()
        val overflow = LiveStackCorrelator.captureStackTrace(Thread.currentThread(), timeoutMs = 5_000L)
        val overflowMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - overflowStart)
        assertTrue(overflow.isEmpty())
        assertTrue(overflowMillis < 1_000L, "Expected saturated queue offer to fail fast, took ${overflowMillis}ms")

        val shutdownStart = System.nanoTime()
        LiveStackCorrelator.stopSamplerForShutdown()
        assertTrue(waitersDone.await(2_000L, TimeUnit.MILLISECONDS), "Expected shutdown to cancel queued futures immediately")
        val shutdownMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - shutdownStart)
        assertTrue(shutdownMillis < 3_000L, "Expected shutdown cancellation well before 5s waiter timeout, took ${shutdownMillis}ms")
        waiters.forEach { it.join(2_000L) }
        assertEquals(0, LiveStackCorrelator.samplerQueueSize())
        assertEquals(QUEUE_CAPACITY, waiterResults.size)
        assertTrue(waiterResults.all { it.isEmpty() })
    }

    @Test
    fun `stopSamplerForShutdown prevents late tidProvider completion from clobbering samplerTid`() {
        val enteredTid = CountDownLatch(1)
        val releaseTid = CountDownLatch(1).also { releaseHooks += it }
        val lateTidReturned = CountDownLatch(1)
        val callerOutcome = AtomicReference<Throwable?>(null)
        val callerDone = CountDownLatch(1)

        val starter =
            Thread.ofPlatform().name("late-tid-starter").start {
                try {
                    LiveStackCorrelator.startSamplerWithTidProvider {
                        enteredTid.countDown()
                        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
                        while (System.nanoTime() < deadline && releaseTid.count > 0L) {
                            try {
                                if (releaseTid.await(25L, TimeUnit.MILLISECONDS)) break
                            } catch (_: InterruptedException) {
                                // Intentionally simulate slow native gettid() returning after shutdown timeout.
                            }
                        }
                        lateTidReturned.countDown()
                        99_901
                    }
                } catch (t: Error) {
                    callerOutcome.set(t)
                    throw t
                } catch (t: Exception) {
                    callerOutcome.set(t)
                } finally {
                    callerDone.countDown()
                }
            }

        assertTrue(enteredTid.await(5L, TimeUnit.SECONDS), "Expected slow tidProvider to enter")
        LiveStackCorrelator.stopSamplerForShutdown()
        assertTrue(callerDone.await(2L, TimeUnit.SECONDS), "Expected shutdown to unblock startup caller via cancellation")
        assertInstanceOf(CancellationException::class.java, callerOutcome.get())
        assertEquals(-1, LiveStackCorrelator.currentSamplerTidForTest())

        releaseTid.countDown()
        assertTrue(lateTidReturned.await(5L, TimeUnit.SECONDS), "Expected delayed tidProvider to finish")
        starter.join(2_000L)
        assertTrue(awaitNoAliveSamplerThread(timeoutMs = 2_000L), "Expected stale sampler thread to exit")
        assertEquals(-1, LiveStackCorrelator.currentSamplerTidForTest(), "Late tidProvider must not clobber samplerTid=-1")

        // Reusable after shutdown (shared across unit tests in the same JVM).
        assertEquals(55_501, LiveStackCorrelator.startSamplerWithTidProvider { 55_501 })
    }

    @Test
    fun `gettid failure and non-positive tid fail fast instead of hanging startup`() {
        val start = System.nanoTime()
        var thrown: ExecutionException? = null
        try {
            LiveStackCorrelator.startSamplerWithTidProvider {
                throw IllegalStateException("gettid boom")
            }
        } catch (ex: ExecutionException) {
            thrown = ex
        }
        val elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
        assertInstanceOf(IllegalStateException::class.java, thrown?.cause)
        assertEquals("gettid boom", thrown?.cause?.message)
        assertTrue(elapsedMillis < 2_000L, "Expected fast failure instead of 5s hang, took ${elapsedMillis}ms")
        assertEquals(-1, LiveStackCorrelator.currentSamplerTidForTest())

        var invalidTidFailure: ExecutionException? = null
        try {
            LiveStackCorrelator.startSamplerWithTidProvider { 0 }
        } catch (ex: ExecutionException) {
            invalidTidFailure = ex
        }
        assertInstanceOf(IllegalStateException::class.java, invalidTidFailure?.cause)
        assertEquals(-1, LiveStackCorrelator.currentSamplerTidForTest())

        // Failed attempts must clear state so a subsequent start succeeds.
        assertEquals(66_601, LiveStackCorrelator.startSamplerWithTidProvider { 66_601 })
    }

    @Test
    fun `housekeeping comm regex matches numbered Loom Read-Poller and Write-Poller threads`() {
        assertTrue(LiveStackCorrelator.isHousekeepingComm("MasterPoller"))
        assertTrue(LiveStackCorrelator.isHousekeepingComm("Read-Poller"))
        assertTrue(LiveStackCorrelator.isHousekeepingComm("Read-Poller-0"))
        assertTrue(LiveStackCorrelator.isHousekeepingComm("Write-Poller"))
        assertTrue(LiveStackCorrelator.isHousekeepingComm("Write-Poller-1"))
        assertTrue(LiveStackCorrelator.isHousekeepingComm("VM Periodic Tas"))
        assertFalse(LiveStackCorrelator.isHousekeepingComm("worker-VM Periodic"))
        assertFalse(LiveStackCorrelator.isHousekeepingComm("worker-Read-Poller-0"))
        assertFalse(LiveStackCorrelator.isHousekeepingComm("Read-Poller-user"))
        assertFalse(LiveStackCorrelator.isHousekeepingComm("Write-Poller-custom"))
        assertFalse(LiveStackCorrelator.isHousekeepingComm("app-http-1"))
    }

    private fun awaitQueueSize(
        expected: Int,
        timeoutMs: Long,
    ): Boolean {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        while (System.nanoTime() < deadline) {
            if (LiveStackCorrelator.samplerQueueSize() == expected) return true
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1L))
        }
        return LiveStackCorrelator.samplerQueueSize() == expected
    }

    private fun awaitNoAliveSamplerThread(timeoutMs: Long): Boolean {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        while (System.nanoTime() < deadline) {
            val alive =
                Thread
                    .getAllStackTraces()
                    .keys
                    .any { it.name == SAMPLER_THREAD_NAME && it.isAlive }
            if (!alive) return true
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(2L))
        }
        return Thread
            .getAllStackTraces()
            .keys
            .none { it.name == SAMPLER_THREAD_NAME && it.isAlive }
    }

    private companion object {
        const val SAMPLER_THREAD_NAME = "mazewall-test-stack-sampler"
        const val QUEUE_CAPACITY = 256
    }
}
