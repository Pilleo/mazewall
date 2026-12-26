@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.enforcer.api.UnsupportedPlatformException
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.profiler.api.OnUnsupportedPlatform
import io.mazewall.profiler.internal.testing.ActiveTaskRegistry
import io.mazewall.profiler.internal.testing.LiveStackCorrelator
import io.mazewall.profiler.internal.testing.TestProfilerRuntime
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.opentest4j.TestAbortedException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class LiveStackCorrelatorTest {
    @Test
    fun `correlates active VirtualThread in RUNNABLE state while ignoring parked sibling and distinct unmapped tid`() {
        ActiveTaskRegistry.clearForTest()
        val parkedEntered = CountDownLatch(1)
        val releaseParked = CountDownLatch(1)
        val activeReady = CountDownLatch(1)
        val stopActive = AtomicBoolean(false)
        val parkedId = AtomicLong(-1L)
        val activeId = AtomicLong(-1L)
        val activeCarrierTid = AtomicInteger(-1)

        val scope = ActiveTaskRegistry.openScope()
        val parked =
            Thread.ofVirtual().name("parked-vt").start {
                parkedId.set(Thread.currentThread().threadId())
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    parkedEntered.countDown()
                    releaseParked.await(5L, TimeUnit.SECONDS)
                }
            }
        val active =
            Thread.ofVirtual().name("active-vt").start {
                activeId.set(Thread.currentThread().threadId())
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    activeCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    activeReady.countDown()
                    while (!stopActive.get()) {
                        Thread.onSpinWait()
                    }
                }
            }

        try {
            assertTrue(parkedEntered.await(5L, TimeUnit.SECONDS))
            assertTrue(activeReady.await(5L, TimeUnit.SECONDS))
            awaitParkedState(parked)

            val correlation = ActiveTaskRegistry.resolveAtFreeze(tid = activeCarrierTid.get(), osThreadNameOverride = "ForkJoinPool-1-")
            assertTrue(correlation.isTaskActive)
            assertTrue(correlation.isVirtual)
            assertEquals(activeId.get(), correlation.logicalThreadId)
            assertEquals("active-vt", correlation.threadName)
            assertEquals(scope.scopeId, correlation.scopeId)
            assertTrue(correlation.stackTrace.isNotEmpty())

            // Unregistered sibling carrier sharing the truncated 15-char comm MUST NOT steal active-vt's correlation.
            val stolen = ActiveTaskRegistry.resolveAtFreeze(tid = 999_999, osThreadNameOverride = "ForkJoinPool-1-")
            assertFalse(stolen.isTaskActive)
        } finally {
            stopActive.set(true)
            releaseParked.countDown()
            parked.join(5000L)
            active.join(5000L)
            scope.close()
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }

        val afterClose = ActiveTaskRegistry.resolveAtFreeze(tid = activeCarrierTid.get(), osThreadNameOverride = "ForkJoinPool-1-")
        assertFalse(afterClose.isTaskActive)
    }

    @Test
    fun `checkPlatformGate respects SKIP_NON_LINUX_FAIL_LINUX, SKIP_ALWAYS, and FAIL_ALWAYS`() {
        assertThrows(TestAbortedException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = false,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertThrows(UnsupportedKernelFeatureException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = true,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertThrows(TestAbortedException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.SKIP_ALWAYS,
                isLinux = true,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertThrows(UnsupportedPlatformException::class.java) {
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = false,
                supported = false,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            )
        }
        assertTrue(
            TestProfilerRuntime.evaluateFeatureGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = true,
                supported = true,
                featureMessage = "SECCOMP_RET_USER_NOTIF",
            ),
        )
    }

    @Test
    fun `truncated ForkJoinPool comm match does not poison CarrierDirectory for later tids`() {
        ActiveTaskRegistry.clearForTest()
        val scope = ActiveTaskRegistry.openScope()
        val firstCarrierTid = AtomicInteger(-1)
        val migratedReady = CountDownLatch(1)
        val entered = CountDownLatch(1)
        val releaseVt = CountDownLatch(1)
        val stopAll = AtomicBoolean(false)
        val migratedCarrierTid = AtomicInteger(-1)

        val vt =
            Thread.ofVirtual().name("migrating-vt").start {
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    firstCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    entered.countDown()
                    releaseVt.await(5L, TimeUnit.SECONDS)
                    migratedCarrierTid.set(
                        LinuxNative
                            .snapshot()
                            .process
                            .gettid()
                            .value,
                    )
                    migratedReady.countDown()
                    while (!stopAll.get()) {
                        Thread.onSpinWait()
                    }
                }
            }
        val blockers = ArrayList<Thread>()
        try {
            assertTrue(entered.await(5L, TimeUnit.SECONDS))
            awaitParkedState(vt)
            val blockerCount = Runtime.getRuntime().availableProcessors().coerceAtLeast(2)
            val blockersReady = CountDownLatch(blockerCount)
            // Pin available ForkJoinPool carriers long enough to push vt onto a fresh unmapped carrier if possible.
            repeat(blockerCount) { idx ->
                blockers +=
                    Thread.ofVirtual().name("carrier-pin-$idx").start {
                        val tid =
                            LinuxNative
                                .snapshot()
                                .process
                                .gettid()
                                .value
                        blockersReady.countDown()
                        if (tid == firstCarrierTid.get()) {
                            while (!stopAll.get()) Thread.onSpinWait()
                        }
                    }
            }
            assertTrue(blockersReady.await(5L, TimeUnit.SECONDS))
            releaseVt.countDown()
            assertTrue(migratedReady.await(5L, TimeUnit.SECONDS))
            if (migratedCarrierTid.get() != firstCarrierTid.get()) {
                val firstProbe = ActiveTaskRegistry.resolveAtFreeze(tid = 888_881, osThreadNameOverride = "ForkJoinPool-1-", captureStack = false)
                assertTrue(firstProbe.isTaskActive)
                // Because "ForkJoinPool-1-" is truncated, tid 888_881 must NOT have poisoned CarrierDirectory against tid 888_882.
                val secondProbe = ActiveTaskRegistry.resolveAtFreeze(tid = 888_882, osThreadNameOverride = "ForkJoinPool-1-", captureStack = false)
                assertTrue(secondProbe.isTaskActive)
            }
        } finally {
            stopAll.set(true)
            releaseVt.countDown()
            vt.join(5_000L)
            blockers.forEach { it.join(5_000L) }
            scope.close()
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `LiveStackCorrelator parses carrier names, reads task comm, discovers housekeeping tids, and manages sampler lifecycle`() {
        assertEquals("ForkJoinPool-1-worker-2", LiveStackCorrelator.parseCarrierName("VirtualThread[#42,vt]/runnable@ForkJoinPool-1-worker-2"))
        assertEquals(null, LiveStackCorrelator.parseCarrierName("VirtualThread[#42,vt]/waiting"))
        assertEquals(null, LiveStackCorrelator.parseCarrierName("VirtualThread[#42,vt]/runnable@"))
        assertEquals(null, LiveStackCorrelator.readOsThreadComm(0))
        assertEquals(null, LiveStackCorrelator.readOsThreadComm(999_999_999))
        val selfTid =
            LinuxNative
                .snapshot()
                .process
                .gettid()
                .value
        assertTrue(!LiveStackCorrelator.readOsThreadComm(selfTid).isNullOrEmpty())
        assertTrue(LiveStackCorrelator.discoverJvmHousekeepingTids().isNotEmpty())
        assertTrue(LiveStackCorrelator.captureStackTrace(null).isEmpty())
        val samplerTid = LiveStackCorrelator.ensureSamplerStarted()
        assertTrue(samplerTid > 0)
        assertEquals(samplerTid, LiveStackCorrelator.ensureSamplerStarted())
        assertTrue(LiveStackCorrelator.captureStackTrace(Thread.currentThread()).isNotEmpty())
        LiveStackCorrelator.stopSamplerForShutdown()
    }

    private fun awaitParkedState(thread: Thread) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L)
        while (System.nanoTime() < deadline) {
            val state = thread.state
            if (state == Thread.State.WAITING || state == Thread.State.TIMED_WAITING) return
            Thread.onSpinWait()
        }
    }
}
