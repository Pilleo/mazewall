@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.testing

import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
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
import java.util.concurrent.atomic.AtomicLong

class LiveStackCorrelatorTest {
    @Test
    fun `correlates active VirtualThread in RUNNABLE state while ignoring parked sibling VirtualThreads`() {
        ActiveTaskRegistry.clearForTest()
        val parkedEntered = CountDownLatch(1)
        val releaseParked = CountDownLatch(1)
        val activeReady = CountDownLatch(1)
        val stopActive = AtomicBoolean(false)
        val parkedId = AtomicLong(-1L)
        val activeId = AtomicLong(-1L)

        val scope = ActiveTaskRegistry.openScope(captureChildTasks = true)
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
                    activeReady.countDown()
                    while (!stopActive.get()) {
                        Thread.onSpinWait()
                    }
                }
            }

        try {
            assertTrue(parkedEntered.await(5L, TimeUnit.SECONDS))
            assertTrue(activeReady.await(5L, TimeUnit.SECONDS))
            Thread.sleep(20L)

            val correlation = ActiveTaskRegistry.resolveAtFreeze(tid = 999_999, osThreadNameOverride = "ForkJoinPool-1-")
            assertTrue(correlation.isTaskActive)
            assertTrue(correlation.isVirtual)
            assertEquals(activeId.get(), correlation.logicalThreadId)
            assertEquals("active-vt", correlation.threadName)
            assertEquals(scope.scopeId, correlation.scopeId)
            assertTrue(correlation.stackTrace.isNotEmpty())
        } finally {
            stopActive.set(true)
            releaseParked.countDown()
            parked.join(5000L)
            active.join(5000L)
            scope.close()
            LiveStackCorrelator.stopSamplerForShutdown()
            ActiveTaskRegistry.clearForTest()
        }

        val afterClose = ActiveTaskRegistry.resolveAtFreeze(tid = 999_999, osThreadNameOverride = "ForkJoinPool-1-")
        assertFalse(afterClose.isTaskActive)
    }

    @Test
    fun `checkPlatformGate respects SKIP_NON_LINUX_FAIL_LINUX, SKIP_ALWAYS, and FAIL_ALWAYS`() {
        assertThrows(TestAbortedException::class.java) {
            TestProfilerRuntime.evaluatePlatformGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = false,
                userNotifSupported = false,
            )
        }
        assertThrows(UnsupportedKernelFeatureException::class.java) {
            TestProfilerRuntime.evaluatePlatformGate(
                policy = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX,
                isLinux = true,
                userNotifSupported = false,
            )
        }
        assertThrows(TestAbortedException::class.java) {
            TestProfilerRuntime.evaluatePlatformGate(
                policy = OnUnsupportedPlatform.SKIP_ALWAYS,
                isLinux = true,
                userNotifSupported = false,
            )
        }
        assertThrows(io.mazewall.enforcer.api.UnsupportedPlatformException::class.java) {
            TestProfilerRuntime.evaluatePlatformGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = false,
                userNotifSupported = false,
            )
        }
        assertTrue(
            TestProfilerRuntime.evaluatePlatformGate(
                policy = OnUnsupportedPlatform.FAIL_ALWAYS,
                isLinux = true,
                userNotifSupported = true,
            ),
        )
    }
}
