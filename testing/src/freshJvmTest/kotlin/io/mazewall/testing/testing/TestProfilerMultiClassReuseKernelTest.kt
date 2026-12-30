@file:OptIn(
    io.mazewall.enforcer.api.MazewallExperimental::class,
    io.mazewall.platform.lifecycle.MazewallInternal::class,
)

package io.mazewall.testing.testing

import io.mazewall.enforcer.api.BaseIntegrationTest
import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.NeedsFreshJvm
import io.mazewall.testing.api.IoBoundarySpec
import io.mazewall.testing.api.TestProfiler
import io.mazewall.testing.internal.testing.TestProfilerRuntime
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.platform.engine.discovery.DiscoverySelectors.selectClass
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder.request
import org.junit.platform.launcher.core.LauncherFactory
import org.junit.platform.launcher.listeners.SummaryGeneratingListener
import java.io.PrintWriter
import java.io.StringWriter
import java.time.Duration
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

@NeedsFreshJvm
class TestProfilerMultiClassReuseKernelTest : BaseIntegrationTest() {
    @Test
    fun `two test classes reuse one supervisor session with resetToIdle and tear down automatically at testPlanExecutionFinished`() {
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "multiClassReuseBody")
    }

    fun multiClassReuseBody() {
        // TestSupervisorDaemonMain stays alive via ParentPidfd until JVM exit so the TSYNC filter never sees ENOSYS.
        val prevDescendants = System.getProperty("mazewall.leakAudit.descendants")
        val prevThreads = System.getProperty("mazewall.leakAudit.threads")
        System.setProperty("mazewall.leakAudit.descendants", "false")
        System.setProperty("mazewall.leakAudit.threads", "true")
        ReuseState.reset()
        val summaryListener = SummaryGeneratingListener()
        try {
            LauncherFactory.openSession().use { session ->
                session.launcher.registerTestExecutionListeners(summaryListener)
                val discovery =
                    request()
                        .selectors(
                            selectClass(FirstClassFixture::class.java),
                            selectClass(SecondClassFixture::class.java),
                        ).build()
                session.launcher.execute(discovery)
            }
        } finally {
            restoreProperty("mazewall.leakAudit.descendants", prevDescendants)
            restoreProperty("mazewall.leakAudit.threads", prevThreads)
        }

        val summary = summaryListener.summary
        val failureDetails =
            if (summary.failures.isNotEmpty() || summary.testsAbortedCount > 0L || summary.testsSkippedCount > 0L) {
                val sw = StringWriter()
                PrintWriter(sw).use { pw ->
                    summary.printTo(pw)
                    summary.printFailuresTo(pw)
                }
                sw.toString()
            } else {
                ""
            }
        assertEquals(0L, summary.totalFailureCount, "Fixture failures:\n$failureDetails")
        assertEquals(2L, summary.testsSucceededCount, "Expected 2 fixture tests to succeed:\n$failureDetails")

        val currentPid = ProcessHandle.current().pid()
        assertTrue(ReuseState.firstRan.get(), "Expected FirstClassFixture to execute")
        assertTrue(ReuseState.secondRan.get(), "Expected SecondClassFixture to execute")
        assertTrue(ReuseState.firstResetCalled.get(), "Expected FirstClassFixture @AfterAll to call resetToIdle()")
        assertEquals(currentPid, ReuseState.firstPid.get())
        assertEquals(currentPid, ReuseState.secondPid.get())
        assertFalse(TestProfilerRuntime.hasLiveSession(), "Expected TestProfilerTestPlanCleanupListener to tear down session")

        val postPlanSpec =
            IoBoundarySpec
                .builder()
                .scopeName("post-plan-must-fail")
                .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                .orphanWindow(Duration.ZERO)
                .build()
        assertThrows<IllegalStateException> {
            TestProfiler.assertIoBoundary(postPlanSpec) { }
        }
        assertThrows<IllegalStateException> {
            TestProfiler.resetToIdle()
        }
    }

    private fun restoreProperty(
        key: String,
        previous: String?,
    ) {
        if (previous == null) {
            System.clearProperty(key)
        } else {
            System.setProperty(key, previous)
        }
    }

    object ReuseState {
        val firstRan: AtomicBoolean = AtomicBoolean(false)
        val firstResetCalled: AtomicBoolean = AtomicBoolean(false)
        val secondRan: AtomicBoolean = AtomicBoolean(false)
        val firstPid: AtomicLong = AtomicLong(-1L)
        val secondPid: AtomicLong = AtomicLong(-1L)

        fun reset() {
            firstRan.set(false)
            firstResetCalled.set(false)
            secondRan.set(false)
            firstPid.set(-1L)
            secondPid.set(-1L)
        }
    }

    class FirstClassFixture {
        @Test
        fun runsFirstBoundaryCheck() {
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("multi-class-reuse-first")
                    .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            TestProfiler.assertIoBoundary(spec) {
                assertEquals(42, 40 + 2)
            }
            ReuseState.firstPid.set(ProcessHandle.current().pid())
            ReuseState.firstRan.set(true)
        }

        companion object {
            @JvmStatic
            @AfterAll
            fun resetBetweenClasses() {
                TestProfiler.resetToIdle()
                ReuseState.firstResetCalled.set(true)
            }
        }
    }

    class SecondClassFixture {
        @Test
        fun runsSecondBoundaryCheckWithoutCallingShutdown() {
            assertTrue(TestProfilerRuntime.hasLiveSession(), "Expected supervisor session to stay live after resetToIdle()")
            val spec =
                IoBoundarySpec
                    .builder()
                    .scopeName("multi-class-reuse-second")
                    .forbidDiskIo(enabled = true, ignoreClasspathJars = true)
                    .orphanWindow(Duration.ZERO)
                    .build()
            TestProfiler.assertIoBoundary(spec) {
                assertEquals(55, (1..10).sum())
            }
            ReuseState.secondPid.set(ProcessHandle.current().pid())
            ReuseState.secondRan.set(true)
        }
    }
}
