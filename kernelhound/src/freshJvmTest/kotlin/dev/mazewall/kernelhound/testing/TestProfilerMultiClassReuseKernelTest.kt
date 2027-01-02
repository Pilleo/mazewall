@file:OptIn(
    dev.mazewall.enforcer.api.MazewallExperimental::class,
    dev.mazewall.platform.lifecycle.MazewallInternal::class,
)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.BaseIntegrationTest
import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.NeedsFreshJvm
import dev.mazewall.kernelhound.api.DiskPolicy
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.KernelHound
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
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
import java.util.concurrent.CopyOnWriteArrayList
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
        assertEquals(listOf("first", "reset", "second"), ReuseState.events.toList())
        assertEquals(currentPid, ReuseState.firstPid.get())
        assertEquals(currentPid, ReuseState.secondPid.get())
        assertFalse(TestProfilerRuntime.hasLiveSession(), "Expected TestProfilerTestPlanCleanupListener to tear down session")

        val postPlanSpec =
            IoBoundarySpec
                .builder()
                .scopeName("post-plan-must-fail")
                .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                .orphanWindow(Duration.ZERO)
                .build()
        assertThrows<IllegalStateException> {
            KernelHound.assertIoBoundary(postPlanSpec) { }
        }
        assertThrows<IllegalStateException> {
            KernelHound.resetToIdle()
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
        val events: CopyOnWriteArrayList<String> = CopyOnWriteArrayList()
        val firstPid: AtomicLong = AtomicLong(-1L)
        val secondPid: AtomicLong = AtomicLong(-1L)

        fun reset() {
            events.clear()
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
                    .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                assertEquals(42, 40 + 2)
            }
            ReuseState.firstPid.set(ProcessHandle.current().pid())
            ReuseState.events.add("first")
        }

        companion object {
            @JvmStatic
            @AfterAll
            fun resetBetweenClasses() {
                KernelHound.resetToIdle()
                ReuseState.events.add("reset")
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
                    .diskPolicy(DiskPolicy.Forbidden(ignoreClasspathJars = true))
                    .orphanWindow(Duration.ZERO)
                    .build()
            KernelHound.assertIoBoundary(spec) {
                assertEquals(55, (1..10).sum())
            }
            ReuseState.secondPid.set(ProcessHandle.current().pid())
            ReuseState.events.add("second")
        }
    }
}
