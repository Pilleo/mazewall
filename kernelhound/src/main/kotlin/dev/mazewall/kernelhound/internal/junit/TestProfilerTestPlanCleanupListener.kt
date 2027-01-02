package dev.mazewall.kernelhound.internal.junit

import dev.mazewall.kernelhound.internal.testing.ResilienceSuiteRecorder
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.platform.lifecycle.MazewallInternal
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.TestPlan

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Automatically transitions any live `KernelHound` supervisor session into pass-through mode
 * when a JUnit Platform [TestPlan] finishes, before `LauncherSessionListener.launcherSessionClosed`
 * runs leak checks.
 *
 * Registered via `META-INF/services/org.junit.platform.launcher.TestExecutionListener` with no
 * JPMS `provides` clause so `org.junit.platform.launcher` stays `compileOnly` / `requires static`.
 */
@MazewallInternal
public class TestProfilerTestPlanCleanupListener internal constructor(
    private val onTestPlanFinished: () -> Unit,
) : TestExecutionListener {
    public constructor() : this(onTestPlanFinished = {
        val _ = TestProfilerRuntime.shutdownIfStarted()
        val _ = ResilienceSuiteRecorder.flushIfConfigured()
    })

    override fun testPlanExecutionFinished(testPlan: TestPlan) {
        onTestPlanFinished()
    }
}
