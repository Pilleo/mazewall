package dev.mazewall.testing.internal.junit

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.testing.internal.testing.TestProfilerRuntime
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.TestPlan

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Automatically transitions any live `TestProfiler` supervisor session into pass-through mode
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
    })

    override fun testPlanExecutionFinished(testPlan: TestPlan) {
        onTestPlanFinished()
    }
}
