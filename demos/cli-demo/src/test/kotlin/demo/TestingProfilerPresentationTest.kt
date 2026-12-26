@file:OptIn(MazewallExperimental::class)

package demo

import io.mazewall.enforcer.api.IsolatedProcessTester
import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.Platform
import io.mazewall.profiler.api.ViolationRule
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@Tag("presentation")
@DisplayName("09 — Catch races, FFM carrier stalls, and orphaned async I/O at the OS boundary")
class TestingProfilerPresentationTest {
    @Test
    @DisplayName("09.1 — Reproduce 5/5 lost updates, catch native usleep, and catch mid-tx + orphaned I/O leaks")
    fun testingProfilerShowcase() {
        check(Platform.isSupported()) { "Linux seccomp_unotify support is required for this presentation case" }
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseBody")
    }

    fun showcaseBody() {
        val outcome = runConcurrencyRaceDemo()
        assertEquals(outcome.barrierRuns, outcome.barrierLostUpdateHits)
        assertEquals(ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD, outcome.nativeSleepRuleCaught)
        assertTrue(outcome.nativeSleepHasAppFrame)
        assertTrue(ViolationRule.FORBID_EXTERNAL_NETWORK in outcome.txViolationRules)
        assertTrue(ViolationRule.ORPHANED_ASYNC_IO in outcome.txViolationRules)
        assertTrue(outcome.txHasAppFrame)
        println("RESULT: naive balance=${outcome.naiveFinalBalance}, barrier hits=${outcome.barrierLostUpdateHits}/${outcome.barrierRuns}")
        println("RESULT: caught ${outcome.nativeSleepRuleCaught} (appFrame=${outcome.nativeSleepHasAppFrame})")
        println("RESULT: caught ${outcome.txViolationRules} (appFrame=${outcome.txHasAppFrame})")
        println("CLEANUP: TestProfiler daemon transitioned to pass-through; temp fixtures removed")
    }
}
