@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.IsolatedProcessTester
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.testing.api.TestProfiler
import dev.mazewall.testing.api.ViolationRule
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

    @Test
    @DisplayName("09.2 — Catch unbound 15-char event-loop stalls, FFM pthread_mutex futex contention, sendfile/mmap blind spots, and ENOSPC crash-consistency bugs")
    fun trickyKernelTestingShowcase() {
        check(Platform.isSupported()) { "Linux seccomp_unotify support is required for this presentation case" }
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseTrickyBody")
    }

    @Test
    @DisplayName("09.3 — Catch unwaived FFM openat SBoB blind spot and swallowed-IOException Portal worker escapes")
    fun sbobAndPortalKernelTestingShowcase() {
        check(Platform.isSupported()) { "Linux seccomp_unotify support is required for this presentation case" }
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseSbobAndPortalBody")
    }

    @Test
    @DisplayName("09.4 — Catch mid-syscall cancel FD leaks, escaped/orphaned descendants, and Portals v5 two-domain/handle violations")
    fun crossModuleSynergyTestingShowcase() {
        check(Platform.isSupported()) { "Linux seccomp_unotify support is required for this presentation case" }
        IsolatedProcessTester.runIsolatedMethod(javaClass.name, "showcaseCrossModuleSynergyBody")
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

    fun showcaseTrickyBody() {
        val outcome =
            try {
                runTrickyKernelTestingDemo()
            } finally {
                TestProfiler.shutdown()
            }
        assertEquals(ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD, outcome.unboundRuleCaught)
        assertTrue(outcome.unboundThreadName == "reactor-http-ep-1" || outcome.unboundHasAppFrame)
        assertTrue(outcome.unboundAllowlistPassed)
        assertTrue(outcome.contendedFutexWaits > 2L)
        assertTrue(outcome.contendedHasToolingHint)
        assertTrue(outcome.uncontendedFutexWaits <= 2L)
        assertTrue(ViolationRule.FORBID_EXTERNAL_NETWORK in outcome.sendfileRulesCaught)
        assertEquals(ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP, outcome.mmapRuleCaught)
        assertTrue(outcome.mmapHasToolingHint)
        assertTrue(ViolationRule.FD_LEAK_DETECTED in outcome.buggyWriterRulesCaught)
        assertTrue(outcome.buggyTmpLeftBehind)
        assertTrue(outcome.safeWriterPassed)
        assertTrue(outcome.safeTmpDeleted)
        assertTrue(outcome.safeTargetIntact)
        println("RESULT: unbound thread=${outcome.unboundThreadName} rule=${outcome.unboundRuleCaught} allowlistPassed=${outcome.unboundAllowlistPassed}")
        println(
            "RESULT: pthread_mutex futexWaits=${outcome.contendedFutexWaits} " +
                "jfrJavaMonitorEvents=${outcome.contendedJfrMonitorEvents ?: "unavailable"} " +
                "uncontended=${outcome.uncontendedFutexWaits}",
        )
        println("RESULT: sendfile=${outcome.sendfileRulesCaught} mmap=${outcome.mmapRuleCaught} toolingHint=${outcome.mmapHasToolingHint}")
        println(
            "RESULT: ENOSPC buggy=${outcome.buggyWriterRulesCaught} tmpLeft=${outcome.buggyTmpLeftBehind} " +
                "safePassed=${outcome.safeWriterPassed} syscall=${outcome.safeFaultSyscall}",
        )
        println("CLEANUP: TestProfiler daemon transitioned to pass-through; temp fixtures and mutexes removed")
    }

    fun showcaseSbobAndPortalBody() {
        val outcome =
            try {
                runSbobAndPortalKernelTestingDemo()
            } finally {
                TestProfiler.shutdown()
            }
        check(outcome != null) { "Linux seccomp_unotify support is required for Stage 09.3" }
        assertEquals(100.0, outcome.sbobCleanCoveragePercent)
        assertEquals("openat", outcome.sbobEscapeSyscall)
        assertTrue(outcome.sbobEscapeHasFrozenStack)
        assertEquals(100.0, outcome.sbobEscapeCoveragePercent)
        assertEquals("portal-document-payload", outcome.portalCleanPayload)
        assertTrue(ViolationRule.FORBID_DNS_LOOKUP in outcome.portalHostsViolationRules)
        assertTrue(ViolationRule.FORBID_DISK_IO in outcome.portalSiblingViolationRules)
        println(
            "RESULT: SBoB cleanCoverage=${outcome.sbobCleanCoveragePercent}% " +
                "escapeSyscall=${outcome.sbobEscapeSyscall} frozenStack=${outcome.sbobEscapeHasFrozenStack} " +
                "escapeCoverage=${outcome.sbobEscapeCoveragePercent}%",
        )
        println(
            "RESULT: Portal cleanRead='${outcome.portalCleanPayload}' " +
                "hostsRules=${outcome.portalHostsViolationRules} siblingRules=${outcome.portalSiblingViolationRules}",
        )
        println("CLEANUP: TestProfiler daemon transitioned to pass-through; temp fixtures removed")
    }

    fun showcaseCrossModuleSynergyBody() {
        val outcome =
            try {
                runCrossModuleSynergyDemo()
            } finally {
                TestProfiler.shutdown()
            }
        check(outcome != null) { "Linux seccomp_unotify support is required for Stage 09.4" }
        assertTrue(outcome.connectLeakCaught)
        assertTrue(outcome.connectCleanPassed)
        assertTrue(outcome.writeLeakCaught)
        assertTrue(outcome.writeCleanPassed)
        assertEquals("workspace-allowed", outcome.descendantCleanOutput)
        assertTrue(outcome.descendantDiskViolationHasFrame)
        assertTrue(outcome.orphanSubprocessCaught)
        assertTrue(outcome.orphanHasDescendantFrame)
        assertEquals("granted-payload|catalog-entry", outcome.portalCleanPayload)
        assertTrue(outcome.portalHostTraversalCaught)
        assertTrue(outcome.portalHostTraversalHasNoWorkerFp)
        assertTrue(outcome.portalUnclosedHandleCaught)
        println(
            "RESULT: cancel connectLeak=${outcome.connectLeakCaught} connectClean=${outcome.connectCleanPassed} " +
                "writeLeak=${outcome.writeLeakCaught} writeClean=${outcome.writeCleanPassed}",
        )
        println(
            "RESULT: descendant clean='${outcome.descendantCleanOutput}' frame=${outcome.descendantDiskViolationHasFrame} " +
                "orphan=${outcome.orphanSubprocessCaught} orphanFrame=${outcome.orphanHasDescendantFrame}",
        )
        println(
            "RESULT: portal clean='${outcome.portalCleanPayload}' hostTraversal=${outcome.portalHostTraversalCaught} " +
                "noWorkerFp=${outcome.portalHostTraversalHasNoWorkerFp} unclosedHandle=${outcome.portalUnclosedHandleCaught}",
        )
        println("CLEANUP: TestProfiler daemon transitioned to pass-through; child PIDs, handles, and temp fixtures cleaned up")
    }
}
