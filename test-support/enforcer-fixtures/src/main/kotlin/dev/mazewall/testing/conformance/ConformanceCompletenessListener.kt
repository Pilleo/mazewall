package dev.mazewall.testing.conformance

import org.junit.platform.engine.TestExecutionResult
import org.junit.platform.launcher.LauncherSession
import org.junit.platform.launcher.LauncherSessionListener
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.TestIdentifier
import org.junit.platform.launcher.TestPlan
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Suite-level JUnit Platform [LauncherSessionListener] that enforces completeness of
 * conformance test flavours when `-Dmazewall.conformance.requiredFlavours=<f1,f2,...>` is set.
 *
 * When the system property is null or blank, this listener is a complete no-op.
 */
public class ConformanceCompletenessListener : LauncherSessionListener {
    private var requiredFlavours: Set<String> = emptySet()
    private val executedByFlavour: ConcurrentHashMap<String, MutableSet<String>> = ConcurrentHashMap()
    private val skippedOrAborted: CopyOnWriteArrayList<String> = CopyOnWriteArrayList()

    override fun launcherSessionOpened(session: LauncherSession) {
        val raw = System.getProperty(CanonicalScenarioCatalog.REQUIRED_FLAVOURS_PROPERTY)
        if (raw.isNullOrBlank()) {
            requiredFlavours = emptySet()
            return
        }
        val parsed =
            raw
                .split(',')
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .toSet()
        if (parsed.isEmpty()) {
            requiredFlavours = emptySet()
            return
        }
        requiredFlavours = parsed
        parsed.forEach { executedByFlavour[it] = ConcurrentHashMap.newKeySet() }
        session.launcher.registerTestExecutionListeners(ConformanceTrackingListener(parsed))
    }

    override fun launcherSessionClosed(session: LauncherSession) {
        val required = requiredFlavours
        if (required.isEmpty()) return
        val failures = ArrayList<String>()
        val missingFlavours = required.filter { executedByFlavour[it].isNullOrEmpty() }.sorted()
        if (missingFlavours.isNotEmpty()) {
            failures.add("Conformance completeness failure: required flavour(s) had 0 executed tests: $missingFlavours")
        }
        if (skippedOrAborted.isNotEmpty()) {
            failures.add("Conformance completeness failure: skipped or aborted conformance test(s): $skippedOrAborted")
        }
        if (failures.isNotEmpty()) {
            throw AssertionError(failures.joinToString("\n"))
        }
    }

    private inner class ConformanceTrackingListener(
        private val flavours: Set<String>,
    ) : TestExecutionListener {
        @Volatile
        private var testPlan: TestPlan? = null

        override fun testPlanExecutionStarted(testPlan: TestPlan) {
            this.testPlan = testPlan
        }

        override fun executionSkipped(
            testIdentifier: TestIdentifier,
            reason: String,
        ) {
            val hasConformanceDescendant =
                testPlan?.getDescendants(testIdentifier)?.any { descendant ->
                    isConformanceIdentifier(descendant, flavours)
                } == true
            if (isConformanceIdentifier(testIdentifier, flavours) || hasConformanceDescendant) {
                skippedOrAborted.add("SKIPPED ${testIdentifier.displayName} (reason=$reason)")
            }
        }

        override fun executionFinished(
            testIdentifier: TestIdentifier,
            testExecutionResult: TestExecutionResult,
        ) {
            if (!testIdentifier.isTest) return
            val matched = matchingFlavours(testIdentifier, flavours)
            if (testExecutionResult.status == TestExecutionResult.Status.ABORTED && isConformanceIdentifier(testIdentifier, flavours)) {
                val detail = testExecutionResult.throwable.map { it.message ?: it.javaClass.simpleName }.orElse("aborted")
                skippedOrAborted.add("ABORTED ${testIdentifier.displayName} ($detail)")
                return
            }
            for (flavour in matched) {
                executedByFlavour[flavour]?.add(testIdentifier.uniqueId)
            }
        }
    }

    private companion object {
        private fun isConformanceIdentifier(
            testIdentifier: TestIdentifier,
            flavours: Set<String>,
        ): Boolean =
            testIdentifier.tags.any { tag ->
                tag.name.startsWith("conformance:") || tag.name.startsWith("conformance.")
            } ||
                matchingFlavours(testIdentifier, flavours).isNotEmpty()

        private fun matchingFlavours(
            testIdentifier: TestIdentifier,
            flavours: Set<String>,
        ): Set<String> {
            val tagNames = testIdentifier.tags.map { it.name }.toSet()
            val display = testIdentifier.displayName
            val matches = LinkedHashSet<String>()
            for (flavour in flavours) {
                val tagHit = "conformance:$flavour" in tagNames || "conformance.$flavour" in tagNames
                val nameHit =
                    display.contains("conformance:$flavour") ||
                        display.contains("conformance.$flavour") ||
                        display.contains("[$flavour]")
                if (tagHit || nameHit) {
                    matches.add(flavour)
                }
            }
            return matches
        }
    }
}
