package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.assertNotNull as junitAssertNotNull

class XrayPolicySnippetGeneratorTest {
    @Test
    fun `returns null when diff has no escalation or only non-suppressible escalations`() {
        val clean =
            XrayReport(
                subjectName = "clean",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = listOf(XrayArtifactReport(id = "com.example:safe", sha256 = "a".repeat(64), location = "safe.jar")),
            )
        assertNull(XrayReportDiffer.diff(clean, clean).renderSuggestedPolicyYaml())

        val nativeOnly =
            XrayReport(
                subjectName = "native",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.example:native-lib",
                            sha256 = "b".repeat(64),
                            location = "native.jar",
                            requiresNativeAccess = true,
                            bundledNativeLibraries = listOf("libfoo.so"),
                        ),
                    ),
            )
        val nonSuppressibleDiff = XrayReportDiffer.diff(clean, nativeOnly)
        assertTrue(nonSuppressibleDiff.hasEscalation)
        assertNull(nonSuppressibleDiff.renderSuggestedPolicyYaml())
    }

    @Test
    fun `generated snippet round-trips through XrayPolicy parseYaml and clears suppressible escalations`() {
        val baseline =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = listOf(XrayArtifactReport(id = "com.example:safe", sha256 = "1".repeat(64), location = "safe.jar")),
            )
        val candidate =
            XrayReport(
                subjectName = "cand",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(id = "com.example:safe", sha256 = "1".repeat(64), location = "safe.jar"),
                        XrayArtifactReport(
                            id = "com.example:telemetry",
                            version = "1.0.0",
                            sha256 = "2".repeat(64),
                            location = "telemetry.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            envVars = listOf("TELEMETRY_URL"),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK, XrayRiskFlag.ENV_AND_NET_EXFIL_PAIR),
                        ),
                    ),
            )
        val rawDiff = XrayReportDiffer.diff(baseline, candidate)
        assertTrue(rawDiff.hasEscalation)
        val snippet = assertNotNull(rawDiff.renderSuggestedPolicyYaml())

        val policy = XrayPolicy.parseYaml(snippet)
        assertEquals(1, policy.ignoreRules.size)
        assertEquals("com.example:telemetry", policy.ignoreRules.single().artifactPattern)

        val suppressedDiff = XrayReportDiffer.diff(baseline, candidate, policy)
        assertFalse(suppressedDiff.hasEscalation)
        assertEquals(0, suppressedDiff.escalatedArtifactCount)

        val text = rawDiff.toText()
        assertTrue(text.contains("SUGGESTED XRAY-POLICY.YAML SNIPPET"))
        assertTrue(text.contains("com.example:telemetry"))

        val md = rawDiff.toMarkdown()
        assertTrue(md.contains("### Suggested Advisory Policy Snippet (`xray-policy.yaml`)"))
        assertTrue(md.contains("```yaml"))
    }

    @Test
    fun `escapes yaml quotes caps rules at 25 skips unsafe IDs and annotates non-suppressible remainders`() {
        val baseline =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = emptyList(),
            )
        val escalatedArtifacts =
            (1..28).map { idx ->
                val id =
                    when (idx) {
                        1 -> "com.evil:\"quoted\"\\dir"
                        2 -> "com.evil:*"
                        3 -> "com.evil:bidi\u202E"
                        4 -> "com.evil:nonprint\uFFFE"
                        5 -> "com.evil:ls\u2028"
                        else -> "com.example:lib-$idx"
                    }
                XrayArtifactReport(
                    id = id,
                    sha256 = idx.toString(16).padStart(64, '0'),
                    location = "lib-$idx.jar",
                    effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    requiresNativeAccess = idx == 6,
                    roles = if (idx == 7) listOf(XrayArtifactRole.JVM_AGENT) else listOf(XrayArtifactRole.LIBRARY),
                    bundledNativeLibraries = if (idx == 8) listOf("libx.so") else emptyList(),
                    guaranteeGapCodes = if (idx == 9) listOf(XrayGuaranteeGapCode.UNANALYZED_CLASSFILE) else emptyList(),
                )
            }
        val candidate =
            XrayReport(
                subjectName = "cand",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                unanalyzedArtifactCount = 1,
                artifacts = escalatedArtifacts,
            )
        val diff = XrayReportDiffer.diff(baseline, candidate)
        val snippet = assertNotNull(diff.renderSuggestedPolicyYaml())

        assertFalse(snippet.contains('\u202E'))
        assertFalse(snippet.contains('\uFFFE'))
        assertFalse(snippet.contains('\u2028'))
        assertFalse(snippet.contains("\"com.evil:*\""))
        assertTrue(snippet.contains("""com.evil:\"quoted\"\\dir"""))
        assertTrue(snippet.contains("artifact IDs with wildcards or unsafe characters"))
        assertTrue(snippet.contains("completeness regression"))
        assertTrue(snippet.contains("unanalyzed artifact increase"))
        assertTrue(snippet.contains("--enable-native-access"))
        assertTrue(snippet.contains("privileged roles"))
        assertTrue(snippet.contains("bundled native libraries"))
        assertTrue(snippet.contains("added guarantee gaps"))

        val parsed = XrayPolicy.parseYaml(snippet)
        assertEquals(24, parsed.ignoreRules.size)
        val reDiff = XrayReportDiffer.diff(baseline, candidate, parsed)
        assertTrue(reDiff.hasEscalation)
    }

    @Test
    fun `filters non-escalating ADDED FS_READ high-impact refs and surfaces matched role and readiness notes`() {
        val baseline =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.example:matched",
                            sha256 = "a".repeat(64),
                            location = "matched.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                        ),
                    ),
            )
        val addedFsReadOnly =
            XrayReport(
                subjectName = "cand",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    baseline.artifacts +
                        XrayArtifactReport(
                            id = "com.example:new-native",
                            sha256 = "b".repeat(64),
                            location = "new-native.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            requiresNativeAccess = true,
                            referencedHighImpactArtifacts = listOf("com.example:other"),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS),
                        ),
            )
        val fsReadDiff = XrayReportDiffer.diff(baseline, addedFsReadOnly)
        assertTrue(fsReadDiff.hasEscalation)
        assertNull(fsReadDiff.renderSuggestedPolicyYaml())

        val matchedCandidate =
            XrayReport(
                subjectName = "cand",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.example:matched",
                            sha256 = "c".repeat(64),
                            location = "matched.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY, XrayArtifactRole.SERVICE_PROVIDER),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        ),
                        XrayArtifactReport(
                            id = "com.example:new-exec",
                            sha256 = "d".repeat(64),
                            location = "new-exec.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            referencedHighImpactArtifacts = listOf("com.example:other"),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS),
                        ),
                    ),
            )
        val matchedDiff = XrayReportDiffer.diff(baseline, matchedCandidate)
        val snippet = assertNotNull(matchedDiff.renderSuggestedPolicyYaml())
        assertTrue(snippet.contains("added artifact roles"))
        assertFalse(snippet.contains("added high-impact refs"))
        assertFalse(snippet.contains("added guarantee gaps"))
        val parsed = XrayPolicy.parseYaml(snippet)
        assertEquals(2, parsed.ignoreRules.size)
        val reDiff = XrayReportDiffer.diff(baseline, matchedCandidate, parsed)
        assertTrue(reDiff.hasEscalation)
    }

    private fun <T> assertNotNull(value: T?): T {
        junitAssertNotNull(value)
        return checkNotNull(value)
    }
}
