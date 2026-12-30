package io.mazewall.sbob.core

import io.mazewall.sbob.schema.JvmEffect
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
    fun `sanitizes ANSI BiDi escapes yaml quotes caps rules at 25 and annotates non-suppressible remainders`() {
        val baseline =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = emptyList(),
            )
        val escalatedArtifacts =
            (1..28).map { idx ->
                val id = if (idx == 1) "com.evil:\"quoted\"\\dir\u001B[31m\u202E" else "com.example:lib-$idx"
                XrayArtifactReport(
                    id = id,
                    sha256 = idx.toString(16).padStart(64, '0'),
                    location = "lib-$idx.jar",
                    effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    requiresNativeAccess = idx == 2,
                    roles = if (idx == 3) listOf(XrayArtifactRole.JVM_AGENT) else listOf(XrayArtifactRole.LIBRARY),
                    bundledNativeLibraries = if (idx == 4) listOf("libx.so") else emptyList(),
                    guaranteeGapCodes = if (idx == 5) listOf(XrayGuaranteeGapCode.UNANALYZED_CLASSFILE) else emptyList(),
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

        assertFalse(snippet.contains('\u001B'))
        assertFalse(snippet.contains('\u202E'))
        assertTrue(snippet.contains("""com.evil:\"quoted\"\\dir"""))
        assertTrue(snippet.contains("# ... +3 additional escalated artifact(s) omitted"))
        assertTrue(snippet.contains("completeness regression"))
        assertTrue(snippet.contains("unanalyzed artifact increase"))
        assertTrue(snippet.contains("--enable-native-access"))
        assertTrue(snippet.contains("privileged roles"))
        assertTrue(snippet.contains("bundled native libraries"))
        assertTrue(snippet.contains("added guarantee gaps"))

        val parsed = XrayPolicy.parseYaml(snippet)
        assertEquals(25, parsed.ignoreRules.size)
    }

    private fun <T> assertNotNull(value: T?): T {
        junitAssertNotNull(value)
        return checkNotNull(value)
    }
}
