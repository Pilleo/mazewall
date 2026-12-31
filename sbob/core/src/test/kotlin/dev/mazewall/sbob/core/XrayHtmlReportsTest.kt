package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayHtmlTemplateSupport
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class XrayHtmlReportsTest {
    private val expectedCsp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none';"

    @Test
    fun `XrayHtmlTemplateSupport fails closed on missing resource or placeholder and escapes inline JSON`() {
        assertThrows(IllegalStateException::class.java) {
            XrayHtmlTemplateSupport.renderInlineJsonHtml("/dev/mazewall/sbob/core/does-not-exist.html", "/*__X__*/", "{}")
        }
        assertThrows(IllegalStateException::class.java) {
            XrayHtmlTemplateSupport.renderInlineJsonHtml("/dev/mazewall/sbob/core/xray-report.html", "/*__MISSING__*/", "{}")
        }
        val escaped = XrayHtmlTemplateSupport.escapeJsonForInlineScript("</script><a&b>\u2028\u2029")
        assertEquals("\\u003c/script\\u003e\\u003ca\\u0026b\\u003e\\u2028\\u2029", escaped)
    }

    @Test
    fun `xray-report HTML renders clickable readiness filter pills and keeps offline CSP contract`() {
        val report =
            XrayReport(
                subjectName = "app.jar",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.example:lib",
                            version = "1.0",
                            sha256 = "a".repeat(64),
                            location = "lib.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        ),
                    ),
                imageContext = XrayImageContext(imageFormat = "oci-layout", user = "root", runsAsRoot = true),
            )
        val html = report.toHtml()
        assertTrue(html.contains(expectedCsp))
        assertFalse(html.contains("innerHTML"))
        for (snippet in listOf(
            "readiness-strip",
            "renderReadinessStrip()",
            "report.enforcementReadiness",
            "readiness.runsAsRootAdvisory === true",
            "ADVISORY: runsAsRoot=true",
            "el(\"button\", \"readiness-pill readiness-tier-\"",
            "aria-pressed",
            "state.control",
            "controlMap",
            "appReachableBlockingArtifacts",
            "jarOnlyBlockingArtifacts",
            "0 JVM artifacts block ",
        )) {
            assertTrue(html.contains(snippet), "Missing xray-report.html hook: $snippet")
        }
    }

    @Test
    fun `xray-diff HTML escapes XSS payloads enforces CSP has zero innerHTML and round-trips embedded JSON`() {
        val xssId = "bad</script><img src=x onerror=alert(1)>&\u2028\u2029"
        val witness =
            XrayWitness(
                category = "JVM_EFFECT_PROCESS_EXEC",
                caller = "com/example/Exec#run()V",
                detail = "calls ProcessBuilder.start",
                callChain = listOf("com/example/App#main([Ljava/lang/String;)V", "com/example/Exec#run()V"),
                sourceFile = "App.java",
                lineNumber = 42,
                reachability = XrayReachability.APP_REACHABLE,
            )
        val diff =
            XrayDiffReport(
                baselineSubject = "base.jar",
                candidateSubject = "cand.jar",
                baselineCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = XrayCompleteness.PARTIAL_UNVERIFIED,
                completenessRegressed = true,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 1,
                imagePostureDiff =
                    XrayImagePostureDiff(
                        runsAsRootEscalated = true,
                        shellWrappedEntrypointEscalated = true,
                        baselineUser = "app",
                        candidateUser = "root",
                        addedJvmFlags = listOf("--enable-native-access=ALL-UNNAMED"),
                    ),
                artifactDiffs =
                    listOf(
                        XrayArtifactDiff(
                            id = xssId,
                            status = XrayArtifactDiffStatus.ADDED,
                            candidateVersion = "2.0.0",
                            location = "bad.jar",
                            addedEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            addedRiskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            newWitnesses = listOf(witness),
                            isEscalated = true,
                        ),
                        XrayArtifactDiff(
                            id = "com.example:removed",
                            status = XrayArtifactDiffStatus.REMOVED,
                            baselineVersion = "1.0.0",
                            location = "removed.jar",
                        ),
                    ),
                unchangedArtifactCount = 3,
                readinessDiffs =
                    listOf(
                        XrayControlReadinessDiff(
                            control = EnforcementControl.NO_EXEC,
                            baselineTier = ControlReadinessTier.STATICALLY_CLEAN,
                            candidateTier = ControlReadinessTier.APP_OR_POSTURE_BLOCKED,
                            addedBlockers = listOf(xssId),
                            regressed = true,
                        ),
                    ),
                nonJvmFileCountEscalated = true,
                provenanceDiff = XrayProvenanceDiff("0.1.0", "0.2.0", "1".repeat(64), "2".repeat(64)),
                policyAudit =
                    XrayPolicyAuditSummary(
                        suppressedCount = 1,
                        omittedWitnessCount = 2,
                        suppressedEntries = listOf(XrayPolicySuppressedEntry("com.example:ok", "NET", "approved")),
                    ),
                appPackagePrefixes = listOf("com.example"),
            )

        val html = diff.toHtml()
        assertEquals(diff.render(XrayDiffFormat.HTML), html)
        assertTrue(html.contains(expectedCsp))
        assertFalse(html.contains("innerHTML"))
        assertFalse(html.contains("</script><img"))
        assertTrue(html.contains("\\u003c/script\\u003e"))
        assertTrue(html.contains("\\u0026"))
        assertTrue(html.contains("\\u2028\\u2029"))
        for (snippet in listOf(
            "ESCALATION DETECTED",
            "NO ESCALATION",
            "PARTIAL_UNVERIFIED",
            "readinessDiffs",
            "addedBlockers",
            "imagePostureDiff",
            "CHANGED_NO_ESCALATION",
            "REMOVED",
            "newWitnesses",
            "[app-reachable]",
            "[jar-only]",
            "policyAudit",
            "provenanceDiff",
        )) {
            assertTrue(html.contains(snippet), "Missing xray-diff-report.html hook: $snippet")
        }

        val embedded = extractScriptJson(html, "sbob-xray-diff-data")
        val parsedEmbedded = Json.parseToJsonElement(embedded).jsonObject
        val parsedDirect = Json.parseToJsonElement(diff.toJson()).jsonObject
        assertEquals(parsedDirect, parsedEmbedded)
        assertEquals(
            xssId,
            parsedEmbedded["artifactDiffs"]!!
                .jsonArray[0]
                .jsonObject["id"]!!
                .jsonPrimitive
                .content,
        )
    }

    @Test
    fun `xray-compare HTML escapes XSS payloads enforces CSP has zero innerHTML and round-trips embedded JSON`() {
        val xssSubject = "cand</script><svg onload=alert(1)>&\u2028\u2029"
        val report =
            XrayComparisonReport(
                candidates =
                    listOf(
                        XrayComparisonCandidate(
                            subjectName = xssSubject,
                            completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                            readinessTier = "LIBRARY_ONLY_BLOCKED",
                            readinessRank = 3,
                            effects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            clinitEffects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            riskFlags = setOf(XrayRiskFlag.CLINIT_OS_SINK),
                            nativeLibraries = emptySet(),
                            envVars = setOf("API_KEY"),
                            readsFullEnv = false,
                            sysProps = setOf("http.proxyHost"),
                            guaranteeGapCount = 1,
                        ),
                        XrayComparisonCandidate(
                            subjectName = "clean-lib",
                            completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                            readinessTier = "STATICALLY_CLEAN",
                            readinessRank = 0,
                            effects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            clinitEffects = emptySet(),
                            riskFlags = emptySet(),
                            nativeLibraries = emptySet(),
                            envVars = emptySet(),
                            readsFullEnv = false,
                            sysProps = emptySet(),
                            guaranteeGapCount = 0,
                        ),
                    ),
                matrix =
                    listOf(
                        XrayCapabilityMatrixRow("JVM_EFFECT_NET_CONNECT_TCP", "EFFECT", listOf("YES", "YES"), uniqueToCandidateIndex = null),
                        XrayCapabilityMatrixRow("JVM_EFFECT_PROCESS_EXEC", "EFFECT", listOf("CLINIT", "NO"), uniqueToCandidateIndex = 0),
                        XrayCapabilityMatrixRow("CLINIT_OS_SINK", "RISK_FLAG", listOf("YES", "NO"), uniqueToCandidateIndex = 0),
                    ),
            )

        val html = report.toHtml()
        assertEquals(report.render(XrayComparisonFormat.HTML), html)
        assertEquals(report.toText(), report.render(XrayComparisonFormat.TEXT))
        assertEquals(report.toMarkdown(), report.render(XrayComparisonFormat.MARKDOWN))
        assertEquals(report.toJson(), report.render(XrayComparisonFormat.JSON))
        assertTrue(html.contains(expectedCsp))
        assertFalse(html.contains("innerHTML"))
        assertFalse(html.contains("</script><svg"))
        assertTrue(html.contains("\\u003c/script\\u003e"))
        assertTrue(html.contains("\\u0026"))
        assertTrue(html.contains("\\u2028\\u2029"))
        for (snippet in listOf(
            "Differences Only",
            "Unique Only",
            "<clinit> & Risk Flags",
            "readinessTier",
            "status-badge status-",
            "cand-card",
        )) {
            assertTrue(html.contains(snippet), "Missing xray-compare-report.html hook: $snippet")
        }

        val embedded = extractScriptJson(html, "sbob-xray-compare-data")
        val parsedEmbedded = Json.parseToJsonElement(embedded).jsonObject
        val parsedDirect = Json.parseToJsonElement(report.toJson()).jsonObject
        assertEquals(parsedDirect, parsedEmbedded)
        assertEquals(
            xssSubject,
            parsedEmbedded["candidates"]!!
                .jsonArray[0]
                .jsonObject["subjectName"]!!
                .jsonPrimitive
                .content,
        )
    }

    private fun extractScriptJson(
        html: String,
        scriptId: String,
    ): String {
        val marker = """<script id="$scriptId" type="application/json">"""
        val start = html.indexOf(marker)
        assertTrue(start >= 0, "Missing script tag $scriptId")
        val jsonStart = start + marker.length
        val jsonEnd = html.indexOf("</script>", jsonStart)
        assertTrue(jsonEnd > jsonStart, "Missing closing script tag for $scriptId")
        return html.substring(jsonStart, jsonEnd)
    }
}
