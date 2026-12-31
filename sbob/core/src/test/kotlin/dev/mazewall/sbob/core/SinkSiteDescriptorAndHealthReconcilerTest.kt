package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SinkSiteDescriptorAndHealthReconcilerTest {
    @Test
    fun `disambiguates overloaded caller and sink descriptors from ProfileDocument v1 JSON`() {
        val manifest =
            SinkSiteManifest(
                jarName = "overload-desc.jar",
                profileName = "overload-desc",
                canonicalContentSha256 = "a".repeat(64),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "r-str",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/Overload#load(Ljava/lang/String;)V",
                            reachableSinkSiteIds = listOf("s-str"),
                        ),
                        AttributionRoot(
                            id = "r-int",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/Overload#load(I)V",
                            reachableSinkSiteIds = listOf("s-int"),
                        ),
                    ),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-str",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/Overload#load(Ljava/lang/String;)V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 4,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-str"),
                        ),
                        SinkSite(
                            id = "s-int",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/Overload#load(I)V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/lang/String;",
                            bytecodeIndex = 8,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-int"),
                        ),
                    ),
            )

        val exactDoc =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/data/by-int.txt"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      {
                        "className": "java.nio.file.Files",
                        "methodName": "readString",
                        "descriptor": "(Ljava/nio/file/Path;Ljava/nio/charset/Charset;)Ljava/lang/String;"
                      },
                      {
                        "className": "com.acme.Overload",
                        "methodName": "load",
                        "descriptor": "(I)V"
                      }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false, "warnings": [] } }
            }
            """.trimIndent()
        val exactReport = SinkSiteReconciler.reconcileProfileDocument(manifest, exactDoc)
        val exactWitness = exactReport.observations.single() as ReconciledObservation.ScopedWitness
        assertEquals(listOf("s-int"), exactWitness.sinkSiteIds)
        assertEquals("r-int", exactWitness.rootId)
        assertTrue(exactReport.outOfModelEscapes.isEmpty())

        // Wrong descriptor for an existing owner#name must fail closed as OutOfModelEscape
        val mismatchedDescDoc = exactDoc.replace("(I)V", "(Z)V")
        val mismatchedReport = SinkSiteReconciler.reconcileProfileDocument(manifest, mismatchedDescDoc)
        assertEquals(1, mismatchedReport.outOfModelEscapes.size)
        assertEquals(0, mismatchedReport.primaryObservedCount)

        // Omitting descriptor preserves backward-compatible owner#name fallback
        val legacyDoc =
            """
            {
              "formatVersion": 1,
              "behavior": {
                "stackProfile": [
                  {
                    "syscall": "openat",
                    "paths": ["/data/legacy.txt"],
                    "openFlagsEvidenceValue": 0,
                    "stackTrace": [
                      { "className": "java.nio.file.Files", "methodName": "readString" },
                      { "className": "com.acme.Overload", "methodName": "load" }
                    ]
                  }
                ]
              },
              "coverage": { "integrity": { "complete": false, "warnings": [] } }
            }
            """.trimIndent()
        val legacyReport = SinkSiteReconciler.reconcileProfileDocument(manifest, legacyDoc)
        assertTrue(legacyReport.outOfModelEscapes.isEmpty())
        assertEquals(2, legacyReport.primaryObservedCount)
    }

    @Test
    fun `surfaces trace health warnings and blocks MODE_B_LIVE_CANDIDATE recommendation`() {
        val manifest =
            SinkSiteManifest(
                jarName = "health.jar",
                profileName = "health",
                canonicalContentSha256 = "b".repeat(64),
                attributionRoots =
                    listOf(
                        AttributionRoot(
                            id = "r-load",
                            kind = AttributionRootKind.WEB_ENDPOINT,
                            method = "com/acme/HealthApp#read()V",
                            reachableSinkSiteIds = listOf("s-read"),
                        ),
                    ),
                sinkSites =
                    listOf(
                        SinkSite(
                            id = "s-read",
                            tier = SinkSiteTier.APPLICATION,
                            callerMethod = "com/acme/HealthApp#read()V",
                            sinkCallee = "java/nio/file/Files#readString(Ljava/nio/file/Path;)Ljava/lang/String;",
                            bytecodeIndex = 4,
                            originKind = SinkOriginKind.JDK_CATALOG,
                            originLabel = "application",
                            phase = SinkReachabilityWindow.PHASE_B_SCOPED,
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            reachableFromRoots = listOf("r-load"),
                        ),
                    ),
            )

        fun docWithWarnings(warnings: List<String>): String {
            val warningsJson = warnings.joinToString(",") { "\"$it\"" }
            return """
                {
                  "formatVersion": 1,
                  "behavior": {
                    "stackProfile": [
                      {
                        "syscall": "openat",
                        "paths": ["/data/ok.txt"],
                        "openFlagsEvidenceValue": 0,
                        "stackTrace": [
                          {
                            "className": "java.nio.file.Files",
                            "methodName": "readString",
                            "descriptor": "(Ljava/nio/file/Path;)Ljava/lang/String;"
                          },
                          {
                            "className": "com.acme.HealthApp",
                            "methodName": "read",
                            "descriptor": "()V"
                          }
                        ]
                      }
                    ]
                  },
                  "coverage": { "integrity": { "complete": false, "warnings": [$warningsJson] } }
                }
                """.trimIndent()
        }

        // Healthy run (torn_or_unavailable:0) produces MODE_B_LIVE_CANDIDATE
        val cleanReport =
            SinkSiteReconciler.reconcileProfileDocument(
                manifest,
                docWithWarnings(listOf("stack_origin_counts=captured:3,torn_or_unavailable:0")),
            )
        assertTrue(cleanReport.traceHealthWarnings.isEmpty())
        assertEquals(
            EnforcementTargetRecommendation.MODE_B_LIVE_CANDIDATE,
            cleanReport.enforcementAdvice.single().target,
        )

        // Each unhealthy trace warning blocks MODE_B_LIVE_CANDIDATE and surfaces in text/JSON
        val unhealthyWarnings =
            listOf(
                "stack_slot_saturation=slot_overflows:1,dict_entry_overflows:0,dict_string_overflows:0,truncated_frames:0",
                "stack_origin_counts=captured:3,torn_or_unavailable:2",
                "JVMTI stack-slot bootstrap file was never published; Java stack attribution unavailable",
            )
        for (warning in unhealthyWarnings) {
            val report = SinkSiteReconciler.reconcileProfileDocument(manifest, docWithWarnings(listOf(warning)))
            assertEquals(listOf(warning), report.traceHealthWarnings)
            assertEquals(
                EnforcementTargetRecommendation.TIER1_LANDLOCK_ONLY,
                report.enforcementAdvice.single().target,
                "Expected unhealthy warning '$warning' to block MODE_B_LIVE_CANDIDATE",
            )
            assertTrue(report.toText().contains(warning))
            assertTrue(report.toJson().contains("traceHealthWarnings"))
            assertTrue(report.toJson().contains(warning))
        }
    }
}
