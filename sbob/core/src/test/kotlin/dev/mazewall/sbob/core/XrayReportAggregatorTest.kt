package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class XrayReportAggregatorTest {
    @Test
    fun `merges identical coordinates disambiguates collisions propagates partial and caps witnesses`() {
        val shaSame = "1".repeat(64)
        val shaAlt = "2".repeat(64)
        val witnesses =
            (1..5).map { i ->
                XrayWitness(
                    category = "PROCESS_EXEC",
                    caller = "com/acme/Exec#run$i()V",
                    detail = "exec-$i",
                    sourceFile = "Exec.java",
                    lineNumber = i,
                )
            }
        val reportA =
            XrayReport(
                subjectName = "mod-a",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                analyzerVersion = "1.0.0",
                catalogSha256 = "c".repeat(64),
                appPackagePrefixes = listOf("com.acme.a"),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:shared",
                            version = "1.0.0",
                            sha256 = shaSame,
                            location = "a/shared.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = witnesses.take(3),
                            referencedHighImpactArtifacts = listOf("com.acme:conflict"),
                        ),
                        XrayArtifactReport(
                            id = "com.acme:conflict",
                            sha256 = shaSame,
                            location = "a/conflict.jar",
                        ),
                    ),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            code = XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH,
                            severity = XrayGuaranteeGapSeverity.WARNING,
                            subject = "com.acme:conflict",
                            why = "reflect",
                            whatCannotBeGuaranteed = "hidden",
                        ),
                    ),
            )
        val reportB =
            XrayReport(
                subjectName = "mod-b",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                unanalyzedArtifactCount = 2,
                analyzerVersion = "1.0.0",
                catalogSha256 = "c".repeat(64),
                appPackagePrefixes = listOf("com.acme.b"),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:shared",
                            version = "1.0.0",
                            sha256 = shaSame,
                            location = "b/shared.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            witnesses = witnesses.drop(2),
                        ),
                        XrayArtifactReport(
                            id = "com.acme:conflict",
                            sha256 = shaAlt,
                            location = "b/conflict.jar",
                        ),
                    ),
            )

        val merged = XrayReportAggregator.aggregate(listOf(reportA, reportB), subjectName = "root", maxWitnessesPerCategory = 2)
        assertEquals("root", merged.subjectName)
        assertEquals(XrayCompleteness.PARTIAL_UNVERIFIED, merged.completeness)
        assertEquals(2, merged.unanalyzedArtifactCount)
        assertEquals("1.0.0", merged.analyzerVersion)
        assertEquals("c".repeat(64), merged.catalogSha256)
        assertEquals(listOf("com.acme.a", "com.acme.b"), merged.appPackagePrefixes)
        assertEquals(3, merged.artifacts.size)

        val shared = merged.artifacts.single { it.id == "com.acme:shared" }
        assertEquals(listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), shared.effects)
        assertEquals(2, shared.witnesses.size)
        assertEquals(listOf("com.acme:conflict@a/conflict.jar"), shared.referencedHighImpactArtifacts)

        assertTrue(merged.artifacts.any { it.id == "com.acme:conflict@a/conflict.jar" })
        assertTrue(merged.artifacts.any { it.id == "com.acme:conflict@b/conflict.jar" })
        assertTrue(merged.guaranteeGaps.any { it.code == XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN })
        assertTrue(merged.guaranteeGaps.any { it.subject == "com.acme:conflict@a/conflict.jar" && it.code == XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH })
    }

    @Test
    fun `clears appPackagePrefixes when mixed and validates empty inputs witness cap and symlinks`(
        @TempDir tmp: Path,
    ) {
        val withPrefixes =
            XrayReport(
                subjectName = "a",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = listOf("com.acme"),
            )
        val withoutPrefixes =
            XrayReport(
                subjectName = "b",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = emptyList(),
            )
        val merged = XrayReportAggregator.aggregate(listOf(withPrefixes, withoutPrefixes), subjectName = " ")
        assertEquals("aggregate", merged.subjectName)
        assertTrue(merged.appPackagePrefixes.isEmpty())

        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { XrayReportAggregator.aggregate(emptyList()) }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { XrayReportAggregator.aggregate(listOf(withPrefixes), maxWitnessesPerCategory = 0) }.exitCode,
        )

        val realJson = tmp.resolve("a.json")
        Files.writeString(realJson, withPrefixes.toJson())
        val loaded = XrayReportAggregator.aggregateJsonFiles(listOf(realJson, realJson), subjectName = "files")
        assertEquals("files", loaded.subjectName)

        val symlink = tmp.resolve("link.json")
        Files.createSymbolicLink(symlink, realJson)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) { XrayReportAggregator.aggregateJsonFiles(listOf(symlink)) }.exitCode,
        )

        val realDir = Files.createDirectories(tmp.resolve("real-dir"))
        val dirReport = realDir.resolve("r.json")
        Files.writeString(dirReport, withPrefixes.toJson())
        val symDir = tmp.resolve("sym-dir")
        Files.createSymbolicLink(symDir, realDir)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayReportAggregator.aggregateJsonFiles(listOf(symDir.resolve("r.json")))
            }.exitCode,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION,
            assertThrows(SbobFailureException::class.java) {
                XrayReportAggregator.aggregateJsonFiles(listOf(symDir.resolve("../real-dir/r.json")))
            }.exitCode,
        )
    }

    @Test
    fun `strips reachability on mixed merges handles imageContext rejects negative counts and sorts gaps totally`() {
        val sha = "1".repeat(64)
        val appWitness = XrayWitness("JVM_EFFECT_PROCESS_EXEC", "A#m", "exec", reachability = XrayReachability.APP_REACHABLE)
        val withApp =
            XrayReport(
                subjectName = "app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = listOf("com.acme"),
                imageContext = XrayImageContext(imageFormat = "oci", runsAsRoot = true, nonJvmFileCount = 2),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:shared",
                            sha256 = sha,
                            location = "shared.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = listOf(appWitness),
                        ),
                    ),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                            XrayGuaranteeGapSeverity.LIMITATION,
                            "<scan>",
                            "w",
                            "i",
                            sampleWitnesses = listOf("a\u0000b"),
                        ),
                    ),
            )
        val libOnly =
            XrayReport(
                subjectName = "lib",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = emptyList(),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                            XrayGuaranteeGapSeverity.LIMITATION,
                            "<scan>",
                            "w",
                            "i",
                            sampleWitnesses = listOf("a", "b"),
                        ),
                    ),
            )
        val mixedForward = XrayReportAggregator.aggregate(listOf(withApp, libOnly))
        val mixedReverse = XrayReportAggregator.aggregate(listOf(libOnly, withApp))
        assertEquals(mixedForward, mixedReverse)
        assertTrue(mixedForward.appPackagePrefixes.isEmpty())
        assertTrue(
            mixedForward.artifacts
                .single()
                .appReachableEffects
                .isEmpty(),
        )
        assertTrue(
            mixedForward.artifacts
                .single()
                .witnesses
                .all { it.reachability == null },
        )
        assertTrue(mixedForward.imageContext == null)
        assertTrue(
            mixedForward.guaranteeGaps.any {
                it.code == XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED && it.severity == XrayGuaranteeGapSeverity.WARNING
            },
        )
        assertTrue(mixedForward.enforcementReadiness().controls.all { it.jarOnlyBlockingArtifacts.isEmpty() })

        val sameCtx = XrayReportAggregator.aggregate(listOf(withApp, withApp.copy(subjectName = "app2")))
        assertEquals(withApp.imageContext, sameCtx.imageContext)

        val negative = withApp.copy(unanalyzedArtifactCount = -1)
        assertEquals(
            ExitCode.ERR_INVALID_INPUT,
            assertThrows(SbobFailureException::class.java) { XrayReportAggregator.aggregate(listOf(negative)) }.exitCode,
        )
    }
}
