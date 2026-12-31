package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class EnforcementReadinessAnalyzerTest {
    @Test
    fun `classifies rank 0 statically clean and keeps runsAsRoot purely advisory`() {
        val clean =
            XrayReport(
                subjectName = "clean-lib",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = null,
                artifacts =
                    listOf(
                        artifact(id = "com.acme:pure", effects = listOf(JvmEffect.JVM_EFFECT_FS_READ)),
                    ),
                unanalyzedArtifactCount = 0,
                guaranteeGaps = emptyList(),
            )
        val readiness = clean.enforcementReadiness()
        assertNull(readiness.runsAsRootAdvisory)
        assertEquals(4, readiness.controls.size)
        for (control in EnforcementControl.entries) {
            val status = readiness.statusFor(control)
            assertEquals(ControlReadinessTier.STATICALLY_CLEAN, status.tier)
            assertEquals(0, status.tier.rank)
            assertTrue(status.blockingArtifacts.isEmpty())
            assertTrue(status.caveats.isEmpty())
            assertEquals(0, status.clinitBlockerCount)
            assertEquals(0, status.nonClinitBlockerCount)
        }

        val rootClean =
            clean.copy(
                imageContext = XrayImageContext(imageFormat = "oci-layout", user = "root", runsAsRoot = true, nonJvmFileCount = 0),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
                            XrayGuaranteeGapSeverity.LIMITATION,
                            "<image>",
                            "0 non-JVM files",
                            "none",
                        ),
                    ),
            )
        val rootReadiness = rootClean.enforcementReadiness()
        assertEquals(true, rootReadiness.runsAsRootAdvisory)
        for (control in EnforcementControl.entries) {
            assertEquals(ControlReadinessTier.STATICALLY_CLEAN, rootReadiness.statusFor(control).tier)
        }
    }

    @Test
    fun `covers rank 1 caveats rank 2 opaque native rank 3 library counts and all five net effects`() {
        val caveatsReport =
            XrayReport(
                subjectName = "caveats",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "oci-layout", nonJvmFileCount = 3),
                artifacts = listOf(artifact(id = "jar:xmlpull", guaranteeGapCodes = listOf(XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT))),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS, XrayGuaranteeGapSeverity.LIMITATION, "<scan>", "iso", "x"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH, XrayGuaranteeGapSeverity.LIMITATION, "a", "ref", "x"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.UNRESOLVED_ENV_OR_SYSPROP, XrayGuaranteeGapSeverity.LIMITATION, "a", "env", "x"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED, XrayGuaranteeGapSeverity.LIMITATION, "<image>", "3", "x"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK, XrayGuaranteeGapSeverity.WARNING, "a", "zip", "x"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN, XrayGuaranteeGapSeverity.WARNING, "a", "dup", "x"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT, XrayGuaranteeGapSeverity.WARNING, "jar:xmlpull", "id", "x"),
                    ),
            )
        val caveReadiness = caveatsReport.enforcementReadiness()
        for (control in EnforcementControl.entries) {
            assertEquals(ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS, caveReadiness.statusFor(control).tier)
            assertTrue("NON_JVM_IMAGE_CONTENT_UNSCANNED" in caveReadiness.statusFor(control).caveats)
        }

        // NON_JVM gap with subject != "<image>" stays Rank 1 even without imageContext.
        val jarNonJvm =
            XrayReport(
                subjectName = "app.jar",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED, XrayGuaranteeGapSeverity.LIMITATION, "app.jar", "non-jvm", "x"),
                    ),
            )
        val jarNonJvmStatus = jarNonJvm.enforcementReadiness().statusFor(EnforcementControl.NO_EXEC)
        assertEquals(ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS, jarNonJvmStatus.tier)

        // All 5 NET_* effects independently trigger NO_NETWORK Rank 3; NATIVE_CODE_OPAQUE yields Rank 2 on non-native controls.
        for (netEffect in listOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )) {
            val report =
                XrayReport(
                    subjectName = "net-$netEffect",
                    completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                    artifacts =
                        listOf(
                            artifact(id = "com.net:a", effects = listOf(netEffect), clinitEffects = listOf(netEffect)),
                            artifact(id = "com.net:b", effects = listOf(netEffect)),
                        ),
                    guaranteeGaps =
                        listOf(
                            XrayGuaranteeGap(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE, XrayGuaranteeGapSeverity.LIMITATION, "com.nat:c", "jni", "opaque"),
                        ),
                )
            val r = report.enforcementReadiness()
            val net = r.statusFor(EnforcementControl.NO_NETWORK)
            assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, net.tier, netEffect.name)
            assertEquals(listOf("com.net:a", "com.net:b"), net.blockingArtifacts)
            assertEquals(1, net.clinitBlockerCount)
            assertEquals(1, net.nonClinitBlockerCount)
            assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, r.statusFor(EnforcementControl.NO_EXEC).tier)
            assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, r.statusFor(EnforcementControl.READ_ONLY_FS).tier)
            assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, r.statusFor(EnforcementControl.NO_NATIVE_FFI).tier)
        }

        // Bundled native libs / requiresNativeAccess / NATIVE_OR_FFI_CODE / FFI_DOWNCALL / NATIVE_LIB_LOAD all block NO_NATIVE_FFI.
        val nativeVariants =
            listOf(
                artifact(id = "n:1", effects = listOf(JvmEffect.JVM_EFFECT_FFI_DOWNCALL), clinitEffects = listOf(JvmEffect.JVM_EFFECT_FFI_DOWNCALL)),
                artifact(id = "n:2", effects = listOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD)),
                artifact(id = "n:3", riskFlags = listOf(XrayRiskFlag.NATIVE_OR_FFI_CODE)),
                artifact(id = "n:4", requiresNativeAccess = true),
                artifact(id = "n:5", bundledNativeLibraries = listOf("META-INF/native/libx.so")),
            )
        nativeVariants.forEach { art ->
            val r = XrayReport("nat", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, artifacts = listOf(art)).enforcementReadiness()
            assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, r.statusFor(EnforcementControl.NO_NATIVE_FFI).tier, art.id)
        }
        val ffiClinit =
            XrayReport("nat-clinit", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, artifacts = listOf(nativeVariants.first()))
                .enforcementReadiness()
                .statusFor(EnforcementControl.NO_NATIVE_FFI)
        assertEquals(1, ffiClinit.clinitBlockerCount)
        assertEquals(0, ffiClinit.nonClinitBlockerCount)
    }

    @Test
    fun `distinguishes shaded rank 4 app archive rank 5 shell posture and agentlib vs javaagent routing`() {
        val shaded =
            XrayReport(
                subjectName = "shaded",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        artifact(
                            id = "com.shade:uber",
                            embeddedCoordinates = listOf("a:a:1", "b:b:2"),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        ),
                        artifact(
                            id = "jar:unknown",
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT),
                        ),
                    ),
            ).enforcementReadiness()
        assertEquals(ControlReadinessTier.SHADED_OR_UNATTRIBUTED_BLOCKED, shaded.statusFor(EnforcementControl.NO_EXEC).tier)
        assertEquals(ControlReadinessTier.SHADED_OR_UNATTRIBUTED_BLOCKED, shaded.statusFor(EnforcementControl.READ_ONLY_FS).tier)
        assertEquals(1, shaded.statusFor(EnforcementControl.READ_ONLY_FS).clinitBlockerCount)

        val appAndShell =
            XrayReport(
                subjectName = "boot-app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "oci-layout", shellWrappedEntrypoint = true),
                artifacts =
                    listOf(
                        artifact(
                            id = "app:boot!/BOOT-INF/classes",
                            roles = listOf(XrayArtifactRole.APP_ARCHIVE),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            embeddedCoordinates = listOf("a:a:1", "b:b:2"),
                        ),
                    ),
            ).enforcementReadiness()
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, appAndShell.statusFor(EnforcementControl.READ_ONLY_FS).tier)
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, appAndShell.statusFor(EnforcementControl.NO_EXEC).tier)
        assertTrue("<image>:shell-entrypoint" in appAndShell.statusFor(EnforcementControl.NO_EXEC).blockingArtifacts)

        val agentLib =
            XrayReport(
                subjectName = "native-agent",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
                            XrayGuaranteeGapSeverity.WARNING,
                            "-agentlib:jdwp",
                            "Container JVM options attach native agent '-agentlib:jdwp'.",
                            "opaque",
                        ),
                    ),
            ).enforcementReadiness()
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, agentLib.statusFor(EnforcementControl.NO_NATIVE_FFI).tier)
        assertTrue("-agentlib:jdwp" in agentLib.statusFor(EnforcementControl.NO_NATIVE_FFI).blockingArtifacts)
        assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, agentLib.statusFor(EnforcementControl.NO_EXEC).tier)
        assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, agentLib.statusFor(EnforcementControl.NO_NETWORK).tier)
        assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, agentLib.statusFor(EnforcementControl.READ_ONLY_FS).tier)

        val agentPath =
            XrayReport(
                subjectName = "native-agentpath",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
                            XrayGuaranteeGapSeverity.WARNING,
                            "-agentpath:/opt/libprof.so",
                            "missing",
                            "opaque",
                        ),
                    ),
            ).enforcementReadiness()
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, agentPath.statusFor(EnforcementControl.NO_NATIVE_FFI).tier)
        assertEquals(ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED, agentPath.statusFor(EnforcementControl.NO_EXEC).tier)

        val javaAgent =
            XrayReport(
                subjectName = "javaagent",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
                            XrayGuaranteeGapSeverity.WARNING,
                            "-javaagent:/opt/agent.jar",
                            "Path not found in image.",
                            "unscanned",
                        ),
                    ),
            ).enforcementReadiness()
        for (control in EnforcementControl.entries) {
            assertEquals(ControlReadinessTier.INCOMPLETE_SCAN, javaAgent.statusFor(control).tier)
        }

        val partial =
            XrayReport(
                subjectName = "partial",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                unanalyzedArtifactCount = 2,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.UNANALYZED_CLASSFILE, XrayGuaranteeGapSeverity.INCOMPLETE, "x.class", "bad", "bad"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.UNANALYZED_ARTIFACT, XrayGuaranteeGapSeverity.INCOMPLETE, "x.jar", "bad", "bad"),
                    ),
            ).enforcementReadiness()
        for (control in EnforcementControl.entries) {
            assertEquals(ControlReadinessTier.INCOMPLETE_SCAN, partial.statusFor(control).tier)
            assertTrue("PARTIAL_UNVERIFIED" in partial.statusFor(control).caveats)
            assertTrue("UNANALYZED_ARTIFACTS:2" in partial.statusFor(control).caveats)
        }
    }

    @Test
    fun `json codec rejects JsonNull and non-object enforcementReadiness while accepting legacy reports`() {
        val legacyJson =
            """{"subjectName":"legacy","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[]}"""
        val legacy = XrayReport.fromJson(legacyJson)
        assertEquals("legacy", legacy.subjectName)
        val legacyExecStatus = legacy.enforcementReadiness().statusFor(EnforcementControl.NO_EXEC)
        assertEquals(ControlReadinessTier.STATICALLY_CLEAN, legacyExecStatus.tier)

        val roundTripped = XrayReport.fromJson(legacy.toJson())
        assertEquals(legacy, roundTripped)

        val validWithReadiness =
            """{"subjectName":"ok","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","enforcementReadiness":{"runsAsRootAdvisory":null,"controls":[""" +
                """{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_NETWORK","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"READ_ONLY_FS","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_NATIVE_FFI","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"}""" +
                """]},"guaranteeGaps":[],"artifacts":[]}"""
        assertEquals("ok", XrayReport.fromJson(validWithReadiness).subjectName)

        val partialControls =
            """{"controls":[{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"}]}"""
        val dupControls =
            """{"controls":[""" +
                """{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_NETWORK","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"READ_ONLY_FS","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"}""" +
                """]}"""
        val nullInner =
            """{"controls":[""" +
                """{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":null,"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_NETWORK","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"READ_ONLY_FS","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_NATIVE_FFI","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"}""" +
                """]}"""
        val nullRationale =
            """{"controls":[""" +
                """{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":null},""" +
                """{"control":"NO_NETWORK","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"READ_ONLY_FS","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                """{"control":"NO_NATIVE_FFI","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"}""" +
                """]}"""
        for (badField in listOf(
            """"enforcementReadiness":null""",
            """"enforcementReadiness":"bad"""",
            """"enforcementReadiness":[]""",
            """"enforcementReadiness":123""",
            """"enforcementReadiness":{}""",
            """"enforcementReadiness":{"controls":null}""",
            """"enforcementReadiness":{"controls":"bad"}""",
            """"enforcementReadiness":{"runsAsRootAdvisory":"true"}""",
            """"enforcementReadiness":{"runsAsRootAdvisory":1}""",
            """"enforcementReadiness":{"unknownKey":true,"controls":[]}""",
            """"enforcementReadiness":$partialControls""",
            """"enforcementReadiness":$dupControls""",
            """"enforcementReadiness":$nullInner""",
            """"enforcementReadiness":$nullRationale""",
            """"enforcementReadiness":{"controls":[{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":3,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"x"}]}""",
            """"enforcementReadiness":{"controls":[{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","clinitBlockerCount":-1,"blockingArtifacts":[],"nonClinitBlockerCount":0,"caveats":[],"rationale":"x"}]}""",
        )) {
            val ex =
                assertThrows(SbobFailureException::class.java) {
                    XrayReport.fromJson("""{"subjectName":"bad","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS",$badField,"guaranteeGaps":[],"artifacts":[]}""")
                }
            assertEquals(ExitCode.ERR_INVALID_INPUT, ex.exitCode, badField)
        }
        assertThrows(SbobFailureException::class.java) {
            XrayEnforcementReadiness(emptyList()).statusFor(EnforcementControl.NO_EXEC)
        }
    }

    @Test
    fun `keeps shell-wrapped non-JVM gap ignores null imageContext nonJvm escalation and benign second jar`() {
        val shellReport =
            XrayReport(
                subjectName = "shell-img",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "oci-layout", nonJvmFileCount = 0, shellWrappedEntrypoint = true),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED, XrayGuaranteeGapSeverity.LIMITATION, "<image>", "shell", "opaque"),
                    ),
            ).enforcementReadiness()
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, shellReport.statusFor(EnforcementControl.NO_EXEC).tier)
        assertEquals(ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS, shellReport.statusFor(EnforcementControl.NO_NETWORK).tier)

        val jarBase =
            XrayReport("app.jar", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS, imageContext = null, artifacts = listOf(artifact("com.a:one")))
        val imgWithFiles =
            jarBase.copy(
                imageContext = XrayImageContext(imageFormat = "oci-layout", nonJvmFileCount = 4),
                guaranteeGaps = listOf(XrayGuaranteeGap(XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED, XrayGuaranteeGapSeverity.LIMITATION, "<image>", "4", "opaque")),
            )
        assertFalse(XrayReportDiffer.diff(jarBase, imgWithFiles).nonJvmFileCountEscalated)

        val twoBenign =
            jarBase.copy(
                artifacts = listOf(artifact("com.a:one"), artifact("com.b:two")),
                guaranteeGaps = listOf(XrayGuaranteeGap(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS, XrayGuaranteeGapSeverity.LIMITATION, "<scan>", "iso", "iso")),
            )
        val twoJarDiff = XrayReportDiffer.diff(jarBase, twoBenign)
        assertFalse(twoJarDiff.hasReadinessRegression)
        assertFalse(twoJarDiff.hasEscalation)
    }

    @Test
    fun `diff detects nonJvmFileCount 0 to gt0 readiness regression and emits SARIF rule`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "oci-layout", nonJvmFileCount = 0),
                artifacts = listOf(artifact(id = "com.a:lib")),
            )
        val candNonJvm =
            base.copy(
                subjectName = "cand",
                imageContext = XrayImageContext(imageFormat = "oci-layout", nonJvmFileCount = 5),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
                            XrayGuaranteeGapSeverity.LIMITATION,
                            "<image>",
                            "5 non-JVM files",
                            "opaque",
                        ),
                    ),
            )
        val diff = XrayReportDiffer.diff(base, candNonJvm)
        assertTrue(diff.nonJvmFileCountEscalated)
        assertTrue(diff.hasReadinessRegression)
        assertTrue(diff.hasEscalation)
        assertTrue(diff.readinessDiffs.all { it.regressed })
        assertTrue(diff.toText().contains("ENFORCEMENT READINESS CHANGES (regressed=true)"))
        assertTrue(diff.toText().contains("nonJvmFileCount escalated (0 -> >0)"))
        assertTrue(diff.toMarkdown().contains("## Enforcement Readiness Changes"))
        val diffJson = Json.parseToJsonElement(diff.toJson()).jsonObject
        assertTrue(diffJson["hasReadinessRegression"]!!.jsonPrimitive.boolean)
        assertTrue(diffJson["nonJvmFileCountEscalated"]!!.jsonPrimitive.boolean)
        assertEquals(4, diffJson["readinessDiffs"]!!.jsonArray.size)
        val sarif = Json.parseToJsonElement(diff.toSarif()).jsonObject
        val results =
            sarif["runs"]!!
                .jsonArray[0]
                .jsonObject["results"]!!
                .jsonArray
                .map { it.jsonObject }
        assertTrue(results.any { it["ruleId"]!!.jsonPrimitive.content == "SBOB_XRAY_READINESS_REGRESSION" })
        assertEquals(
            0,
            diffJson["readinessDiffs"]!!
                .jsonArray[0]
                .jsonObject["baselineRank"]!!
                .jsonPrimitive.int,
        )

        // nonJvmFileCount > 0 -> > 0 without rank jump must NOT flag nonJvmFileCountEscalated.
        val sameNonJvm =
            XrayReportDiffer.diff(
                candNonJvm,
                candNonJvm.copy(imageContext = XrayImageContext(imageFormat = "oci-layout", nonJvmFileCount = 8)),
            )
        assertFalse(sameNonJvm.nonJvmFileCountEscalated)
        assertFalse(sameNonJvm.hasReadinessRegression)
        assertFalse(sameNonJvm.hasEscalation)

        // Html includes compact readiness pills and advisory root pill.
        val html = base.copy(imageContext = XrayImageContext(imageFormat = "oci-layout", runsAsRoot = true)).toHtml()
        assertTrue(html.contains("renderReadinessStrip()"))
        assertTrue(html.contains("readiness-pill readiness-tier-"))
        assertTrue(html.contains("ADVISORY: runsAsRoot=true"))
        assertFalse(html.contains("innerHTML"))
    }

    @Test
    fun `diff escalates when added second jar carries per-artifact ISOLATED_PER_JAR_ANALYSIS gap`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = listOf(artifact(id = "com.a:one")),
            )
        val cand =
            base.copy(
                subjectName = "cand",
                artifacts = listOf(artifact(id = "com.a:one"), artifact(id = "com.b:two")),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS, XrayGuaranteeGapSeverity.LIMITATION, "<scan>", "iso", "iso"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS, XrayGuaranteeGapSeverity.LIMITATION, "com.b:two", "url param", "ext"),
                    ),
            )
        val diff = XrayReportDiffer.diff(base, cand)
        assertTrue(diff.hasReadinessRegression)
        assertTrue(diff.hasEscalation)
        assertTrue(diff.readinessDiffs.all { it.regressed })
        val sarifResults =
            Json
                .parseToJsonElement(diff.toSarif())
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject["results"]!!
                .jsonArray
                .map { it.jsonObject }
                .filter { it["ruleId"]!!.jsonPrimitive.content == "SBOB_XRAY_READINESS_REGRESSION" }
        assertTrue(sarifResults.isNotEmpty())
        assertTrue(sarifResults.all { it["level"]!!.jsonPrimitive.content == "warning" })
    }

    @Test
    fun `renders same-tier blocker deltas, sanitizes terminal and markdown, and assigns SARIF warning vs error levels`() {
        val nastyAdded = "evil|col`tick\u001B[31mRED\r\nSPOOF"
        val nastyRemoved = "old|pipe`end\nLINE2"
        val sameTierDiff =
            XrayDiffReport(
                baselineSubject = "base",
                candidateSubject = "cand",
                baselineCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                completenessRegressed = false,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 0,
                readinessDiffs =
                    listOf(
                        XrayControlReadinessDiff(
                            control = EnforcementControl.NO_NETWORK,
                            baselineTier = ControlReadinessTier.LIBRARY_ONLY_BLOCKED,
                            candidateTier = ControlReadinessTier.LIBRARY_ONLY_BLOCKED,
                            addedBlockers = listOf(nastyAdded),
                            removedBlockers = listOf(nastyRemoved),
                            regressed = false,
                        ),
                    ),
            )
        val text = sameTierDiff.toText()
        assertTrue("ENFORCEMENT READINESS CHANGES (regressed=false)" in text)
        assertTrue("+blockers:" in text && "-blockers:" in text)
        assertFalse('\u001B' in text)
        assertTrue(text.lineSequence().none { it.startsWith("SPOOF") || it.startsWith("LINE2") })

        val md = sameTierDiff.toMarkdown()
        val row = md.lineSequence().first { it.startsWith("| `NO_NETWORK` |") }
        assertTrue("evil\\|col" in row, "Expected escaped pipe in Markdown table row: $row")
        assertTrue("old\\|pipe" in row, "Expected escaped pipe in removed blocker: $row")
        assertTrue("``" in row, "Expected double-backtick fence for embedded backticks: $row")
        assertFalse('\n' in row)

        val mixedSeverityDiff =
            sameTierDiff.copy(
                nonJvmFileCountEscalated = true,
                readinessDiffs =
                    listOf(
                        XrayControlReadinessDiff(
                            control = EnforcementControl.NO_EXEC,
                            baselineTier = ControlReadinessTier.STATICALLY_CLEAN,
                            candidateTier = ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS,
                            addedBlockers = listOf(nastyAdded),
                            regressed = true,
                        ),
                        XrayControlReadinessDiff(
                            control = EnforcementControl.NO_NETWORK,
                            baselineTier = ControlReadinessTier.STATICALLY_CLEAN,
                            candidateTier = ControlReadinessTier.OPAQUE_NATIVE_UNVERIFIED,
                            regressed = true,
                        ),
                    ),
            )
        val sarifResults =
            Json
                .parseToJsonElement(mixedSeverityDiff.toSarif())
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject["results"]!!
                .jsonArray
                .map { it.jsonObject }
                .filter { it["ruleId"]!!.jsonPrimitive.content == "SBOB_XRAY_READINESS_REGRESSION" }
        val nonJvm = sarifResults.single { "sbob-xray/image" in it.toString() }
        val rank1 = sarifResults.single { "NO_EXEC" in it["message"]!!.jsonObject["text"]!!.jsonPrimitive.content }
        val rank2 = sarifResults.single { "NO_NETWORK" in it["message"]!!.jsonObject["text"]!!.jsonPrimitive.content }
        val rank1Text = rank1["message"]!!.jsonObject["text"]!!.jsonPrimitive.content
        assertEquals("error", nonJvm["level"]!!.jsonPrimitive.content)
        assertEquals("warning", rank1["level"]!!.jsonPrimitive.content)
        assertEquals("error", rank2["level"]!!.jsonPrimitive.content)
        assertFalse('\u001B' in rank1Text)
        assertFalse('\r' in rank1Text)
        assertFalse('\n' in rank1Text)
        assertTrue("evil|col`tickRED  SPOOF" in rank1Text, "Expected sanitized blocker in SARIF message: $rank1Text")
    }

    private fun artifact(
        id: String,
        roles: List<XrayArtifactRole> = listOf(XrayArtifactRole.LIBRARY),
        effects: List<JvmEffect> = emptyList(),
        clinitEffects: List<JvmEffect> = emptyList(),
        riskFlags: List<XrayRiskFlag> = emptyList(),
        embeddedCoordinates: List<String> = emptyList(),
        requiresNativeAccess: Boolean = false,
        bundledNativeLibraries: List<String> = emptyList(),
        guaranteeGapCodes: List<XrayGuaranteeGapCode> = emptyList(),
    ): XrayArtifactReport =
        XrayArtifactReport(
            id = id,
            sha256 = "0".repeat(64),
            location = "$id.jar",
            embeddedCoordinates = embeddedCoordinates,
            roles = roles,
            effects = effects,
            clinitEffects = clinitEffects,
            requiresNativeAccess = requiresNativeAccess,
            bundledNativeLibraries = bundledNativeLibraries,
            riskFlags = riskFlags,
            guaranteeGapCodes = guaranteeGapCodes,
        )

    @Test
    fun `treats DUPLICATE_CLASS_BYTECODE_DIVERGENCE as rank 1 static caveat`() {
        val report =
            XrayReport(
                subjectName = "dup-bytecode",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = listOf(artifact(id = "com.dup:a", guaranteeGapCodes = listOf(XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE))),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
                            XrayGuaranteeGapSeverity.WARNING,
                            "<scan>",
                            "1 divergent class",
                            "classpath order",
                        ),
                    ),
            )
        val readiness = report.enforcementReadiness()
        for (control in EnforcementControl.entries) {
            val status = readiness.statusFor(control)
            assertEquals(ControlReadinessTier.CANDIDATE_WITH_STATIC_CAVEATS, status.tier)
            assertTrue("DUPLICATE_CLASS_BYTECODE_DIVERGENCE" in status.caveats)
        }
    }

    @Test
    fun `derives reachability blocker breakdown without weakening tier and preserves 7-arg ctor and JSON compatibility`() {
        val compat =
            ControlReadinessStatus(
                EnforcementControl.NO_EXEC,
                ControlReadinessTier.LIBRARY_ONLY_BLOCKED,
                listOf("com.a:exec"),
                0,
                1,
                emptyList(),
                "1 library blocker(s).",
            )
        assertTrue(compat.appReachableBlockingArtifacts.isEmpty())
        assertTrue(compat.jarOnlyBlockingArtifacts.isEmpty())

        val report =
            XrayReport(
                subjectName = "reach-app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext = XrayImageContext(imageFormat = "oci-layout", shellWrappedEntrypoint = true),
                appPackagePrefixes = listOf("com/acme/"),
                artifacts =
                    listOf(
                        artifact(id = "com.dep:exec-dormant", effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)),
                        XrayArtifactReport(
                            id = "com.dep:net-active",
                            sha256 = "1".repeat(64),
                            location = "net-active.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        ),
                        artifact(
                            id = "com.dep:fs-clinit",
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        ),
                        artifact(id = "com.dep:ffi-dormant", effects = listOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD)),
                        artifact(
                            id = "com.dep:ffi-flag",
                            effects = listOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
                            riskFlags = listOf(XrayRiskFlag.NATIVE_OR_FFI_CODE),
                        ),
                        artifact(id = "com.dep:ffi-access", requiresNativeAccess = true),
                        artifact(id = "com.dep:ffi-bundled", bundledNativeLibraries = listOf("META-INF/native/liba.so")),
                    ),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
                            XrayGuaranteeGapSeverity.WARNING,
                            "-agentlib:jdwp",
                            "native agent",
                            "opaque",
                        ),
                    ),
            )

        val readiness = report.enforcementReadiness()
        val exec = readiness.statusFor(EnforcementControl.NO_EXEC)
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, exec.tier)
        assertEquals(listOf("<image>:shell-entrypoint"), exec.appReachableBlockingArtifacts)
        assertEquals(listOf("com.dep:exec-dormant"), exec.jarOnlyBlockingArtifacts)

        val net = readiness.statusFor(EnforcementControl.NO_NETWORK)
        assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, net.tier)
        assertEquals(listOf("com.dep:net-active"), net.appReachableBlockingArtifacts)
        assertTrue(net.jarOnlyBlockingArtifacts.isEmpty())

        val fs = readiness.statusFor(EnforcementControl.READ_ONLY_FS)
        assertEquals(ControlReadinessTier.LIBRARY_ONLY_BLOCKED, fs.tier)
        assertEquals(listOf("com.dep:fs-clinit"), fs.appReachableBlockingArtifacts)
        assertTrue(fs.jarOnlyBlockingArtifacts.isEmpty())

        val ffi = readiness.statusFor(EnforcementControl.NO_NATIVE_FFI)
        assertEquals(ControlReadinessTier.APP_OR_POSTURE_BLOCKED, ffi.tier)
        assertEquals(
            listOf("-agentlib:jdwp", "com.dep:ffi-access", "com.dep:ffi-bundled", "com.dep:ffi-flag"),
            ffi.appReachableBlockingArtifacts,
        )
        assertEquals(listOf("com.dep:ffi-dormant"), ffi.jarOnlyBlockingArtifacts)

        val text = report.toText()
        assertTrue("(appReachable=1, jarOnly=1)" in text, text)
        assertTrue("(appReachable=1, jarOnly=0)" in text, text)
        assertTrue("(appReachable=4, jarOnly=1)" in text, text)

        val md = report.toMarkdown()
        assertTrue("(appReachable=1, jarOnly=1)" in md, md)
        assertTrue("(appReachable=4, jarOnly=1)" in md, md)

        val json = report.toJson()
        val parsedJson = Json.parseToJsonElement(json).jsonObject
        val execCtrl =
            parsedJson["enforcementReadiness"]!!
                .jsonObject["controls"]!!
                .jsonArray
                .first { it.jsonObject["control"]!!.jsonPrimitive.content == "NO_EXEC" }
                .jsonObject
        assertEquals(
            listOf("<image>:shell-entrypoint"),
            execCtrl["appReachableBlockingArtifacts"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals(
            listOf("com.dep:exec-dormant"),
            execCtrl["jarOnlyBlockingArtifacts"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals(report, XrayReport.fromJson(json))

        val noReach =
            report.copy(
                appPackagePrefixes = emptyList(),
                artifacts = report.artifacts.map { it.copy(appReachableEffects = emptySet()) },
            )
        val noReachText = noReach.toText()
        assertFalse("(appReachable=" in noReachText)
        assertTrue(
            noReach
                .enforcementReadiness()
                .statusFor(EnforcementControl.NO_EXEC)
                .appReachableBlockingArtifacts
                .isEmpty(),
        )
        assertTrue(
            noReach
                .enforcementReadiness()
                .statusFor(EnforcementControl.NO_EXEC)
                .jarOnlyBlockingArtifacts
                .isEmpty(),
        )

        val badBreakdownPayloads =
            listOf(
                """"appReachableBlockingArtifacts":null""",
                """"appReachableBlockingArtifacts":[123]""",
                """"jarOnlyBlockingArtifacts":null""",
                """"jarOnlyBlockingArtifacts":"bad"""",
            )
        for (badField in badBreakdownPayloads) {
            val badJson =
                """{"subjectName":"bad","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","enforcementReadiness":{"controls":[""" +
                    """{"control":"NO_EXEC","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok",$badField},""" +
                    """{"control":"NO_NETWORK","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                    """{"control":"READ_ONLY_FS","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"},""" +
                    """{"control":"NO_NATIVE_FFI","tier":"STATICALLY_CLEAN","rank":0,"blockingArtifacts":[],"clinitBlockerCount":0,"nonClinitBlockerCount":0,"caveats":[],"rationale":"ok"}""" +
                    """]},"guaranteeGaps":[],"artifacts":[]}"""
            val ex = assertThrows(SbobFailureException::class.java) { XrayReport.fromJson(badJson) }
            assertEquals(ExitCode.ERR_INVALID_INPUT, ex.exitCode, badField)
        }
    }
}
