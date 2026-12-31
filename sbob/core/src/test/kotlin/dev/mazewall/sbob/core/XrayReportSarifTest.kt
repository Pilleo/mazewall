package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class XrayReportSarifTest {
    @Test
    fun `emits clean SARIF 2_1_0 envelope provenance and static limitation notification`() {
        val sha = "abcdef0123456789".repeat(4)
        val report =
            XrayReport(
                subjectName = "clean-app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                analyzerVersion = "0.2.0",
                catalogSha256 = sha,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            code = XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS,
                            severity = XrayGuaranteeGapSeverity.LIMITATION,
                            subject = "<scan>",
                            why = "isolated",
                            whatCannotBeGuaranteed = "cross-jar",
                        ),
                    ),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.example:safe",
                            sha256 = "1".repeat(64),
                            location = "safe.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY, XrayArtifactRole.APP_ARCHIVE, XrayArtifactRole.SERVICE_PROVIDER),
                            envVars = listOf("STATIC_ONLY"),
                        ),
                    ),
            )
        val sarif = report.toSarif()
        assertEquals(sarif, report.render(XrayOutputFormat.SARIF))

        val root = Json.parseToJsonElement(sarif).jsonObject
        assertEquals("https://json.schemastore.org/sarif-2.1.0.json", root["\$schema"]!!.jsonPrimitive.content)
        assertEquals("2.1.0", root["version"]!!.jsonPrimitive.content)

        val run = root["runs"]!!.jsonArray[0].jsonObject
        assertEquals(
            "mazewall-sbob-xray",
            run["tool"]!!
                .jsonObject["driver"]!!
                .jsonObject["name"]!!
                .jsonPrimitive.content,
        )
        val props = run["properties"]!!.jsonObject
        assertEquals("COMPLETE_WITH_STATIC_LIMITATIONS", props["completeness"]!!.jsonPrimitive.content)
        assertEquals(1, props["analyzedArtifactCount"]!!.jsonPrimitive.int)
        assertEquals(0, props["unanalyzedArtifactCount"]!!.jsonPrimitive.int)
        assertEquals(0, props["incompleteGapCount"]!!.jsonPrimitive.int)
        assertEquals(0, props["warningGapCount"]!!.jsonPrimitive.int)
        assertEquals(1, props["limitationGapCount"]!!.jsonPrimitive.int)
        assertEquals("0.2.0", props["analyzerVersion"]!!.jsonPrimitive.content)
        assertEquals(sha, props["catalogSha256"]!!.jsonPrimitive.content)
        assertTrue(props["disclaimer"]!!.jsonPrimitive.content.contains("NO ESCALATION"))

        val notif =
            run["invocations"]!!
                .jsonArray[0]
                .jsonObject["toolExecutionNotifications"]!!
                .jsonArray
                .single()
                .jsonObject
        assertEquals("note", notif["level"]!!.jsonPrimitive.content)
        assertEquals("SBOB_XRAY_STATIC_LIMITATIONS", notif["descriptor"]!!.jsonObject["id"]!!.jsonPrimitive.content)
        assertTrue(run["results"]!!.jsonArray.isEmpty())
    }

    @Test
    fun `emits all scan SARIF rules with expected severities and skips LIMITATION and artifact-scoped global gaps`() {
        val report =
            XrayReport(
                subjectName = "risky-image",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                unanalyzedArtifactCount = 2,
                imageContext =
                    XrayImageContext(
                        imageFormat = "oci-layout",
                        runsAsRoot = true,
                        shellWrappedEntrypoint = false,
                        detectedJvmFlags = listOf("-javaagent:/opt/agent\u001B[31m\u202E.jar"),
                    ),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.UNANALYZED_ARTIFACT, XrayGuaranteeGapSeverity.INCOMPLETE, "<scan>", "missing\u001B[32m layer", "completeness"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE, XrayGuaranteeGapSeverity.WARNING, "<image>", "dup class", "order"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH, XrayGuaranteeGapSeverity.LIMITATION, "<scan>", "refl", "dynamic"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK, XrayGuaranteeGapSeverity.WARNING, "com.risk:all\u001B[31m\u202E", "zip fallback", "entries"),
                    ),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.risk:all\u001B[31m\u202E",
                            sha256 = "2".repeat(64),
                            location = "all.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY, XrayArtifactRole.JVM_AGENT),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            requiresNativeAccess = true,
                            bundledNativeLibraries = listOf("META-INF/native/lib\u001B]8;;https://evil\u0007.so"),
                            readsFullEnv = true,
                            hasDynamicEnv = true,
                            witnesses =
                                listOf(
                                    XrayWitness("CLINIT_OS_SINK", "com/risk/Boot#<clinit>()V", "clinit exec", emptyList(), "Boot.java", 14),
                                    XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/risk/Run#go()V", "exec", emptyList(), "Run.java", 27),
                                    XrayWitness("NATIVE_OR_FFI_CODE", "com/risk/Nat#load()V", "dlopen", emptyList(), "Nat.java", 8),
                                ),
                        ),
                    ),
            )
        val run = sarifRun(report)
        val results = run["results"]!!.jsonArray.map { it.jsonObject }
        val byRule = results.groupBy { ruleId(it) }

        assertEquals(
            setOf(
                "SBOB_XRAY_SCAN_INCOMPLETE",
                "SBOB_XRAY_GLOBAL_GAP",
                "SBOB_XRAY_IMAGE_POSTURE",
                "SBOB_XRAY_RISK_FLAG",
                "SBOB_XRAY_CLINIT_SINK",
                "SBOB_XRAY_PRIVILEGED_ROLE",
                "SBOB_XRAY_OS_EFFECT",
                "SBOB_XRAY_NATIVE_OR_FFI",
                "SBOB_XRAY_ENV_ACCESS",
            ),
            byRule.keys,
        )
        assertEquals("error", levelOf(byRule.getValue("SBOB_XRAY_SCAN_INCOMPLETE").single()))
        assertEquals(2, byRule.getValue("SBOB_XRAY_GLOBAL_GAP").size)
        assertEquals(setOf("error", "warning"), byRule.getValue("SBOB_XRAY_GLOBAL_GAP").map(::levelOf).toSet())
        assertEquals("error", levelOf(byRule.getValue("SBOB_XRAY_IMAGE_POSTURE").single()))
        assertEquals("error", levelOf(byRule.getValue("SBOB_XRAY_RISK_FLAG").single()))
        assertEquals("error", levelOf(byRule.getValue("SBOB_XRAY_CLINIT_SINK").single()))
        assertEquals("error", levelOf(byRule.getValue("SBOB_XRAY_PRIVILEGED_ROLE").single()))
        assertEquals("warning", levelOf(byRule.getValue("SBOB_XRAY_OS_EFFECT").single()))
        assertEquals("warning", levelOf(byRule.getValue("SBOB_XRAY_NATIVE_OR_FFI").single()))
        assertEquals("warning", levelOf(byRule.getValue("SBOB_XRAY_ENV_ACCESS").single()))

        val ruleIds =
            run["tool"]!!
                .jsonObject["driver"]!!
                .jsonObject["rules"]!!
                .jsonArray
                .map { it.jsonObject["id"]!!.jsonPrimitive.content }
        assertEquals(ruleIds.distinct(), ruleIds)
        results.forEach { res ->
            assertNoAnsiOrBidi(messageOf(res))
            assertEquals(64, fingerprintOf(res).length)
        }
        assertEquals("com/risk/Boot.java", uriOf(physLoc(byRule.getValue("SBOB_XRAY_CLINIT_SINK").single())))
        assertEquals(14, startLineOf(physLoc(byRule.getValue("SBOB_XRAY_CLINIT_SINK").single())))
        assertEquals("com/risk/Run.java", uriOf(physLoc(byRule.getValue("SBOB_XRAY_OS_EFFECT").single())))
        assertEquals(27, startLineOf(physLoc(byRule.getValue("SBOB_XRAY_OS_EFFECT").single())))
        assertEquals("com/risk/Nat.java", uriOf(physLoc(byRule.getValue("SBOB_XRAY_NATIVE_OR_FFI").single())))
        assertEquals(8, startLineOf(physLoc(byRule.getValue("SBOB_XRAY_NATIVE_OR_FFI").single())))
        assertEquals("all.jar", uriOf(physLoc(byRule.getValue("SBOB_XRAY_PRIVILEGED_ROLE").single())))
        assertFalse("region" in physLoc(byRule.getValue("SBOB_XRAY_PRIVILEGED_ROLE").single()))
        assertEquals("all.jar", uriOf(physLoc(byRule.getValue("SBOB_XRAY_ENV_ACCESS").single())))
    }

    @Test
    fun `downgrades jar-only OS effects to note warns on jvm flags posture and anchors deepest app frame with stable fingerprints`() {
        val flagOnlyReport =
            XrayReport(
                subjectName = "flags-only",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext =
                    XrayImageContext(
                        imageFormat = "oci-layout",
                        runsAsRoot = false,
                        shellWrappedEntrypoint = false,
                        detectedJvmFlags = listOf("--enable-native-access=ALL-UNNAMED"),
                    ),
            )
        val postureRes =
            sarifRun(flagOnlyReport)["results"]!!
                .jsonArray
                .single()
                .jsonObject
        assertEquals("SBOB_XRAY_IMAGE_POSTURE", ruleId(postureRes))
        assertEquals("warning", levelOf(postureRes))

        val base =
            XrayReport(
                subjectName = "reach-app",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = listOf("com.app"),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dep:reachable",
                            sha256 = "3".repeat(64),
                            location = "reachable.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = "JVM_EFFECT_NET_CONNECT_TCP",
                                        caller = "com/dep/Client#call()V",
                                        detail = "Socket#connect",
                                        callChain = listOf("com/app/Entry#main()V", "com/app/Service#run()V", "com/dep/Client#call()V"),
                                        sourceFile = "Client.java",
                                        lineNumber = 80,
                                        reachability = XrayReachability.APP_REACHABLE,
                                        callChainLocations = listOf("Entry.java:10", "Service.java:42", "Client.java:80"),
                                    ),
                                ),
                        ),
                        XrayArtifactReport(
                            id = "com.dep:jaronly",
                            sha256 = "4".repeat(64),
                            location = "jaronly.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            appReachableEffects = emptySet(),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = "JVM_EFFECT_PROCESS_EXEC",
                                        caller = "com/dep/Unused#exec()V",
                                        detail = "ProcessBuilder#start",
                                        sourceFile = "Unused.java",
                                        lineNumber = 19,
                                        reachability = XrayReachability.PRESENT_IN_JAR_ONLY,
                                    ),
                                ),
                        ),
                    ),
            )
        val results = sarifRun(base)["results"]!!.jsonArray.map { it.jsonObject }
        val reachRes = results.single { "com.dep:reachable" in messageOf(it) }
        val jarOnlyRes = results.single { "com.dep:jaronly" in messageOf(it) }
        assertEquals("warning", levelOf(reachRes))
        assertEquals("com/app/Service.java", uriOf(physLoc(reachRes)))
        assertEquals(42, startLineOf(physLoc(reachRes)))
        assertEquals("note", levelOf(jarOnlyRes))
        assertEquals("com/dep/Unused.java", uriOf(physLoc(jarOnlyRes)))
        assertEquals(19, startLineOf(physLoc(jarOnlyRes)))

        val shifted =
            base.copy(
                artifacts =
                    listOf(
                        base.artifacts[0].copy(
                            witnesses =
                                listOf(
                                    base.artifacts[0].witnesses[0].copy(
                                        lineNumber = 180,
                                        callChainLocations = listOf("Entry.java:10", "Service.java:142", "Client.java:180"),
                                    ),
                                ),
                        ),
                        base.artifacts[1],
                    ),
            )
        val shiftedReach =
            sarifRun(shifted)["results"]!!
                .jsonArray
                .map { it.jsonObject }
                .single { "com.dep:reachable" in messageOf(it) }
        assertEquals(142, startLineOf(physLoc(shiftedReach)))
        assertEquals(fingerprintOf(reachRes), fingerprintOf(shiftedReach))
    }

    @Test
    fun `keeps OS effect at warning when appPackagePrefixes unmatched or mixed with null reachability`() {
        val report =
            XrayReport(
                subjectName = "unmatched-reach",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = listOf("com.app"),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dep:unanalyzed-witness",
                            sha256 = "5".repeat(64),
                            location = "u.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            appReachableEffects = emptySet(),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = "JVM_EFFECT_PROCESS_EXEC",
                                        caller = "com/dep/A#run()V",
                                        detail = "exec",
                                        sourceFile = "A.java",
                                        lineNumber = 12,
                                        reachability = null,
                                    ),
                                ),
                        ),
                        XrayArtifactReport(
                            id = "com.dep:mixed-witness",
                            sha256 = "6".repeat(64),
                            location = "m.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            appReachableEffects = emptySet(),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = "JVM_EFFECT_NET_CONNECT_TCP",
                                        caller = "com/dep/B#net()V",
                                        detail = "connect",
                                        sourceFile = "B.java",
                                        lineNumber = 5,
                                        reachability = XrayReachability.PRESENT_IN_JAR_ONLY,
                                    ),
                                    XrayWitness(
                                        category = "JVM_EFFECT_NET_CONNECT_TCP",
                                        caller = "com/dep/B#other()V",
                                        detail = "connect2",
                                        sourceFile = "B.java",
                                        lineNumber = 9,
                                        reachability = null,
                                    ),
                                ),
                        ),
                        XrayArtifactReport(
                            id = "com.dep:no-witness",
                            sha256 = "7".repeat(64),
                            location = "n.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                            appReachableEffects = emptySet(),
                            witnesses = emptyList(),
                        ),
                    ),
            )
        val results =
            sarifRun(report)["results"]!!
                .jsonArray
                .map { it.jsonObject }
                .filter { ruleId(it) == "SBOB_XRAY_OS_EFFECT" }
        assertEquals(3, results.size)
        results.forEach { res ->
            assertEquals("warning", levelOf(res), "Expected warning for ${messageOf(res)}")
            assertFalse("(jar-only)" in messageOf(res), "Unexpected (jar-only) in ${messageOf(res)}")
        }
    }

    @Test
    fun `covers shellWrappedEntrypoint unanalyzed count deepest app frame skipping percent encoding and notification sanitization`() {
        val shellReport =
            XrayReport(
                subjectName = "shell-and-partial",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                unanalyzedArtifactCount = 1,
                imageContext =
                    XrayImageContext(
                        imageFormat = "oci-layout",
                        runsAsRoot = false,
                        shellWrappedEntrypoint = true,
                    ),
            )
        val shellResults =
            sarifRun(shellReport)["results"]!!
                .jsonArray
                .map { it.jsonObject }
                .associateBy(::ruleId)
        assertEquals("error", levelOf(shellResults.getValue("SBOB_XRAY_SCAN_INCOMPLETE")))
        assertEquals("error", levelOf(shellResults.getValue("SBOB_XRAY_IMAGE_POSTURE")))

        val frameReport =
            XrayReport(
                subjectName = "skip-frames",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                appPackagePrefixes = listOf("com.app"),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dep:chain",
                            sha256 = "8".repeat(64),
                            location = "chain.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            appReachableEffects = setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = "JVM_EFFECT_NET_CONNECT_TCP",
                                        caller = "com/dep/Http#get()V",
                                        detail = "connect",
                                        callChain =
                                            listOf(
                                                "com/app/Main#main()V",
                                                "com/app/Service#call()V",
                                                "com/app/NoLoc#wrap()V",
                                                "com/dep/Http#get()V",
                                            ),
                                        sourceFile = "Http.java",
                                        lineNumber = 99,
                                        reachability = XrayReachability.APP_REACHABLE,
                                        callChainLocations = listOf("Main.java:10", "Service.java:33", null, "Http.java:99"),
                                    ),
                                ),
                        ),
                    ),
            )
        val frameRes = sarifRun(frameReport)["results"]!!.jsonArray.single().jsonObject
        assertEquals("com/app/Service.java", uriOf(physLoc(frameRes)))
        assertEquals(33, startLineOf(physLoc(frameRes)))

        assertEquals(
            "dir/my%20file%251%5Cname.jar",
            dev.mazewall.sbob.core.internal.XraySarifSupport
                .toSarifUri("/dir/my file%1\\name.jar"),
        )
        assertEquals(
            "a%20b%25c%5Cd/e",
            dev.mazewall.sbob.core.internal
                .percentEncodeSarifUri("a b%c\\d/e"),
        )

        val rawDoc =
            dev.mazewall.sbob.core.internal.XraySarifSupport.renderDocument(
                driverName = "test-driver",
                ruleDescriptions = emptyMap(),
                findings = emptyList(),
                properties = JsonObject(emptyMap()),
                notifications = listOf("TEST_ID" to "hello\u001B[31m\u202Eworld"),
            )
        val notifText =
            Json
                .parseToJsonElement(rawDoc)
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject["invocations"]!!
                .jsonArray[0]
                .jsonObject["toolExecutionNotifications"]!!
                .jsonArray
                .single()
                .jsonObject["message"]!!
                .jsonObject["text"]!!
                .jsonPrimitive
                .content
        assertNoAnsiOrBidi(notifText)
        assertEquals("helloworld", notifText)
    }

    private fun sarifRun(report: XrayReport): JsonObject =
        Json
            .parseToJsonElement(report.toSarif())
            .jsonObject["runs"]!!
            .jsonArray[0]
            .jsonObject

    private fun ruleId(res: JsonObject): String = res["ruleId"]!!.jsonPrimitive.content

    private fun levelOf(res: JsonObject): String = res["level"]!!.jsonPrimitive.content

    private fun messageOf(res: JsonObject): String =
        res["message"]!!
            .jsonObject["text"]!!
            .jsonPrimitive
            .content

    private fun fingerprintOf(res: JsonObject): String =
        res["partialFingerprints"]!!
            .jsonObject["sbobXrayFindingV1"]!!
            .jsonPrimitive
            .content

    private fun physLoc(res: JsonObject): JsonObject =
        res["locations"]!!
            .jsonArray[0]
            .jsonObject["physicalLocation"]!!
            .jsonObject

    private fun uriOf(phys: JsonObject): String =
        phys["artifactLocation"]!!
            .jsonObject["uri"]!!
            .jsonPrimitive
            .content

    private fun startLineOf(phys: JsonObject): Int =
        phys["region"]!!
            .jsonObject["startLine"]!!
            .jsonPrimitive
            .int

    private fun assertNoAnsiOrBidi(text: String) {
        assertFalse('\u001B' in text, "ANSI leaked: $text")
        assertFalse('\u202E' in text, "BiDi leaked: $text")
        assertFalse('\u0007' in text, "BEL leaked: $text")
    }
}
