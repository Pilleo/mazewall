package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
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
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class XrayDiffAndCodecPitestTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `round-trips full XrayReport JSON losslessly and handles optional defaults`() {
        val full = buildSampleBaseline()
        val json = full.toJson()
        assertEquals(full, XrayReport.fromJson(json))
        val file = tempDir.resolve("baseline.json")
        Files.writeString(file, json, StandardCharsets.UTF_8)
        assertEquals(full, XrayReport.readJson(file))

        val minimalJson =
            """{"subjectName":"min","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a:b","sha256":"${"0".repeat(64)}","location":"a.jar","witnesses":null}],"imageContext":null}"""
        val parsedMin = XrayReport.fromJson(minimalJson)
        assertEquals("min", parsedMin.subjectName)
        assertNull(parsedMin.imageContext)
        assertEquals(0, parsedMin.unanalyzedArtifactCount)
        assertTrue(
            parsedMin.artifacts
            .single()
            .witnesses
            .isEmpty(),
        )

        val minImgJson =
            """{"subjectName":"img","completeness":"PARTIAL_UNVERIFIED","imageContext":{"imageFormat":"rootfs-dir","user":null,"detectedJdkFeature":null},"guaranteeGaps":[],"artifacts":[]}"""
        val parsedImg = XrayReport.fromJson(minImgJson)
        assertEquals("rootfs-dir", parsedImg.imageContext?.imageFormat)
        assertFalse(parsedImg.imageContext?.runsAsRoot ?: true)
        assertEquals(0, parsedImg.imageContext?.nonJvmFileCount)
    }

    @Test
    fun `XrayReport JSON codec fails closed on malformed oversized missing and invalid-type inputs`() {
        assertInvalidInput { XrayReport.readJson(tempDir.resolve("missing.json")) }
        assertInvalidInput { XrayReport.fromJson("{not-json") }
        assertInvalidInput { XrayReport.fromJson("[]") }
        assertInvalidInput { XrayReport.fromJson("""{"completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[]}""") }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":123,"completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[]}""") }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":"s","completeness":"NOPE","guaranteeGaps":[],"artifacts":[]}""") }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","unanalyzedArtifactCount":"1","guaranteeGaps":[],"artifacts":[]}""") }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","unanalyzedArtifactCount":1.5,"guaranteeGaps":[],"artifacts":[]}""") }
        assertInvalidInput {
            XrayReport
                .fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","imageContext":{"imageFormat":"oci-layout","runsAsRoot":"true"},"guaranteeGaps":[],"artifacts":[]}""")
        }
        assertInvalidInput {
            XrayReport
                .fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","imageContext":{"imageFormat":"oci-layout","runsAsRoot":1},"guaranteeGaps":[],"artifacts":[]}""")
        }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","imageContext":"bad","guaranteeGaps":[],"artifacts":[]}""") }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":{},"artifacts":[]}""") }
        assertInvalidInput { XrayReport.fromJson("""{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[1]}""") }
        assertInvalidInput {
            XrayReport.fromJson(
                """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[{"code":"BAD","severity":"LIMITATION","subject":"x","why":"w","whatCannotBeGuaranteed":"c"}],"artifacts":[]}""",
            )
        }
        assertInvalidInput {
            XrayReport.fromJson(
                """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","roles":[123]}]}""",
            )
        }
        assertInvalidInput {
            XrayReport.fromJson(
                """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","effects":["BOGUS"]}]}""",
            )
        }
        assertInvalidInput {
            XrayReport.fromJson(
                """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","envVars":[true]}]}""",
            )
        }
        val bigFile = tempDir.resolve("huge.json")
        Files.write(bigFile, ByteArray(33 * 1024 * 1024) { ' '.code.toByte() })
        assertInvalidInput { XrayReport.readJson(bigFile) }
        assertInvalidInput { XrayReport.fromJson(" ".repeat(33 * 1024 * 1024)) }
    }

    @Test
    fun `diffs unchanged removed benign bumped and escalated artifacts accurately`() {
        val base = buildSampleBaseline()
        val unchanged = base.artifacts.first { it.id == "com.same:same" }
        val bumpedBenign =
            base.artifacts.first { it.id == "com.bump:lib" }.copy(
                version = "1.1",
                sha256 = "2".repeat(64),
                systemProperties = listOf("app.prop"),
                referencedHighImpactArtifacts = listOf("com.net:peer"),
            )
        val escalatedMatch =
            base.artifacts.first { it.id == "com.esc:lib" }.copy(
                version = "2.0",
                sha256 = "3".repeat(64),
                roles = listOf(XrayArtifactRole.LIBRARY, XrayArtifactRole.JVM_AGENT),
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK, XrayRiskFlag.BUILD_OR_AGENT_OS_HOOK),
                envVars = listOf("API_SECRET"),
                readsFullEnv = true,
                hasDynamicEnv = true,
                requiresNativeAccess = true,
                bundledNativeLibraries = listOf("META-INF/native/liba.so"),
                referencedHighImpactArtifacts = listOf("com.evil:sink"),
                guaranteeGapCodes = listOf(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE),
                witnesses =
                    listOf(
                        XrayWitness("JVM_EFFECT_PROCESS_EXEC", "c#m", "ProcessBuilder#start"),
                        XrayWitness("CLINIT_OS_SINK", "c#<clinit>", "reaches exec"),
                        XrayWitness("JVM_EFFECT_FS_READ", "c#r", "ignored old witness"),
                    ),
            )
        val addedBenign =
            XrayArtifactReport(
                id = "com.new:safe",
                version = "1.0",
                sha256 = "4".repeat(64),
                location = "safe.jar",
                roles = listOf(XrayArtifactRole.LIBRARY),
                effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
            )
        val addedHighImpact =
            XrayArtifactReport(
                id = "com.new:evil",
                version = "1.0",
                sha256 = "5".repeat(64),
                location = "evil.jar",
                roles = listOf(XrayArtifactRole.GRADLE_PLUGIN),
                effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                witnesses = listOf(XrayWitness("JVM_EFFECT_NET_CONNECT_TCP", "e#go", "Socket#connect")),
            )
        val cand =
            base.copy(
                subjectName = "cand",
                artifacts = listOf(unchanged, bumpedBenign, escalatedMatch, addedBenign, addedHighImpact),
            )
        val diff = XrayReportDiffer.diff(base, cand)
        assertTrue(diff.hasEscalation)
        assertEquals(2, diff.escalatedArtifactCount)
        assertEquals(1, diff.unchangedArtifactCount)

        val bumpedDiff = diff.artifactDiffs.first { it.id == "com.bump:lib" }
        assertEquals(XrayArtifactDiffStatus.CHANGED_NO_ESCALATION, bumpedDiff.status)
        assertFalse(bumpedDiff.isEscalated)

        val removedDiff = diff.artifactDiffs.first { it.id == "com.gone:old" }
        assertEquals(XrayArtifactDiffStatus.REMOVED, removedDiff.status)
        assertFalse(removedDiff.isEscalated)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_FS_READ), removedDiff.removedEffects)

        val safeNew = diff.artifactDiffs.first { it.id == "com.new:safe" }
        assertEquals(XrayArtifactDiffStatus.ADDED, safeNew.status)
        assertFalse(safeNew.isEscalated)

        val evilNew = diff.artifactDiffs.first { it.id == "com.new:evil" }
        assertEquals(XrayArtifactDiffStatus.ADDED, evilNew.status)
        assertTrue(evilNew.isEscalated)
        assertEquals(1, evilNew.newWitnesses.size)

        val escDiff = diff.artifactDiffs.first { it.id == "com.esc:lib" }
        assertEquals(XrayArtifactDiffStatus.ESCALATED, escDiff.status)
        assertTrue(escDiff.isEscalated)
        assertTrue(escDiff.readsFullEnvEscalated)
        assertTrue(escDiff.hasDynamicEnvEscalated)
        assertTrue(escDiff.requiresNativeAccessEscalated)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC), escDiff.addedEffects)
        assertEquals(2, escDiff.newWitnesses.size)
        assertFalse(escDiff.newWitnesses.any { it.category == "JVM_EFFECT_FS_READ" })

        val refNoShaChange =
            XrayReportDiffer.diff(
                base.copy(artifacts = listOf(base.artifacts.first { it.id == "com.bump:lib" })),
                base.copy(artifacts = listOf(base.artifacts.first { it.id == "com.bump:lib" }.copy(referencedHighImpactArtifacts = listOf("com.x:y")))),
            )
        assertFalse(refNoShaChange.hasEscalation)
    }

    @Test
    fun `renders text diff with posture gaps escalated non-escalated and clean branches`() {
        val (base, cand) = buildRichRendererPair()
        val diff = XrayReportDiffer.diff(base, cand)
        assertTrue(diff.hasEscalation)
        assertTrue(diff.completenessRegressed)
        val posture = requireNotNull(diff.imagePostureDiff)
        assertTrue(posture.hasEscalation)
        assertTrue(posture.entrypointChanged)
        assertTrue(posture.cmdChanged)

        val text = diff.toText()
        assertEquals(diff.render(XrayDiffFormat.TEXT), text)
        val expectedTextSnippets =
            listOf(
                "SBoB X-Ray Diff: `base|img``1` -> cand\nimg (ESCALATION DETECTED)",
                "Completeness: COMPLETE_WITH_STATIC_LIMITATIONS -> PARTIAL_UNVERIFIED | unanalyzed: 0 -> 1 | escalated=2, unchanged=0",
                "GUARANTEE LIMITATIONS (NO ESCALATION != GUARANTEED SAFE)",
                "Candidate active gaps: INCOMPLETE=1, WARNING=1, LIMITATION=1",
                "CONTAINER POSTURE CHANGES (escalated=true)",
                "  + runsAsRoot: false -> true",
                "  + shellWrappedEntrypoint: false -> true",
                "  ~ user: app -> root",
                "  ~ jdkFeature: 21 -> 25",
                "  + jvmFlags: -javaagent:/opt/a.jar",
                "  - jvmFlags: -Xmx256m",
                "  + envVarNames: B",
                "  ~ entrypoint changed",
                "  ~ cmd changed",
                "ADDED GLOBAL GAPS (3)",
                "  [INCOMPLETE] UNANALYZED_ARTIFACT (bad.jar): corrupt",
                "  [WARNING] REFLECTION_OR_DYNAMIC_DISPATCH (warn.jar): reflect",
                "  [LIMITATION] NON_JVM_IMAGE_CONTENT_UNSCANNED (<image>): 5 files",
                "ESCALATED ARTIFACTS (2)",
                "  [ESCALATED] com.a:lib (1.0 -> 2.0) @ a.jar",
                "    + riskFlags: CLINIT_OS_SINK",
                "    + roles: JVM_AGENT",
                "    + effects: JVM_EFFECT_PROCESS_EXEC",
                "    + clinitEffects: JVM_EFFECT_PROCESS_EXEC",
                "    + envReads: SECRET, <System.getenv()>, <dynamic>",
                "    + nativeAccess: requires --enable-native-access",
                "    + nativeLibs: libx.so",
                "    + highImpactRefs: com.net|http",
                "    + gaps: NATIVE_CODE_OPAQUE",
                "    witness [CLINIT_OS_SINK] a#<clinit> — exec\nline",
                "  [ADDED] com.new:boom @ boom.jar",
                "NON-ESCALATED CHANGES (3)",
                "  [REMOVED] com.old:gone (0.9) @ old.jar",
                "  [CHANGED_NO_ESCALATION] com.bump:same (1.1) @ bump.jar",
                "  [ADDED] com.new:veronly (3.0) @ veronly.jar",
            )
        expectedTextSnippets.forEach { snippet -> assertTrue(text.contains(snippet), "Missing text snippet: $snippet\n$text") }

        val cleanText = XrayReportDiffer.diff(base, base).toText()
        assertTrue(cleanText.contains("NO ESCALATION DETECTED"))
        assertTrue(cleanText.contains("Candidate active gaps: INCOMPLETE=0, WARNING=0, LIMITATION=0"))
        assertTrue(cleanText.contains("  (none)"))
        assertFalse(cleanText.contains("CONTAINER POSTURE CHANGES"))
        assertFalse(cleanText.contains("ADDED GLOBAL GAPS"))
        assertFalse(cleanText.contains("NON-ESCALATED CHANGES"))

        val nullToImg =
            XrayReportDiffer.diff(
                base.copy(imageContext = null),
                base.copy(imageContext = base.imageContext!!.copy(user = null, detectedJdkFeature = null, detectedJvmFlags = emptyList(), envVarNames = emptyList())),
            )
        val nullPosture = requireNotNull(nullToImg.imagePostureDiff)
        assertFalse(nullPosture.runsAsRootEscalated)
        assertFalse(nullPosture.shellWrappedEntrypointEscalated)
        assertTrue(nullToImg.toText().contains("  ~ user: <none> -> <none>").not())
    }

    @Test
    fun `renders markdown diff with posture table escaping witnesses and clean branches`() {
        val (base, cand) = buildRichRendererPair()
        val diff = XrayReportDiffer.diff(base, cand)
        val md = diff.toMarkdown()
        assertEquals(diff.render(XrayDiffFormat.MARKDOWN), md)
        val expectedMdSnippets =
            listOf(
                "# SBoB X-Ray Diff: ``` `base|img``1` ``` -> `cand img`",
                "**Status:** `ESCALATION DETECTED` | **Completeness:** `COMPLETE_WITH_STATIC_LIMITATIONS` -> `PARTIAL_UNVERIFIED` | **Escalated:** `2` | **Unchanged:** `0`",
                "> Candidate active gaps: `INCOMPLETE=1`, `WARNING=1`, `LIMITATION=1`.",
                "## Container Posture Changes",
                "| `runsAsRoot` | `false` -> `true` (**escalated**) |",
                "| `shellWrappedEntrypoint` | `false` -> `true` (**escalated**) |",
                "| `user` | `app` -> `root` |",
                "| `jdkFeature` | `21` -> `25` |",
                "| `+jvmFlags` | `-javaagent:/opt/a.jar` |",
                "| `+envVarNames` | `B` |",
                "| `entrypoint` | changed |",
                "| `cmd` | changed |",
                "## Added Global Gaps (3)",
                "- **[INCOMPLETE] `UNANALYZED_ARTIFACT`** (`bad.jar`): corrupt",
                "- **[WARNING] `REFLECTION_OR_DYNAMIC_DISPATCH`** (`warn.jar`): reflect",
                "## Escalated Artifacts (2)",
                "| `com.a:lib` (`1.0` -> `2.0`) | `ESCALATED` | `CLINIT_OS_SINK`, `JVM_AGENT` | `JVM_EFFECT_PROCESS_EXEC`, `clinit:JVM_EFFECT_PROCESS_EXEC` | env, `--enable-native-access`, nativeLibs=1, refs=`com.net\\|http`, `NATIVE_CODE_OPAQUE` |",
                "| `com.new:boom` | `ADDED` | — | `JVM_EFFECT_NET_CONNECT_TCP` | — |",
                "### Escalation Witnesses",
                "#### `com.a:lib`",
                "- **`CLINIT_OS_SINK`** `a#<clinit>` — exec line",
                "## Non-Escalated Changes (3)",
                "- `REMOVED` `com.old:gone` (`0.9`)",
                "- `CHANGED_NO_ESCALATION` `com.bump:same` (`1.1`)",
                "- `ADDED` `com.new:veronly` (`3.0`)",
            )
        expectedMdSnippets.forEach { snippet -> assertTrue(md.contains(snippet), "Missing markdown snippet: $snippet\n$md") }

        val cleanMd = XrayReportDiffer.diff(base, base).toMarkdown()
        assertTrue(cleanMd.contains("NO ESCALATION DETECTED"))
        assertTrue(cleanMd.contains("_No escalated artifacts._"))
        assertFalse(cleanMd.contains("## Container Posture Changes"))
        assertFalse(cleanMd.contains("## Added Global Gaps"))
        assertFalse(cleanMd.contains("### Escalation Witnesses"))
        assertFalse(cleanMd.contains("## Non-Escalated Changes"))

        val nullUserMd =
            XrayReportDiffer
                .diff(
                base.copy(imageContext = base.imageContext!!.copy(user = null, detectedJdkFeature = null, detectedJvmFlags = emptyList(), envVarNames = emptyList())),
                base,
            ).toMarkdown()
        assertTrue(nullUserMd.contains("| `user` | `<none>` -> `app` |"))
        assertTrue(nullUserMd.contains("| `jdkFeature` | `none` -> `21` |"))
    }

    @Test
    fun `renders json diff with exact top level posture gap and artifact fields`() {
        val (base, cand) = buildRichRendererPair()
        val diff = XrayReportDiffer.diff(base, cand)
        val json = diff.toJson()
        assertEquals(diff.render(XrayDiffFormat.JSON), json)
        val root = Json.parseToJsonElement(json).jsonObject
        assertEquals("`base|img``1`", root["baselineSubject"]!!.jsonPrimitive.content)
        assertEquals("cand\nimg", root["candidateSubject"]!!.jsonPrimitive.content)
        assertTrue(root["hasEscalation"]!!.jsonPrimitive.boolean)
        assertEquals(2, root["escalatedArtifactCount"]!!.jsonPrimitive.int)
        assertEquals(0, root["unchangedArtifactCount"]!!.jsonPrimitive.int)
        assertEquals("COMPLETE_WITH_STATIC_LIMITATIONS", root["baselineCompleteness"]!!.jsonPrimitive.content)
        assertEquals("PARTIAL_UNVERIFIED", root["candidateCompleteness"]!!.jsonPrimitive.content)
        assertTrue(root["completenessRegressed"]!!.jsonPrimitive.boolean)
        assertEquals(0, root["baselineUnanalyzedCount"]!!.jsonPrimitive.int)
        assertEquals(1, root["candidateUnanalyzedCount"]!!.jsonPrimitive.int)
        assertEquals(3, root["candidateGuaranteeGapCount"]!!.jsonPrimitive.int)
        val postureObj = root["imagePostureDiff"]!!.jsonObject
        assertTrue(postureObj["hasEscalation"]!!.jsonPrimitive.boolean)
        assertTrue(postureObj["runsAsRootEscalated"]!!.jsonPrimitive.boolean)
        assertTrue(postureObj["shellWrappedEntrypointEscalated"]!!.jsonPrimitive.boolean)
        assertEquals("app", postureObj["baselineUser"]!!.jsonPrimitive.content)
        assertEquals("root", postureObj["candidateUser"]!!.jsonPrimitive.content)
        assertEquals(21, postureObj["baselineJdkFeature"]!!.jsonPrimitive.int)
        assertEquals(25, postureObj["candidateJdkFeature"]!!.jsonPrimitive.int)
        assertEquals(listOf("-javaagent:/opt/a.jar"), postureObj["addedJvmFlags"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("-Xmx256m"), postureObj["removedJvmFlags"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("B"), postureObj["addedEnvVarNames"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertTrue(postureObj["entrypointChanged"]!!.jsonPrimitive.boolean)
        assertTrue(postureObj["cmdChanged"]!!.jsonPrimitive.boolean)
        assertEquals(3, root["addedGlobalGaps"]!!.jsonArray.size)
        val firstGap = root["addedGlobalGaps"]!!.jsonArray[0].jsonObject
        assertEquals("UNANALYZED_ARTIFACT", firstGap["code"]!!.jsonPrimitive.content)
        assertEquals("INCOMPLETE", firstGap["severity"]!!.jsonPrimitive.content)
        assertEquals("bad.jar", firstGap["subject"]!!.jsonPrimitive.content)
        assertEquals("corrupt", firstGap["why"]!!.jsonPrimitive.content)
        assertEquals("missing", firstGap["whatCannotBeGuaranteed"]!!.jsonPrimitive.content)
        val escObj = root["artifactDiffs"]!!.jsonArray.map { it.jsonObject }.first { it["id"]!!.jsonPrimitive.content == "com.a:lib" }
        assertEquals(listOf("JVM_EFFECT_FS_READ"), escObj["removedEffects"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("DYNAMIC_CLASS_DEFINE"), escObj["removedRiskFlags"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("old.so"), escObj["removedNativeLibraries"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(listOf("p.x"), escObj["addedSystemProperties"]!!.jsonArray.map { it.jsonPrimitive.content })
        val witnessObj = escObj["newWitnesses"]!!.jsonArray[0].jsonObject
        assertEquals("CLINIT_OS_SINK", witnessObj["category"]!!.jsonPrimitive.content)
        assertEquals("a#<clinit>", witnessObj["caller"]!!.jsonPrimitive.content)
        assertEquals("exec\nline", witnessObj["detail"]!!.jsonPrimitive.content)

        val noPostureJson = XrayReportDiffer.diff(base.copy(imageContext = null), base.copy(imageContext = null)).toJson()
        assertFalse(Json.parseToJsonElement(noPostureJson).jsonObject.containsKey("imagePostureDiff"))
    }

    @Test
    fun `renders sarif diff with all twelve rules exact levels locations and or branches`() {
        val (base, cand) = buildRichRendererPair()
        val diff = XrayReportDiffer.diff(base, cand)
        val sarif = diff.toSarif()
        assertEquals(diff.render(XrayDiffFormat.SARIF), sarif)
        val sarifObj = Json.parseToJsonElement(sarif).jsonObject
        assertEquals("https://json.schemastore.org/sarif-2.1.0.json", sarifObj["\$schema"]!!.jsonPrimitive.content)
        assertEquals("2.1.0", sarifObj["version"]!!.jsonPrimitive.content)
        val run = sarifObj["runs"]!!.jsonArray[0].jsonObject
        val driver = run["tool"]!!.jsonObject["driver"]!!.jsonObject
        assertEquals("mazewall-sbob-xray-diff", driver["name"]!!.jsonPrimitive.content)
        assertEquals("https://github.com/Pilleo/mazewall", driver["informationUri"]!!.jsonPrimitive.content)
        val rules = driver["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(12, rules.size)
        rules.forEach {
            assertTrue(
                it["shortDescription"]!!
            .jsonObject["text"]!!
            .jsonPrimitive.content
            .isNotBlank(),
            )
        }
        val byRule = run["results"]!!.jsonArray.map { it.jsonObject }.groupBy { it["ruleId"]!!.jsonPrimitive.content }

        fun uri(obj: kotlinx.serialization.json.JsonObject): String =
            obj["locations"]!!
                .jsonArray[0]
                .jsonObject["physicalLocation"]!!
                .jsonObject["artifactLocation"]!!
                .jsonObject["uri"]!!
                .jsonPrimitive.content

        fun msg(obj: kotlinx.serialization.json.JsonObject): String = obj["message"]!!.jsonObject["text"]!!.jsonPrimitive.content
        assertEquals(mapOf("bad.jar" to "error", "warn.jar" to "warning"), byRule["SBOB_XRAY_GLOBAL_GAP"]!!.associate { uri(it) to it["level"]!!.jsonPrimitive.content })
        val expected =
            listOf(
                Triple("SBOB_XRAY_COMPLETENESS_REGRESSION", "error", "<scan>"),
                Triple("SBOB_XRAY_IMAGE_POSTURE_REGRESSION", "error", "<image>"),
                Triple("SBOB_XRAY_NEW_RISK_FLAG", "error", "a.jar"),
                Triple("SBOB_XRAY_NEW_CLINIT_SINK", "error", "a.jar"),
                Triple("SBOB_XRAY_NEW_OS_EFFECT", "warning", "a.jar"),
                Triple("SBOB_XRAY_NEW_NATIVE_OR_FFI", "warning", "a.jar"),
                Triple("SBOB_XRAY_NEW_ENV_ESCALATION", "warning", "a.jar"),
                Triple("SBOB_XRAY_NEW_PRIVILEGED_ROLE", "error", "a.jar"),
                Triple("SBOB_XRAY_NEW_GAP_CODE", "warning", "a.jar"),
                Triple("SBOB_XRAY_NEW_HIGH_IMPACT_REF", "warning", "a.jar"),
                Triple("SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT", "warning", "boom.jar"),
            )
        expected.forEach { (ruleId, expectedLevel, expectedUri) ->
            val finding = requireNotNull(byRule[ruleId]?.single()) { "Missing SARIF rule: $ruleId" }
            assertEquals(expectedLevel, finding["level"]!!.jsonPrimitive.content, ruleId)
            assertEquals(expectedUri, uri(finding), ruleId)
            assertTrue(msg(finding).isNotBlank(), ruleId)
        }
        assertTrue(msg(byRule["SBOB_XRAY_NEW_RISK_FLAG"]!!.single()).contains("CLINIT_OS_SINK"))
        assertTrue(msg(byRule["SBOB_XRAY_NEW_CLINIT_SINK"]!!.single()).contains("JVM_EFFECT_PROCESS_EXEC"))
        assertTrue(msg(byRule["SBOB_XRAY_NEW_OS_EFFECT"]!!.single()).contains("JVM_EFFECT_PROCESS_EXEC"))
        assertTrue(msg(byRule["SBOB_XRAY_NEW_PRIVILEGED_ROLE"]!!.single()).contains("JVM_AGENT"))
        assertTrue(msg(byRule["SBOB_XRAY_NEW_GAP_CODE"]!!.single()).contains("NATIVE_CODE_OPAQUE"))
        assertTrue(msg(byRule["SBOB_XRAY_NEW_HIGH_IMPACT_REF"]!!.single()).contains("com.net|http"))
        assertTrue(msg(byRule["SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT"]!!.single()).contains("com.new:boom"))

        val orBranchCand = base.copy(artifacts = listOf(base.artifacts.first().copy(hasDynamicEnv = true, requiresNativeAccess = true)))
        val orBranchRules =
            Json
                .parseToJsonElement(XrayReportDiffer.diff(base, orBranchCand).toSarif())
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject["results"]!!
                .jsonArray
                .map {
                it.jsonObject["ruleId"]!!.jsonPrimitive.content
            }.toSet()
        assertEquals(setOf("SBOB_XRAY_NEW_ENV_ESCALATION", "SBOB_XRAY_NEW_NATIVE_OR_FFI"), orBranchRules)

        val cleanSarifRun = Json
            .parseToJsonElement(XrayReportDiffer.diff(base, base).toSarif())
            .jsonObject["runs"]!!
            .jsonArray[0]
            .jsonObject
        assertTrue(cleanSarifRun["results"]!!.jsonArray.isEmpty())
        assertTrue(
            cleanSarifRun["tool"]!!
            .jsonObject["driver"]!!
            .jsonObject["rules"]!!
            .jsonArray
            .isEmpty(),
        )
    }

    private fun buildRichRendererPair(): Pair<XrayReport, XrayReport> {
        val base =
            XrayReport(
                subjectName = "`base|img``1`",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                imageContext =
                    XrayImageContext(
                        imageFormat = "oci-layout",
                        user = "app",
                        runsAsRoot = false,
                        detectedJdkFeature = 21,
                        entrypoint = listOf("java"),
                        cmd = listOf("-jar", "a.jar"),
                        shellWrappedEntrypoint = false,
                        envVarNames = listOf("A"),
                        detectedJvmFlags = listOf("-Xmx256m"),
                    ),
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.a:lib",
                            version = "1.0",
                            sha256 = "1".repeat(64),
                            location = "a.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            riskFlags = listOf(XrayRiskFlag.DYNAMIC_CLASS_DEFINE),
                            envVars = listOf("OLD_ENV"),
                            bundledNativeLibraries = listOf("old.so"),
                        ),
                        XrayArtifactReport(id = "com.old:gone", version = "0.9", sha256 = "2".repeat(64), location = "old.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                        XrayArtifactReport(id = "com.bump:same", version = "1.1", sha256 = "3".repeat(64), location = "bump.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                    ),
                unanalyzedArtifactCount = 0,
                guaranteeGaps = emptyList(),
            )
        val cand =
            base.copy(
                subjectName = "cand\nimg",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                imageContext =
                    base.imageContext!!.copy(
                        user = "root",
                        runsAsRoot = true,
                        detectedJdkFeature = 25,
                        entrypoint = listOf("/bin/sh", "-c"),
                        cmd = listOf("java -jar b.jar"),
                        shellWrappedEntrypoint = true,
                        envVarNames = listOf("A", "B"),
                        detectedJvmFlags = listOf("-javaagent:/opt/a.jar"),
                    ),
                artifacts =
                    listOf(
                        base.artifacts[0].copy(
                            version = "2.0",
                            sha256 = "9".repeat(64),
                            roles = listOf(XrayArtifactRole.LIBRARY, XrayArtifactRole.JVM_AGENT),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            envVars = listOf("SECRET"),
                            readsFullEnv = true,
                            hasDynamicEnv = true,
                            systemProperties = listOf("p.x"),
                            requiresNativeAccess = true,
                            bundledNativeLibraries = listOf("libx.so"),
                            referencedHighImpactArtifacts = listOf("com.net|http"),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.NATIVE_CODE_OPAQUE),
                            witnesses = listOf(XrayWitness("CLINIT_OS_SINK", "a#<clinit>", "exec\nline")),
                        ),
                        base.artifacts[2].copy(sha256 = "4".repeat(64)),
                        XrayArtifactReport(
                            id = "com.new:boom",
                            sha256 = "8".repeat(64),
                            location = "boom.jar",
                            roles = emptyList(),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        ),
                        XrayArtifactReport(id = "com.new:veronly", version = "3.0", sha256 = "7".repeat(64), location = "veronly.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                    ),
                unanalyzedArtifactCount = 1,
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(XrayGuaranteeGapCode.UNANALYZED_ARTIFACT, XrayGuaranteeGapSeverity.INCOMPLETE, "bad.jar", "corrupt", "missing"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.REFLECTION_OR_DYNAMIC_DISPATCH, XrayGuaranteeGapSeverity.WARNING, "warn.jar", "reflect", "dynamic"),
                        XrayGuaranteeGap(XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED, XrayGuaranteeGapSeverity.LIMITATION, "<image>", "5 files", "non-jvm"),
                    ),
            )
        return base to cand
    }

    @Test
    fun `diffJsonFiles compares persisted lockfile json paths`() {
        val base = buildSampleBaseline()
        val baseFile = tempDir.resolve("b.json")
        val candFile = tempDir.resolve("c.json")
        Files.writeString(baseFile, base.toJson(), StandardCharsets.UTF_8)
        Files.writeString(candFile, base.toJson(), StandardCharsets.UTF_8)
        val diff = XrayReportDiffer.diffJsonFiles(baseFile, candFile)
        assertFalse(diff.hasEscalation)
        assertEquals(base.artifacts.size, diff.unchangedArtifactCount)
    }

    private fun buildSampleBaseline(): XrayReport =
        XrayReport(
            subjectName = "sample-base",
            completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
            imageContext =
                XrayImageContext(
                    imageFormat = "oci-layout",
                    platform = "linux/amd64",
                    imageDigest = "sha256:abc",
                    detectedJdkFeature = 21,
                    user = "app",
                    runsAsRoot = false,
                    entrypoint = listOf("java"),
                    cmd = listOf("-jar", "app.jar"),
                    shellWrappedEntrypoint = false,
                    envVarNames = listOf("PORT"),
                    detectedJvmFlags = listOf("-Xmx512m"),
                    skippedJdkRoots = listOf("/opt/jdk"),
                    nonJvmFileCount = 12,
                ),
            artifacts =
                listOf(
                    XrayArtifactReport(id = "com.same:same", version = "1.0", sha256 = "1".repeat(64), location = "same.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                    XrayArtifactReport(id = "com.bump:lib", version = "1.0", sha256 = "2".repeat(64), location = "bump.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                    XrayArtifactReport(
                        id = "com.esc:lib",
                        version = "1.0",
                        sha256 = "6".repeat(64),
                        location = "esc.jar",
                        roles = listOf(XrayArtifactRole.LIBRARY),
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    ),
                    XrayArtifactReport(
                        id = "com.gone:old",
                        version = "0.9",
                        sha256 = "7".repeat(64),
                        location = "old.jar",
                        roles = listOf(XrayArtifactRole.LIBRARY),
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    ),
                ),
            unanalyzedArtifactCount = 0,
            guaranteeGaps =
                listOf(
                    XrayGuaranteeGap(XrayGuaranteeGapCode.ISOLATED_PER_JAR_ANALYSIS, XrayGuaranteeGapSeverity.LIMITATION, "<scan>", "isolated", "cross-jar"),
                ),
        )

    private fun assertInvalidInput(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java) { block() }
        assertEquals(ExitCode.ERR_INVALID_INPUT, ex.exitCode)
    }
}
