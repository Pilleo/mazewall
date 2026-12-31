package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.HierarchyIndex
import dev.mazewall.sbob.core.internal.JdkRuntimeIndex
import dev.mazewall.sbob.core.internal.XrayUrlSinkClassifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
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
import java.io.ByteArrayOutputStream
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class XrayProvenanceAndSarifPitestTest {
    @Test
    fun `round-trips provenance and witness source locations while rejecting invalid sourceFile and lineNumber`() {
        val sha = "0123456789abcdef".repeat(4)
        val report =
            XrayReport(
                subjectName = "prov-rt",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                analyzerVersion = "0.2.0",
                catalogSha256 = sha,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.p:lib",
                            sha256 = "1".repeat(64),
                            location = "lib.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            witnesses = listOf(XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/p/A#m()V", "start", listOf("com/p/A#m()V"), "A.java", 19)),
                        ),
                    ),
            )
        assertEquals(report, XrayReport.fromJson(report.toJson()))

        val legacyNulls =
            """{"subjectName":"leg","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","analyzerVersion":null,"catalogSha256":null,"guaranteeGaps":[],"artifacts":[{"id":"a:b","sha256":"${"0".repeat(64)}","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","sourceFile":null,"lineNumber":null}]}]}"""
        val decoded = XrayReport.fromJson(legacyNulls)
        assertNull(decoded.analyzerVersion)
        assertNull(decoded.catalogSha256)
        val decodedWitness =
            decoded.artifacts
                .single()
                .witnesses
                .single()
        assertNull(decodedWitness.sourceFile)
        assertNull(decodedWitness.lineNumber)

        val badSources = listOf("\"\"", "\"   \"", "\".\"", "\"a/b.java\"", "\"a\\\\b.java\"", "\"../Evil.java\"", "\"a..b.java\"", "\"E\\n.java\"", "\"E\u202E.java\"", "123")
        for (badSource in badSources) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","sourceFile":$badSource}]}]}""",
                )
            }
        }
        for (badLine in listOf("0", "-1", "\"42\"", "1.5")) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","sourceFile":"A.java","lineNumber":$badLine}]}]}""",
                )
            }
        }
    }

    @Test
    fun `renders non-escalating provenance drift witness source locations and call chains across diff formats`() {
        val shaA = "aaaa1111bbbb2222".repeat(4)
        val shaB = "cccc3333dddd4444".repeat(4)
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                analyzerVersion = "1.0.0\u001B[31m\u202E",
                catalogSha256 = shaA,
                artifacts = listOf(XrayArtifactReport(id = "com.a:lib", sha256 = "1".repeat(64), location = "a.jar", roles = listOf(XrayArtifactRole.LIBRARY))),
            )
        val driftDiff = XrayReportDiffer.diff(base, base.copy(subjectName = "cand", analyzerVersion = "2.0.0\u001B]8;;https://bad\u0007", catalogSha256 = shaB))
        assertFalse(driftDiff.hasEscalation)
        assertTrue(driftDiff.provenanceDiff?.hasDrift == true)

        val text = driftDiff.toText()
        assertTrue(text.contains("ANALYZER/CATALOG DRIFT (non-escalating"))
        assertTrue(text.contains("analyzerVersion: 1.0.0 -> 2.0.0"))
        assertTrue(text.contains("catalogSha256: aaaa1111bbbb -> cccc3333dddd"))
        assertNoAnsiOrBidi(text)

        val md = driftDiff.toMarkdown()
        assertTrue(md.contains("**Analyzer/Catalog Drift (non-escalating):**"))
        assertTrue(md.contains("`analyzerVersion`: `1.0.0` -> `2.0.0`"))
        assertTrue(md.contains("`catalogSha256`: `aaaa1111bbbb` -> `cccc3333dddd`"))

        val jsonObj = Json.parseToJsonElement(driftDiff.toJson()).jsonObject
        assertFalse(jsonObj["hasEscalation"]!!.jsonPrimitive.boolean)
        val provObj = jsonObj["provenanceDiff"]!!.jsonObject
        assertTrue(provObj["hasDrift"]!!.jsonPrimitive.boolean)
        assertEquals(shaA, provObj["baselineCatalogSha256"]!!.jsonPrimitive.content)
        assertEquals(shaB, provObj["candidateCatalogSha256"]!!.jsonPrimitive.content)

        val driftNotif =
            sarifRun(driftDiff)["invocations"]!!
                .jsonArray[0]
                .jsonObject["toolExecutionNotifications"]!!
                .jsonArray
                .map { it.jsonObject }
                .single { it["descriptor"]!!.jsonObject["id"]!!.jsonPrimitive.content == "SBOB_XRAY_PROVENANCE_DRIFT" }
        val driftMsg = messageOf(driftNotif)
        assertEquals("note", driftNotif["level"]!!.jsonPrimitive.content)
        assertTrue(driftMsg.contains("analyzerVersion 1.0.0 -> 2.0.0"))
        assertTrue(driftMsg.contains("catalogSha256 aaaa1111bbbb -> cccc3333dddd"))
        assertNoAnsiOrBidi(driftMsg)

        val noDriftDiff = driftDiff.copy(provenanceDiff = XrayProvenanceDiff("1.0.0", "1.0.0", shaA, shaA))
        assertFalse(noDriftDiff.toText().contains("ANALYZER/CATALOG DRIFT"))
        assertFalse(noDriftDiff.toMarkdown().contains("Analyzer/Catalog Drift"))
        assertFalse(Json.parseToJsonElement(noDriftDiff.toJson()).jsonObject.containsKey("provenanceDiff"))

        val witness =
            XrayWitness(
                category = "JVM_EFFECT_PROCESS_EXEC",
                caller = "com/a/Exec#go()V",
                detail = "ProcessBuilder#start",
                callChain = listOf("com/a/Main#main()V", "com/a/Exec#go`x|y\u001B[31m\u202E()V"),
                sourceFile = "Exec.java",
                lineNumber = 33,
            )
        val escDiff =
            XrayReportDiffer.diff(
                base,
                base.copy(
                    artifacts =
                        listOf(
                            base.artifacts[0].copy(
                                sha256 = "2".repeat(64),
                                effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                                witnesses = listOf(witness),
                            ),
                        ),
                ),
            )
        assertTrue(escDiff.toText().contains("witness [JVM_EFFECT_PROCESS_EXEC] com/a/Exec#go()V (Exec.java:33) — ProcessBuilder#start [chain: com/a/Main#main()V -> com/a/Exec#go`x|y()V]"))
        assertTrue(escDiff.toMarkdown().contains("`com/a/Exec#go()V` (`Exec.java:33`) — ProcessBuilder#start [chain: `com/a/Main#main()V` -> ``com/a/Exec#go`x|y()V``]"))
        val wJson =
            Json
                .parseToJsonElement(escDiff.toJson())
                .jsonObject["artifactDiffs"]!!
                .jsonArray[0]
                .jsonObject["newWitnesses"]!!
                .jsonArray[0]
                .jsonObject
        assertEquals("Exec.java", wJson["sourceFile"]!!.jsonPrimitive.content)
        assertEquals(33, wJson["lineNumber"]!!.jsonPrimitive.int)
    }

    @Test
    fun `emits safe SARIF region startLine sanitization and fallback without region`() {
        val (base, cand) = buildSarifSourceLocationPair()
        val diff = XrayReportDiffer.diff(base, cand)
        assertTrue(diff.hasEscalation)
        assertTrue(diff.artifactDiffs.first { it.id == "com.x:pkg" }.isEscalated)

        val results = sarifResults(diff)
        results.forEach { res ->
            assertNoAnsiOrBidi(messageOf(res))
            assertEquals(64, fingerprintOf(res).length)
        }

        val effectPkg = results.single { ruleId(it) == "SBOB_XRAY_NEW_OS_EFFECT" && "com.x:pkg" in messageOf(it) }
        val pkgPhys = physLoc(effectPkg)
        assertEquals("com/x/Foo.java", uriOf(pkgPhys))
        assertEquals(42, startLineOf(pkgPhys))

        val clinitPkg = results.single { ruleId(it) == "SBOB_XRAY_NEW_CLINIT_SINK" }
        val clinitPhys = physLoc(clinitPkg)
        assertEquals("Evil.java", uriOf(clinitPhys))
        assertEquals(5, startLineOf(clinitPhys))

        val effectDef = results.single { ruleId(it) == "SBOB_XRAY_NEW_OS_EFFECT" && "com.x:def" in messageOf(it) }
        val defPhys = physLoc(effectDef)
        assertEquals("Root.java", uriOf(defPhys))
        assertEquals(9, startLineOf(defPhys))

        val effectBad = results.single { ruleId(it) == "SBOB_XRAY_NEW_OS_EFFECT" && "com.x:bad" in messageOf(it) }
        val badPhys = physLoc(effectBad)
        assertEquals("bad.jar", uriOf(badPhys))
        assertFalse("region" in badPhys)

        val roleRes = results.single { ruleId(it) == "SBOB_XRAY_NEW_PRIVILEGED_ROLE" }
        val rolePhys = physLoc(roleRes)
        assertEquals("pkg.jar", uriOf(rolePhys))
        assertFalse("region" in rolePhys)
    }

    @Test
    fun `keeps witness diffs and SARIF fingerprints stable across line-number shifts`() {
        val (base, cand) = buildSarifSourceLocationPair()
        val shiftDiff = XrayReportDiffer.diff(base, cand)
        assertTrue(shiftDiff.artifactDiffs.none { it.id == "com.x:shift" && it.newWitnesses.isNotEmpty() })

        val fp1 =
            sarifResults(
                XrayReportDiffer.diff(
                    base.copy(artifacts = listOf(base.artifacts[0])),
                    cand.copy(artifacts = listOf(cand.artifacts[0])),
                ),
            ).single { ruleId(it) == "SBOB_XRAY_NEW_OS_EFFECT" }
                .let(::fingerprintOf)
        val shiftedCandArt =
            cand.artifacts[0].copy(
                witnesses =
                    listOf(
                        XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/x/Foo#bar()V", "start", emptyList(), "Foo.java", 142),
                        XrayWitness("CLINIT_OS_SINK", "../../etc/Evil#<clinit>()V", "exec", emptyList(), "Evil.java", 5),
                    ),
            )
        val fp2 =
            sarifResults(
                XrayReportDiffer.diff(
                    base.copy(artifacts = listOf(base.artifacts[0])),
                    cand.copy(artifacts = listOf(shiftedCandArt)),
                ),
            ).single { ruleId(it) == "SBOB_XRAY_NEW_OS_EFFECT" }
                .let(::fingerprintOf)
        assertEquals(fp1, fp2)
    }

    private fun buildSarifSourceLocationPair(): Pair<XrayReport, XrayReport> {
        val base =
            XrayReport(
                subjectName = "b",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(id = "com.x:pkg", sha256 = "1".repeat(64), location = "pkg.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                        XrayArtifactReport(id = "com.x:def", sha256 = "1".repeat(64), location = "def.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                        XrayArtifactReport(id = "com.x:bad", sha256 = "1".repeat(64), location = "bad.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                        XrayArtifactReport(
                            id = "com.x:shift",
                            sha256 = "1".repeat(64),
                            location = "shift.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = listOf(XrayWitness("CLINIT_OS_SINK", "com/x/S#<clinit>()V", "<clinit> reaches exec", emptyList(), "S.java", 10)),
                        ),
                    ),
            )
        val cand =
            base.copy(
                imageContext = XrayImageContext(imageFormat = "oci-layout", runsAsRoot = false, detectedJvmFlags = emptyList()),
                artifacts =
                    listOf(
                        base.artifacts[0].copy(
                            sha256 = "2".repeat(64),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            roles = listOf(XrayArtifactRole.LIBRARY, XrayArtifactRole.JVM_AGENT),
                            envVars = listOf("TOK\u001B[31m\u202E"),
                            bundledNativeLibraries = listOf("lib\u001B]8;;https://evil\u0007.so"),
                            referencedHighImpactArtifacts = listOf("com.net:x\u061C"),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE),
                            witnesses =
                                listOf(
                                    XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/x/Foo#bar()V", "start", emptyList(), "Foo.java", 42),
                                    XrayWitness("CLINIT_OS_SINK", "../../etc/Evil#<clinit>()V", "exec", emptyList(), "Evil.java", 5),
                                ),
                        ),
                        base.artifacts[1].copy(
                            sha256 = "2".repeat(64),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            witnesses = listOf(XrayWitness("JVM_EFFECT_NET_CONNECT_TCP", "Root#go()V", "connect", emptyList(), "Root.java", 9)),
                        ),
                        base.artifacts[2].copy(
                            sha256 = "2".repeat(64),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses =
                                listOf(
                                    XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/x/Bad#m()V", "trav", emptyList(), "../Evil.java", 12),
                                    XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/x/Bad#n()V", "zero", emptyList(), "Bad.java", 0),
                                ),
                        ),
                        base.artifacts[3].copy(
                            sha256 = "2".repeat(64),
                            witnesses = listOf(XrayWitness("CLINIT_OS_SINK", "com/x/S#<clinit>()V", "<clinit> reaches exec", emptyList(), "S.java", 99)),
                        ),
                    ),
                guaranteeGaps =
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
                            XrayGuaranteeGapSeverity.WARNING,
                            "<scan>",
                            "divergent \u001B[31mANSI\u001B]8;;http://x\u0007\u202E\u2066\u200E",
                            "order",
                        ),
                    ),
            )
        return base to cand
    }

    private fun sarifRun(diff: XrayDiffReport): JsonObject =
        Json
            .parseToJsonElement(diff.toSarif())
            .jsonObject["runs"]!!
            .jsonArray[0]
            .jsonObject

    private fun sarifResults(diff: XrayDiffReport): List<JsonObject> =
        sarifRun(diff)["results"]!!
            .jsonArray
            .map { it.jsonObject }

    private fun ruleId(res: JsonObject): String = res["ruleId"]!!.jsonPrimitive.content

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
        assertFalse('\u2066' in text, "BiDi isolate leaked: $text")
        assertFalse('\u200E' in text, "LRM leaked: $text")
        assertFalse('\u061C' in text, "ALM leaked: $text")
    }

    private fun assertInvalidInput(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java) { block() }
        assertEquals(ExitCode.ERR_INVALID_INPUT, ex.exitCode)
    }

    @Test
    fun `percent-encodes SARIF URIs and rejects unsafe caller segments`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = emptyList(),
            )
        val cand =
            base.copy(
                subjectName = "cand",
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.enc:lib",
                            sha256 = "1".repeat(64),
                            location = "lib.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses =
                                listOf(
                                    XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/a b/sub\$1/Outer#m()V", "exec", emptyList(), "My File#1?x\$2.java", 12),
                                ),
                        ),
                        XrayArtifactReport(
                            id = "com.bad:bs",
                            sha256 = "2".repeat(64),
                            location = "bs.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = listOf(XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com\\evil/A#m()V", "exec", emptyList(), "A.java", 3)),
                        ),
                        XrayArtifactReport(
                            id = "com.bad:dotdot",
                            sha256 = "3".repeat(64),
                            location = "dd.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = listOf(XrayWitness("JVM_EFFECT_PROCESS_EXEC", "com/../evil/B#m()V", "exec", emptyList(), "B.java", 4)),
                        ),
                        XrayArtifactReport(
                            id = "com.bad:lead",
                            sha256 = "4".repeat(64),
                            location = "ld.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            witnesses = listOf(XrayWitness("JVM_EFFECT_PROCESS_EXEC", "/etc/C#m()V", "exec", emptyList(), "C.java", 5)),
                        ),
                    ),
            )
        val byMessage =
            sarifResults(XrayReportDiffer.diff(base, cand))
                .filter { ruleId(it) == "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT" }
                .associateBy(::messageOf)
        val encUri = uriOf(physLoc(byMessage.entries.single { "com.enc:lib" in it.key }.value))
        assertEquals("com/a%20b/sub%241/My%20File%231%3Fx%242.java", encUri)
        assertEquals("A.java", uriOf(physLoc(byMessage.entries.single { "com.bad:bs" in it.key }.value)))
        assertEquals("B.java", uriOf(physLoc(byMessage.entries.single { "com.bad:dotdot" in it.key }.value)))
        assertEquals("C.java", uriOf(physLoc(byMessage.entries.single { "com.bad:lead" in it.key }.value)))
    }

    @Test
    fun `anchors RULE_ADDED_HIGH_IMPACT SARIF error on high-impact witness over earlier warning witness`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = emptyList(),
            )
        val cand =
            base.copy(
                subjectName = "cand",
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.add:hi",
                            sha256 = "5".repeat(64),
                            location = "hi.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            witnesses =
                                listOf(
                                    XrayWitness("JVM_EFFECT_NET_CONNECT_TCP", "com/add/Net#go()V", "net", emptyList(), "Net.java", 11),
                                    XrayWitness("CLINIT_OS_SINK", "com/add/Boot#<clinit>()V", "clinit", emptyList(), "Boot.java", 27),
                                ),
                        ),
                    ),
            )
        val res = sarifResults(XrayReportDiffer.diff(base, cand)).single { ruleId(it) == "SBOB_XRAY_ADDED_HIGH_IMPACT_ARTIFACT" }
        assertEquals("error", res["level"]!!.jsonPrimitive.content)
        assertEquals("com/add/Boot.java", uriOf(physLoc(res)))
        assertEquals(27, startLineOf(physLoc(res)))
    }

    @Test
    fun `recognizes custom Supplier Iterator and AtomicReference subclasses as container returns`(
        @TempDir tmp: Path,
    ) {
        val cf = ClassFile.of()
        val entries =
            mapOf(
                "com/c/MySupplier.class" to
                    cf.build(ClassDesc.ofInternalName("com/c/MySupplier")) { cb ->
                        cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT)
                        cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/util/function/Supplier"))
                    },
                "com/c/MyIterator.class" to
                    cf.build(ClassDesc.ofInternalName("com/c/MyIterator")) { cb ->
                        cb.withFlags(ClassFile.ACC_PUBLIC or ClassFile.ACC_ABSTRACT)
                        cb.withInterfaceSymbols(ClassDesc.ofInternalName("java/util/Iterator"))
                    },
                "com/c/MyRef.class" to
                    cf.build(ClassDesc.ofInternalName("com/c/MyRef")) { cb ->
                        cb.withFlags(ClassFile.ACC_PUBLIC)
                        cb.withSuperclass(ClassDesc.ofInternalName("java/util/concurrent/atomic/AtomicReference"))
                    },
            )
        val jar = tmp.resolve("custom-containers.jar")
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            entries.forEach { (name, bytes) ->
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(jar, baos.toByteArray())
        JdkRuntimeIndex.open(null).use { jdk ->
            val hierarchy = HierarchyIndex(FatJarUniverse.open(jar), jdk)
            assertTrue(XrayUrlSinkClassifier.isContainerOrObjectReturn("()Lcom/c/MySupplier;", hierarchy))
            assertTrue(XrayUrlSinkClassifier.isContainerOrObjectReturn("()Lcom/c/MyIterator;", hierarchy))
            assertTrue(XrayUrlSinkClassifier.isContainerOrObjectReturn("()Lcom/c/MyRef;", hierarchy))
            assertTrue(XrayUrlSinkClassifier.isContainerOrObjectReturn("()Ljava/util/Optional;", hierarchy))
        }
    }
}
