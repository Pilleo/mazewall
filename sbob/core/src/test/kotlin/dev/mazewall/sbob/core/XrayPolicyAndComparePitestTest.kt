package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.XrayPolicyLoader
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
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

class XrayPolicyAndComparePitestTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `XrayPolicy expands hierarchical capabilities matches non-backtracking globs and rejects unsafe YAML and files`() {
        val yaml =
            """
            version: 1
            ignore:
              - artifact: "com.corp:*"
                capabilities:
                  - NET
                  - FS
                  - NATIVE
                  - EXEC
                  - PROCESS
                  - ENV
                  - CLINIT_OS_SINK
                reason: "Reviewed vendor SDK"
            omitPaths:
              - "com/corp/generated/*"
            """.trimIndent()
        val policy = XrayPolicy.parseYaml(yaml)
        assertEquals(1, policy.version)
        val caps = policy.ignoreRules.single().capabilities
        assertTrue(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_NET_ACCEPT.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_NET_DATAGRAM.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_FFI_DOWNCALL.name in caps)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC.name in caps)
        assertTrue(XrayPolicyLoader.ENV_READ_CAPABILITY in caps)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK.name in caps)
        assertTrue(policy.ignoreRules.single().matchesArtifact("com.corp:sdk"))
        assertFalse(policy.ignoreRules.single().matchesArtifact("org.other:sdk"))
        assertTrue(policy.matchesOmitPath("com/corp/generated/Stub#call()V"))

        // Adversarial ReDoS-style wildcard pattern must finish immediately in two-pointer O(n*m).
        val evilPattern = "*a".repeat(30) + "*b"
        val evilText = "a".repeat(120)
        assertFalse(XrayPolicyLoader.matchesGlob(evilPattern, evilText))
        assertTrue(XrayPolicyLoader.matchesGlob("*a*b*", "xxaxxbxx"))

        val badYamls =
            listOf(
                "version: 2\n",
                "version: 1\nunknownKey: true\n",
                "version: 1\nignore:\n  - artifact: \"a\"\n    capabilities: [NET]\n",
                "version: 1\nignore:\n  - artifact: \"a\"\n    capabilities: [NOT_A_CAP]\n    reason: \"r\"\n",
                "version: 1\nignore:\n  - artifact: \"a\"\n    capabilities: []\n    reason: \"r\"\n",
                "version: 1\nignore:\n  - artifact: \"a\"\n    capabilities: [NET]\n    reason: \"r\"\n    extra: 1\n",
                "version: 1\nignore:\n  - artifact: \"a\"\n    capabilities: [NET]\n    reason: \"bad\u202Ereason\"\n",
                "version: 1\nversion: 1\n",
                "version: 1\nignore: !custom []\n",
                "version: 1\nignore:\n  - &a {artifact: \"x\", capabilities: [NET], reason: \"r\"}\n  - &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n" +
                    "  - &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n  - &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n",
                "version: 1\n---\nversion: 1\n",
            )
        badYamls.forEach { bad ->
            assertConfigError { XrayPolicy.parseYaml(bad) }
        }

        val validFile = tempDir.resolve("policy.yaml")
        Files.writeString(validFile, yaml, StandardCharsets.UTF_8)
        assertEquals(policy, XrayPolicy.readYaml(validFile))

        val symlink = tempDir.resolve("policy-link.yaml")
        Files.createSymbolicLink(symlink, validFile)
        assertConfigError { XrayPolicy.readYaml(symlink) }

        val oversized = tempDir.resolve("big-policy.yaml")
        Files.writeString(oversized, "version: 1\n# " + "x".repeat((XrayPolicyLoader.MAX_POLICY_BYTES + 16L).toInt()), StandardCharsets.UTF_8)
        assertConfigError { XrayPolicy.readYaml(oversized) }

        val badUtf8 = tempDir.resolve("bad-utf8.yaml")
        Files.write(badUtf8, byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x80.toByte()))
        assertConfigError { XrayPolicy.readYaml(badUtf8) }
    }

    @Test
    fun `advisory policy downgrades suppressed escalations audits transparently omits paths leaves lockfile intact and keeps divergence escalating`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(id = "com.corp:http\u001B[31m\u202E", sha256 = "1".repeat(64), location = "http.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                    ),
            )
        val cand =
            base.copy(
                subjectName = "cand",
                artifacts =
                    listOf(
                        base.artifacts.single().copy(
                            sha256 = "2".repeat(64),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            envVars = listOf("API_KEY"),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name,
                                        caller = "com/corp/Http#get()V",
                                        detail = "Socket#<init>",
                                    ),
                                ),
                        ),
                    ),
            )
        val lockFile = tempDir.resolve("xray-lock.json")
        val candFile = tempDir.resolve("cand.json")
        val baseBytes = base.toJson().toByteArray(StandardCharsets.UTF_8)
        Files.write(lockFile, baseBytes)
        Files.writeString(candFile, cand.toJson(), StandardCharsets.UTF_8)

        val policy =
            XrayPolicy.parseYaml(
                """
                version: 1
                ignore:
                  - artifact: "com.corp:*"
                    capabilities: [NET, ENV]
                    reason: "Approved egress"
                """.trimIndent(),
            )
        val diff = XrayReportDiffer.diffJsonFiles(lockFile, candFile, policy)
        assertTrue(java.util.Arrays.equals(baseBytes, Files.readAllBytes(lockFile)))
        assertFalse(diff.hasEscalation)
        assertFalse(diff.hasReadinessRegression)
        assertEquals(XrayArtifactDiffStatus.CHANGED_NO_ESCALATION, diff.artifactDiffs.single().status)
        assertEquals(2, diff.policyAudit?.suppressedCount)

        val taintedDiff =
            diff.copy(
                policyAudit =
                    XrayPolicyAuditSummary(
                        suppressedCount = 1,
                        suppressedEntries = listOf(XrayPolicySuppressedEntry("com.corp:http\u001B[31m", "NET\u202E", "bad\u001B]8;;https://x\u0007\u202E")),
                        omittedWitnessCount = 0,
                    ),
            )
        assertNoAnsiOrBidi(taintedDiff.toText())
        assertNoAnsiOrBidi(taintedDiff.toMarkdown())
        assertNoAnsiOrBidi(taintedDiff.toSarif())

        val text = diff.toText()
        assertTrue(text.contains("POLICY AUDIT (advisory suppressions=2, omittedWitnesses=0)"))
        assertTrue(text.contains("com.corp:http"))
        assertNoAnsiOrBidi(text)

        val md = diff.toMarkdown()
        assertTrue(md.contains("> **Advisory Policy Audit:** suppressed=`2`, omittedWitnesses=`0`"))
        assertNoAnsiOrBidi(md)

        val jsonObj = Json.parseToJsonElement(diff.toJson()).jsonObject
        val auditObj = jsonObj["policyAudit"]!!.jsonObject
        assertEquals(2, auditObj["suppressedCount"]!!.jsonPrimitive.int)
        assertEquals(0, auditObj["omittedWitnessCount"]!!.jsonPrimitive.int)
        assertEquals(2, auditObj["suppressedEntries"]!!.jsonArray.size)

        val sarifNotif =
            Json
                .parseToJsonElement(diff.toSarif())
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject["invocations"]!!
                .jsonArray[0]
                .jsonObject["toolExecutionNotifications"]!!
                .jsonArray
                .map { it.jsonObject }
                .single { it["descriptor"]!!.jsonObject["id"]!!.jsonPrimitive.content == "SBOB_XRAY_POLICY_SUPPRESSIONS" }
        val notifMsg =
            sarifNotif["message"]!!
                .jsonObject["text"]!!
                .jsonPrimitive.content
        assertTrue(notifMsg.contains("suppressed=2"))
        assertNoAnsiOrBidi(notifMsg)

        // Zero-activity policy omits Text/MD/SARIF policy audit banner/notification while exposing policyAudit in JSON.
        val noopPolicy = XrayPolicy.parseYaml("version: 1\n")
        val noopDiff = XrayReportDiffer.diff(base, base, noopPolicy)
        assertFalse(noopDiff.toText().contains("POLICY AUDIT"))
        assertFalse(noopDiff.toMarkdown().contains("Advisory Policy Audit"))
        val noopNotifs =
            Json
                .parseToJsonElement(noopDiff.toSarif())
                .jsonObject["runs"]!!
                .jsonArray[0]
                .jsonObject["invocations"]!!
                .jsonArray[0]
                .jsonObject["toolExecutionNotifications"]!!
                .jsonArray
                .map {
                    it.jsonObject["descriptor"]!!
                        .jsonObject["id"]!!
                        .jsonPrimitive.content
                }
        assertFalse("SBOB_XRAY_POLICY_SUPPRESSIONS" in noopNotifs)
        val noopAudit = Json.parseToJsonElement(noopDiff.toJson()).jsonObject["policyAudit"]!!.jsonObject
        assertEquals(0, noopAudit["suppressedCount"]!!.jsonPrimitive.int)
    }

    @Test
    fun `omitPaths trims witnesses without stripping findings and bytecode divergence stays escalating`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(id = "com.corp:http", sha256 = "1".repeat(64), location = "http.jar", roles = listOf(XrayArtifactRole.LIBRARY)),
                    ),
            )
        val divCand =
            base.copy(
                subjectName = "cand",
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.corp:div",
                            sha256 = "3".repeat(64),
                            location = "div.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                            riskFlags = listOf(XrayRiskFlag.DYNAMIC_CLASS_DEFINE),
                            guaranteeGapCodes = listOf(XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE),
                            witnesses =
                                listOf(
                                    XrayWitness(
                                        category = JvmEffect.JVM_EFFECT_PROCESS_EXEC.name,
                                        caller = "com/corp/Noise#call()V",
                                        detail = "trimmed witness",
                                        callChain = listOf("com/noise/Frame#run()V"),
                                    ),
                                ),
                        ),
                    ),
            )
        val omitPolicy =
            XrayPolicy.parseYaml(
                """
                version: 1
                ignore:
                  - artifact: "com.corp:div"
                    capabilities: [NET]
                    reason: "Suppress net only"
                omitPaths:
                  - "com/noise/*"
                """.trimIndent(),
            )
        val divDiff = XrayReportDiffer.diff(base, divCand, omitPolicy)
        assertTrue(divDiff.hasEscalation)
        assertEquals(1, divDiff.policyAudit?.omittedWitnessCount)
        val divArt = divDiff.artifactDiffs.single { it.id == "com.corp:div" }
        assertTrue(divArt.isEscalated)
        assertTrue(JvmEffect.JVM_EFFECT_PROCESS_EXEC in divArt.addedEffects)
        assertTrue(XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE in divArt.addedGapCodes)
        assertTrue(XrayRiskFlag.DYNAMIC_CLASS_DEFINE in divArt.addedRiskFlags)
        assertTrue(divArt.newWitnesses.isEmpty())
    }

    @Test
    fun `XrayReportJsonCodec rejects invalid reachability and callChainLocations while decoding legacy Phase 1 JSON`() {
        val legacyJson =
            """{"subjectName":"legacy","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a:b","sha256":"${"0".repeat(64)}","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d"}]}]}"""
        val legacy = XrayReport.fromJson(legacyJson)
        assertTrue(legacy.appPackagePrefixes.isEmpty())
        val legacyArtifact = legacy.artifacts.single()
        assertTrue(legacyArtifact.appReachableEffects.isEmpty())
        val legacyWitness = legacyArtifact.witnesses.single()
        assertNull(legacyWitness.reachability)
        assertTrue(legacyWitness.callChainLocations.isEmpty())

        for (badReach in listOf("\"MAYBE\"", "123", "true")) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","reachability":$badReach}]}]}""",
                )
            }
        }
        val badLocations =
            listOf(
                "\"../Evil.java:10\"",
                "\":0\"",
                "\"A.java:0\"",
                "\"A.java:-1\"",
                "\"A.java:+5\"",
                "\"a/b.java:1\"",
                "\"a:b:1\"",
                "\"\"",
                "\"E\u202E.java:2\"",
                "123",
            )
        for (badLoc in badLocations) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","callChainLocations":[$badLoc]}]}]}""",
                )
            }
        }
    }

    @Test
    fun `XrayLibraryComparator compares 2 and 3 libraries handles CLINIT YES NO uniqueness sanitization and rejects fewer than 2 reports`() {
        assertConfigError { XrayLibraryComparator.compare(emptyList()) }
        val libA =
            XrayReport(
                subjectName = "lib|a\u001B[31m\u202E",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.a:lib",
                            sha256 = "1".repeat(64),
                            location = "a.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_FS_READ),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            envVars = listOf("TOKEN"),
                            readsFullEnv = true,
                        ),
                    ),
            )
        val libB =
            XrayReport(
                subjectName = "lib-b",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.b:lib",
                            sha256 = "2".repeat(64),
                            location = "b.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        ),
                    ),
            )
        val libC =
            XrayReport(
                subjectName = "lib-c",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.c:lib",
                            sha256 = "3".repeat(64),
                            location = "c.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        ),
                    ),
            )
        assertConfigError { XrayLibraryComparator.compare(listOf(libA)) }

        val cmp2 = XrayLibraryComparator.compare(listOf(libA, libB))
        assertEquals(2, cmp2.candidates.size)
        val netRow2 = cmp2.matrix.single { it.capability == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name }
        assertEquals(listOf("CLINIT", "NO"), netRow2.statusByCandidate)
        assertEquals(0, netRow2.uniqueToCandidateIndex)
        val fsRow2 = cmp2.matrix.single { it.capability == JvmEffect.JVM_EFFECT_FS_READ.name }
        assertEquals(listOf("YES", "YES"), fsRow2.statusByCandidate)
        assertNull(fsRow2.uniqueToCandidateIndex)

        val cmp3 = XrayLibraryComparator.compare(listOf(libA, libB, libC))
        assertEquals(3, cmp3.candidates.size)
        val execRow = cmp3.matrix.single { it.capability == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name }
        assertEquals(listOf("NO", "NO", "YES"), execRow.statusByCandidate)
        assertEquals(2, execRow.uniqueToCandidateIndex)

        val text = cmp3.toText()
        assertTrue(text.contains("[EFFECT] JVM_EFFECT_NET_CONNECT_TCP: 1:CLINIT, 2:NO, 3:NO [unique to lib|a]"))
        assertTrue(text.contains("env=1+<System.getenv()>"))
        assertNoAnsiOrBidi(text)

        val md = cmp3.toMarkdown()
        assertTrue(md.contains("`lib\\|a`"))
        assertTrue(md.contains("| `JVM_EFFECT_PROCESS_EXEC` | `EFFECT` | `NO` | `NO` | `YES` | `lib-c` |"))
        assertNoAnsiOrBidi(md)

        val jsonObj = Json.parseToJsonElement(cmp3.toJson()).jsonObject
        val matrixJson = jsonObj["matrix"]!!.jsonArray.map { it.jsonObject }
        val fsJson = matrixJson.single { it["capability"]!!.jsonPrimitive.content == JvmEffect.JVM_EFFECT_FS_READ.name }
        assertEquals(JsonNull, fsJson["uniqueToCandidateIndex"])
        val execJson = matrixJson.single { it["capability"]!!.jsonPrimitive.content == JvmEffect.JVM_EFFECT_PROCESS_EXEC.name }
        assertEquals(2, execJson["uniqueToCandidateIndex"]!!.jsonPrimitive.int)
        val firstCandidate = jsonObj["candidates"]!!.jsonArray[0].jsonObject
        assertTrue(firstCandidate["readsFullEnv"]!!.jsonPrimitive.boolean)

        val emptyCmp =
            XrayLibraryComparator.compare(
                listOf(
                    XrayReport("clean-a", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS),
                    XrayReport("clean-b", XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS),
                ),
            )
        assertTrue(emptyCmp.toText().contains("(no OS effects or risk flags detected)"))
        assertTrue(emptyCmp.toMarkdown().contains("_No OS effects or risk flags detected._"))
    }

    @Test
    fun `policy keeps CLINIT_OS_SINK witness audits clinit distinctly handles ADDED vs MATCHED and escapes capability in markdown`() {
        val base =
            XrayReport(
                subjectName = "base",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.corp:matched",
                            sha256 = "1".repeat(64),
                            location = "matched.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                        ),
                    ),
            )
        val cand =
            base.copy(
                subjectName = "cand",
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.corp:matched",
                            sha256 = "2".repeat(64),
                            location = "matched.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            witnesses =
                                listOf(
                                    XrayWitness(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name, "com/corp/M#go()V", "Socket#<init>"),
                                    XrayWitness(XrayRiskFlag.CLINIT_OS_SINK.name, "com/corp/M#<clinit>()V", "<clinit> reaches NET"),
                                ),
                        ),
                        XrayArtifactReport(
                            id = "com.corp:added-clinit",
                            sha256 = "3".repeat(64),
                            location = "added-clinit.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            clinitEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            riskFlags = listOf(XrayRiskFlag.CLINIT_OS_SINK),
                            witnesses =
                                listOf(
                                    XrayWitness(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name, "com/corp/A#go()V", "Socket#<init>"),
                                    XrayWitness(XrayRiskFlag.CLINIT_OS_SINK.name, "com/corp/A#<clinit>()V", "<clinit> reaches NET"),
                                ),
                        ),
                        XrayArtifactReport(
                            id = "com.corp:added-net-only",
                            sha256 = "4".repeat(64),
                            location = "added-net.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            witnesses = listOf(XrayWitness(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name, "com/corp/N#go()V", "Socket#<init>")),
                        ),
                    ),
            )
        val policy =
            XrayPolicy.parseYaml(
                """
                version: 1
                ignore:
                  - artifact: "com.corp:*"
                    capabilities: [NET]
                    reason: "Suppress NET only"
                """.trimIndent(),
            )
        val diff = XrayReportDiffer.diff(base, cand, policy)

        val addedClinit = diff.artifactDiffs.single { it.id == "com.corp:added-clinit" }
        assertTrue(addedClinit.isEscalated)
        assertTrue(XrayRiskFlag.CLINIT_OS_SINK in addedClinit.addedRiskFlags)
        assertEquals(listOf(XrayRiskFlag.CLINIT_OS_SINK.name), addedClinit.newWitnesses.map { it.category })

        val matched = diff.artifactDiffs.single { it.id == "com.corp:matched" }
        assertEquals(XrayArtifactDiffStatus.CHANGED_NO_ESCALATION, matched.status)
        assertTrue(matched.newWitnesses.isEmpty())

        val addedNetOnly = diff.artifactDiffs.single { it.id == "com.corp:added-net-only" }
        assertEquals(XrayArtifactDiffStatus.ADDED, addedNetOnly.status)
        assertFalse(addedNetOnly.isEscalated)

        val entries = diff.policyAudit!!.suppressedEntries
        val addedClinitCaps = entries.filter { it.artifactId == "com.corp:added-clinit" }.map { it.capability }
        assertEquals(
            listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name, "clinit:${JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name}"),
            addedClinitCaps,
        )

        val tickAuditDiff =
            diff.copy(
                policyAudit =
                    XrayPolicyAuditSummary(
                        suppressedCount = 1,
                        suppressedEntries = listOf(XrayPolicySuppressedEntry("com.corp:x", "CAP`tick", "reason")),
                        omittedWitnessCount = 0,
                    ),
            )
        assertTrue(tickAuditDiff.toMarkdown().contains("``CAP`tick``"))

        assertTrue(XrayPolicyLoader.matchesGlob("", ""))
        assertFalse(XrayPolicyLoader.matchesGlob("", "a"))
        assertTrue(XrayPolicyLoader.matchesGlob("*", ""))
        assertTrue(XrayPolicyLoader.matchesGlob("*", "abc"))
        assertTrue(XrayPolicyLoader.matchesGlob("***", ""))
        assertTrue(XrayPolicyLoader.matchesGlob("***", "abc"))
    }

    @Test
    fun `JSON codec rejects location length mismatch bad source locations and unsafe appPackagePrefixes`() {
        assertInvalidInput {
            XrayReport.fromJson(
                """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","callChain":["A#m"],"callChainLocations":["A.java:1","B.java:2"]}]}]}""",
            )
        }
        assertInvalidInput {
            XrayReport.fromJson(
                """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","callChain":[],"callChainLocations":["A.java:1"]}]}]}""",
            )
        }
        for (badLoc in listOf("\"A.java:\"", "\":10\"", "\"A.java:99999999999\"", "\"A.java :10\"", "\" A.java:10\"")) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","callChain":["A#m"],"callChainLocations":[$badLoc]}]}]}""",
                )
            }
        }
        for (badSrc in listOf("\" A.java\"", "\"A.java \"")) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[{"id":"a","sha256":"0","location":"a.jar","witnesses":[{"category":"C","caller":"A#m","detail":"d","sourceFile":$badSrc}]}]}""",
                )
            }
        }
        for (badPrefix in listOf("\"\"", "\"   \"", "\"/com/app/\"", "\"com/../app/\"", "\"com/./app/\"", "\"com\\\\app/\"", "\"com/app\u202E/\"", "\"com//app/\"")) {
            assertInvalidInput {
                XrayReport.fromJson(
                    """{"subjectName":"s","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","appPackagePrefixes":[$badPrefix],"guaranteeGaps":[],"artifacts":[]}""",
                )
            }
        }
    }

    @Test
    fun `XrayLibraryComparator surfaces hasDynamicEnv variants and handles duplicate subject names positionally`() {
        val compat =
            XrayComparisonCandidate(
                subjectName = "compat",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                readinessTier = "STATICALLY_CLEAN",
                readinessRank = 0,
                effects = emptySet(),
                clinitEffects = emptySet(),
                riskFlags = emptySet(),
                nativeLibraries = emptySet(),
                envVars = emptySet(),
                readsFullEnv = false,
                sysProps = emptySet(),
                guaranteeGapCount = 0,
            )
        assertFalse(compat.hasDynamicEnv)

        val dynOnly =
            XrayReport(
                subjectName = "dup-lib",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dup:a",
                            sha256 = "1".repeat(64),
                            location = "a.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                            hasDynamicEnv = true,
                        ),
                    ),
            )
        val dynWithVar =
            XrayReport(
                subjectName = "dup-lib",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dup:b",
                            sha256 = "2".repeat(64),
                            location = "b.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            envVars = listOf("API_KEY"),
                            hasDynamicEnv = true,
                        ),
                    ),
            )
        val dynWithFull =
            XrayReport(
                subjectName = "full-dyn",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.dup:c",
                            sha256 = "3".repeat(64),
                            location = "c.jar",
                            roles = listOf(XrayArtifactRole.LIBRARY),
                            readsFullEnv = true,
                            hasDynamicEnv = true,
                        ),
                    ),
            )
        val cmp = XrayLibraryComparator.compare(listOf(dynOnly, dynWithVar, dynWithFull))
        val text = cmp.toText()
        assertTrue(text.contains("env=dyn"))
        assertTrue(text.contains("env=1(+dyn)"))
        assertTrue(text.contains("env=<System.getenv()>(+dyn)"))
        val netRow = cmp.matrix.single { it.capability == JvmEffect.JVM_EFFECT_NET_CONNECT_TCP.name }
        assertEquals(0, netRow.uniqueToCandidateIndex)
        val fsRow = cmp.matrix.single { it.capability == JvmEffect.JVM_EFFECT_FS_READ.name }
        assertEquals(1, fsRow.uniqueToCandidateIndex)
        val jsonCandidates = Json.parseToJsonElement(cmp.toJson()).jsonObject["candidates"]!!.jsonArray
        assertTrue(jsonCandidates[0].jsonObject["hasDynamicEnv"]!!.jsonPrimitive.boolean)
        assertTrue(jsonCandidates[1].jsonObject["hasDynamicEnv"]!!.jsonPrimitive.boolean)
        assertTrue(jsonCandidates[2].jsonObject["hasDynamicEnv"]!!.jsonPrimitive.boolean)
    }

    private fun assertConfigError(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    private fun assertInvalidInput(block: () -> Unit) {
        val ex = assertThrows(SbobFailureException::class.java, block)
        assertEquals(ExitCode.ERR_INVALID_INPUT, ex.exitCode)
    }

    private fun assertNoAnsiOrBidi(text: String) {
        assertFalse(text.contains('\u001B'), "Unexpected ANSI ESC in: $text")
        assertFalse(text.contains('\u202E'), "Unexpected BiDi RLO in: $text")
    }
}
