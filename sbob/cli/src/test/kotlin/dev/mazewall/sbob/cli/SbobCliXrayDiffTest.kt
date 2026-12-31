package dev.mazewall.sbob.cli

import dev.mazewall.sbob.cli.internal.CliXrayOptionsSupport
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.ByteArrayOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.classfile.ClassFile
import java.lang.constant.ClassDesc
import java.lang.constant.ConstantDescs
import java.lang.constant.MethodTypeDesc
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SbobCliXrayDiffTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `xray-diff supports candidate json live inputs all formats write-candidate and fail-on-escalation`() {
        val v1Jar = tempDir.resolve("app-1.0.jar")
        val v2Jar = tempDir.resolve("app-2.0.jar")
        writeJar(
            v1Jar,
            mapOf(
                "META-INF/maven/com.demo/app/pom.properties" to "groupId=com.demo\nartifactId=app\nversion=1.0\n".toByteArray(),
                "com/demo/App.class" to benignClass("com/demo/App"),
            ),
        )
        writeJar(
            v2Jar,
            mapOf(
                "META-INF/maven/com.demo/app/pom.properties" to "groupId=com.demo\nartifactId=app\nversion=2.0\n".toByteArray(),
                "com/demo/App.class" to execClass("com/demo/App"),
            ),
        )
        val baseJson = tempDir.resolve("base.json")
        val candJson = tempDir.resolve("cand.json")
        assertEquals(0, runCli("xray", "--jar", v1Jar.toString(), "--format", "json", "--output", baseJson.toString()).first)

        val (escCode, escOut, escErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--jar",
                v2Jar.toString(),
                "--write-candidate",
                candJson.toString(),
                "--format",
                "md",
                "--output",
                tempDir.resolve("nested/diff.md").toString(),
                "--fail-on-escalation",
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, escCode, escErr)
        assertTrue(escOut.contains("ESCALATION DETECTED"))
        assertTrue(Files.isRegularFile(candJson))
        assertTrue(Files.isRegularFile(tempDir.resolve("nested/diff.md")))

        val (sarifCode, sarifOut, _) = runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", candJson.toString(), "--format", "sarif")
        assertEquals(0, sarifCode)
        assertTrue(sarifOut.contains("SBOB_XRAY_NEW_OS_EFFECT"))
        assertTrue(sarifOut.contains("SBOB_XRAY_READINESS_REGRESSION"))

        val (jsonCode, jsonOut, _) = runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", candJson.toString(), "--format", "json")
        assertEquals(0, jsonCode)
        assertTrue(jsonOut.contains("\"hasEscalation\":true"))
        assertTrue(jsonOut.contains("\"hasReadinessRegression\":true"))
        assertTrue(jsonOut.contains("\"readinessDiffs\""))

        val (cleanCode, cleanOut, _) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--jar",
                v1Jar.toString(),
                "--max-witnesses",
                "2",
                "--target-jdk-home",
                System.getProperty("java.home"),
                "--fail-on-escalation",
            )
        assertEquals(0, cleanCode)
        assertTrue(cleanOut.contains("NO ESCALATION DETECTED"))

        val depsDir = Files.createDirectories(tempDir.resolve("deps"))
        Files.copy(v1Jar, depsDir.resolve("app-1.0.jar"))
        val dirBase = tempDir.resolve("dir-base.json")
        assertEquals(0, runCli("xray", "--dir", depsDir.toString(), "--format", "json", "--output", dirBase.toString()).first)
        assertEquals(0, runCli("xray-diff", "--baseline", dirBase.toString(), "--dir", depsDir.toString()).first)

        val rootfs = Files.createDirectories(tempDir.resolve("rootfs/app"))
        Files.copy(v1Jar, rootfs.resolve("app-1.0.jar"))
        val rootfsBase = tempDir.resolve("rootfs-base.json")
        assertEquals(0, runCli("xray", "--rootfs-dir", tempDir.resolve("rootfs").toString(), "--format", "json", "--output", rootfsBase.toString()).first)
        assertEquals(0, runCli("xray-diff", "--baseline", rootfsBase.toString(), "--rootfs-dir", tempDir.resolve("rootfs").toString()).first)

        val ociDir = writeEmptyOciLayoutDir(tempDir.resolve("oci"))
        val ociBase = tempDir.resolve("oci-base.json")
        assertEquals(0, runCli("xray", "--image", ociDir.toString(), "--format", "json", "--output", ociBase.toString()).first)
        assertEquals(0, runCli("xray-diff", "--baseline", ociBase.toString(), "--image", ociDir.toString()).first)
    }

    @Test
    fun `xray-diff enforces partial fail-closed and rejects invalid flags and formats`() {
        val cleanJar = tempDir.resolve("clean.jar")
        writeJar(cleanJar, mapOf("com/demo/Clean.class" to benignClass("com/demo/Clean")))
        val baseJson = tempDir.resolve("base.json")
        assertEquals(0, runCli("xray", "--jar", cleanJar.toString(), "--format", "json", "--output", baseJson.toString()).first)

        val partialDir = Files.createDirectories(tempDir.resolve("partial"))
        Files.write(partialDir.resolve("bad.jar"), "corrupt".toByteArray(StandardCharsets.UTF_8))
        val (partialCode, partialOut, partialErr) = runCli("xray-diff", "--baseline", baseJson.toString(), "--dir", partialDir.toString())
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, partialCode)
        assertTrue(partialOut.contains("ESCALATION DETECTED"))
        assertTrue(partialErr.contains("PARTIAL_UNVERIFIED"))
        assertTrue(partialErr.contains("incomplete gap(s)"))

        val (allowCode, _, _) = runCli("xray-diff", "--baseline", baseJson.toString(), "--dir", partialDir.toString(), "--allow-partial")
        assertEquals(0, allowCode)

        val (allowEscCode, _, allowEscErr) =
            runCli("xray-diff", "--baseline", baseJson.toString(), "--dir", partialDir.toString(), "--allow-partial", "--fail-on-escalation")
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, allowEscCode)
        assertTrue(allowEscErr.contains("unanalyzedIncreased=true"))
        assertTrue(allowEscErr.contains("postureEscalated=false"))
        assertTrue(allowEscErr.contains("escalatingGlobalGaps="))

        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, runCli("xray-diff", "--baseline", baseJson.toString()).first)
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--jar", cleanJar.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--format", "yaml").first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--max-witnesses", "0").first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", baseJson.toString(), "--candidate", baseJson.toString(), "--output", partialDir.toString()).first,
        )
    }

    @Test
    fun `xray-diff writes multi-output flags and folded github summary before enforcing gates`() {
        val v1Jar = tempDir.resolve("m-1.0.jar")
        val v2Jar = tempDir.resolve("m-2.0.jar")
        writeJar(
            v1Jar,
            mapOf(
                "META-INF/maven/com.demo/m/pom.properties" to "groupId=com.demo\nartifactId=m\nversion=1.0\n".toByteArray(),
                "com/demo/M.class" to benignClass("com/demo/M"),
            ),
        )
        writeJar(
            v2Jar,
            mapOf(
                "META-INF/maven/com.demo/m/pom.properties" to "groupId=com.demo\nartifactId=m\nversion=2.0\n".toByteArray(),
                "com/demo/M.class" to execClass("com/demo/M"),
            ),
        )
        val baseJson = tempDir.resolve("drift-base.json")
        assertEquals(0, runCli("xray", "--jar", v1Jar.toString(), "--format", "json", "--output", baseJson.toString()).first)
        val legacyReport =
            dev.mazewall.sbob.core.XrayReport.readJson(baseJson).copy(
                analyzerVersion = "0.0.1-legacy",
                catalogSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
        Files.writeString(baseJson, legacyReport.toJson())

        val outDir = tempDir.resolve("diff-multi")
        val jsonOut = outDir.resolve("diff.json")
        val mdOut = outDir.resolve("diff.md")
        val sarifOut = outDir.resolve("diff.sarif")
        val textOut = outDir.resolve("diff.txt")
        val ghOut = outDir.resolve("summary.md")
        val candOut = outDir.resolve("cand.json")
        val (escCode, _, escErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--jar",
                v2Jar.toString(),
                "--write-candidate",
                candOut.toString(),
                "--json-out",
                jsonOut.toString(),
                "--markdown-out",
                mdOut.toString(),
                "--sarif-out",
                sarifOut.toString(),
                "--text-out",
                textOut.toString(),
                "--github-summary",
                ghOut.toString(),
                "--fail-on-escalation",
            )
        assertEquals(ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE.code, escCode, escErr)
        assertTrue(Files.readString(candOut).contains("\"JVM_EFFECT_PROCESS_EXEC\""))
        assertTrue(Files.readString(jsonOut).contains("\"hasEscalation\":true"))
        assertTrue(Files.readString(mdOut).contains("ESCALATION DETECTED"))
        assertTrue(Files.readString(sarifOut).contains("SBOB_XRAY_NEW_OS_EFFECT"))
        assertTrue(Files.readString(textOut).contains("ESCALATION DETECTED"))
        val ghText = Files.readString(ghOut)
        assertTrue(ghText.contains("## SBoB X-Ray Diff: ESCALATION DETECTED"))
        assertTrue(ghText.contains("> **Warning:** Capability escalation detected"))
        assertTrue(ghText.contains("> **Note (non-escalating provenance drift):**"))
        assertTrue(ghText.contains("0.0.1-legacy"))
        assertTrue(ghText.contains("0123456789ab"))
        assertTrue(ghText.contains("<details>\n<summary>Full X-Ray Diff Report</summary>"))
        assertTrue(ghText.contains("</details>"))

        val driftOnlyGh = tempDir.resolve("drift-only.md")
        val (driftCode, driftOut, driftErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--jar",
                v1Jar.toString(),
                "--github-summary",
                driftOnlyGh.toString(),
                "--fail-on-escalation",
            )
        assertEquals(0, driftCode, driftErr)
        assertTrue(driftOut.contains("NO ESCALATION DETECTED"))
        val driftOnlyText = Files.readString(driftOnlyGh)
        assertTrue(driftOnlyText.contains("NO ESCALATION DETECTED"))
        assertTrue(driftOnlyText.contains("non-escalating provenance drift"))

        val (dupOutCode, _, dupOutErr) =
            runCli(
                "xray-diff",
                "--baseline",
                baseJson.toString(),
                "--candidate",
                baseJson.toString(),
                "--output",
                jsonOut.toString(),
                "--json-out",
                outDir.resolve("./diff.json").toString(),
            )
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, dupOutCode)
        assertTrue(dupOutErr.contains("Conflicting output paths"))
    }

    @Test
    fun `xray-diff update-baseline handles bootstrap update conflicts symlinks and partial scans`() {
        val v1Jar = tempDir.resolve("u-1.0.jar")
        val v2Jar = tempDir.resolve("u-2.0.jar")
        writeJar(
            v1Jar,
            mapOf(
                "META-INF/maven/com.demo/u/pom.properties" to "groupId=com.demo\nartifactId=u\nversion=1.0\n".toByteArray(),
                "com/demo/U.class" to benignClass("com/demo/U"),
            ),
        )
        writeJar(
            v2Jar,
            mapOf(
                "META-INF/maven/com.demo/u/pom.properties" to "groupId=com.demo\nartifactId=u\nversion=2.0\n".toByteArray(),
                "com/demo/U.class" to execClass("com/demo/U"),
            ),
        )
        val missingBase = tempDir.resolve("new-dir/baseline.json")
        assertEquals(
            ExitCode.ERR_INVALID_INPUT.code,
            runCli("xray-diff", "--baseline", missingBase.toString(), "--jar", v1Jar.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", missingBase.toString(), "--jar", v1Jar.toString(), "--update-baseline", "--fail-on-escalation").first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", missingBase.toString(), "--jar", v1Jar.toString(), "--update-baseline", "--json-out", missingBase.toString()).first,
        )

        val partialDir = Files.createDirectories(tempDir.resolve("partial-upd"))
        Files.write(partialDir.resolve("bad.jar"), "corrupt".toByteArray(StandardCharsets.UTF_8))
        val pGh = tempDir.resolve("p-boot-summary.md")
        val (pBootCode, pBootOut, pBootErr) =
            runCli(
                "xray-diff",
                "--baseline",
                missingBase.toString(),
                "--dir",
                partialDir.toString(),
                "--update-baseline",
                "--github-summary",
                pGh.toString(),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, pBootCode)
        assertTrue(pBootOut.contains("PARTIAL_UNVERIFIED"))
        assertTrue(pBootErr.contains("baseline was not created"))
        assertTrue(!Files.exists(missingBase))
        val pGhText = Files.readString(pGh)
        assertTrue(pGhText.contains("PARTIAL_UNVERIFIED"))
        assertTrue(!pGhText.contains("Baseline bootstrapped"))
        assertTrue(!pGhText.contains("initialized from this scan"))

        val bootGh = tempDir.resolve("boot-summary.md")
        val bootJson = tempDir.resolve("boot-diff.json")
        val bootCand = tempDir.resolve("boot-cand.json")
        val (bootCode, bootOut, bootErr) =
            runCli(
                "xray-diff",
                "--baseline",
                missingBase.toString(),
                "--jar",
                v1Jar.toString(),
                "--update-baseline",
                "--write-candidate",
                bootCand.toString(),
                "--json-out",
                bootJson.toString(),
                "--github-summary",
                bootGh.toString(),
            )
        assertEquals(0, bootCode, bootErr)
        assertTrue(bootOut.contains("Bootstrapped X-Ray baseline"))
        assertTrue(Files.isRegularFile(missingBase))
        assertTrue(Files.readString(missingBase).contains("\"com.demo:u\""))
        assertTrue(Files.readString(bootCand).contains("\"com.demo:u\""))
        assertTrue(Files.readString(bootJson).contains("\"hasEscalation\":false"))
        assertTrue(Files.readString(bootGh).contains("Baseline bootstrapped"))
        assertEquals(
            java.nio.file.attribute.PosixFilePermissions
                .fromString("rw-r--r--"),
            Files.getPosixFilePermissions(missingBase),
        )

        val mdBootBase = tempDir.resolve("boot-md.json")
        val (mdBootCode, mdBootOut, mdBootErr) =
            runCli("xray-diff", "--baseline", mdBootBase.toString(), "--candidate", bootCand.toString(), "--update-baseline", "--format", "md")
        assertEquals(0, mdBootCode, mdBootErr)
        assertTrue(mdBootOut.contains("# SBoB X-Ray Baseline Bootstrapped"))

        val jsonBootBase = tempDir.resolve("boot-json.json")
        val (jsonBootCode, jsonBootOut, jsonBootErr) =
            runCli("xray-diff", "--baseline", jsonBootBase.toString(), "--jar", v1Jar.toString(), "--update-baseline", "--format", "json")
        assertEquals(0, jsonBootCode, jsonBootErr)
        assertTrue(jsonBootOut.trim().startsWith("{"))

        val originalBaselineBytes = Files.readString(missingBase)
        val (pUpdCode, _, pUpdErr) =
            runCli("xray-diff", "--baseline", missingBase.toString(), "--dir", partialDir.toString(), "--update-baseline")
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, pUpdCode)
        assertTrue(pUpdErr.contains("baseline was not updated"))
        assertEquals(originalBaselineBytes, Files.readString(missingBase))

        val (updCode, updOut, updErr) =
            runCli("xray-diff", "--baseline", missingBase.toString(), "--jar", v2Jar.toString(), "--update-baseline")
        assertEquals(0, updCode, updErr)
        assertTrue(updOut.contains("ESCALATION DETECTED"))
        assertTrue(updOut.contains("Updated X-Ray baseline"))
        assertTrue(Files.readString(missingBase).contains("\"JVM_EFFECT_PROCESS_EXEC\""))

        val (updMdCode, updMdOut, _) =
            runCli("xray-diff", "--baseline", missingBase.toString(), "--jar", v2Jar.toString(), "--update-baseline", "--format", "md")
        assertEquals(0, updMdCode)
        assertTrue(updMdOut.contains("Updated X-Ray baseline:"))

        val (updJsonCode, updJsonOut, _) =
            runCli("xray-diff", "--baseline", missingBase.toString(), "--jar", v2Jar.toString(), "--update-baseline", "--format", "json")
        assertEquals(0, updJsonCode)
        assertTrue(updJsonOut.trim().endsWith("}"))
    }

    @Test
    fun `xray-diff rejects symlinked or directory baseline paths on read and write`() {
        val jar = tempDir.resolve("s.jar")
        writeJar(jar, mapOf("com/demo/S.class" to benignClass("com/demo/S")))
        val realBase = tempDir.resolve("real-base.json")
        assertEquals(0, runCli("xray", "--jar", jar.toString(), "--format", "json", "--output", realBase.toString()).first)
        val symBase = Files.createSymbolicLink(tempDir.resolve("sym-base.json"), realBase)
        val danglingSym = Files.createSymbolicLink(tempDir.resolve("dangling.json"), tempDir.resolve("nonexistent.json"))
        val dirAsBase = Files.createDirectories(tempDir.resolve("dir-base"))
        val symParent = Files.createSymbolicLink(tempDir.resolve("sym-parent"), dirAsBase)

        val badPaths = listOf(symBase, danglingSym, dirAsBase, symParent.resolve("base.json"))
        for (bad in badPaths) {
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                runCli("xray-diff", "--baseline", bad.toString(), "--jar", jar.toString()).first,
                "Expected exit 18 on read for $bad",
            )
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                runCli("xray-diff", "--baseline", bad.toString(), "--jar", jar.toString(), "--update-baseline").first,
                "Expected exit 18 on update for $bad",
            )
        }
        assertEquals(
            ExitCode.ERR_INVALID_INPUT.code,
            runCli("xray-diff", "--baseline", tempDir.resolve("absent.json").toString(), "--jar", jar.toString()).first,
        )
        for (bad in badPaths) {
            assertEquals(
                ExitCode.ERR_INVALID_CONFIGURATION.code,
                runCli("xray-diff", "--baseline", realBase.toString(), "--candidate", bad.toString()).first,
                "Expected exit 18 on --candidate for $bad",
            )
        }
        assertEquals(
            ExitCode.ERR_INVALID_INPUT.code,
            runCli("xray-diff", "--baseline", realBase.toString(), "--candidate", tempDir.resolve("absent-cand.json").toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", realBase.toString(), "--jar", jar.toString(), "--output", realBase.toString()).first,
        )
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli("xray-diff", "--baseline", realBase.toString(), "--candidate", realBase.toString(), "--json-out", realBase.toString()).first,
        )
        val candOutCollision = Files.copy(realBase, tempDir.resolve("cand-collision.json"))
        assertEquals(
            ExitCode.ERR_INVALID_CONFIGURATION.code,
            runCli(
                "xray-diff",
                "--baseline",
                realBase.toString(),
                "--candidate",
                candOutCollision.toString(),
                "--json-out",
                candOutCollision.toString(),
            ).first,
        )
    }

    @Test
    fun `github summary helper sanitizes headers and truncates oversized diffs within UTF-8 budget`() {
        val artifacts =
            (1..2600).map { i ->
                dev.mazewall.sbob.core.XrayArtifactDiff(
                    id = "com.example:lib-$i-${"é".repeat(220)}",
                    status = dev.mazewall.sbob.core.XrayArtifactDiffStatus.ADDED,
                    candidateVersion = "1.0.$i",
                    location = "BOOT-INF/lib/lib-$i.jar",
                    addedEffects = listOf(dev.mazewall.sbob.schema.JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                    isEscalated = true,
                )
            }
        val hugeDiff =
            dev.mazewall.sbob.core.XrayDiffReport(
                baselineSubject = "base\u001B[31m\u202E`tick`",
                candidateSubject = "cand-${"é".repeat(300)}",
                baselineCompleteness = dev.mazewall.sbob.core.XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = dev.mazewall.sbob.core.XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                completenessRegressed = false,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 0,
                artifactDiffs = artifacts,
                provenanceDiff =
                    dev.mazewall.sbob.core.XrayProvenanceDiff(
                        baselineAnalyzerVersion = null,
                        candidateAnalyzerVersion = "0.2.0",
                        baselineCatalogSha256 = "",
                        candidateCatalogSha256 = "abcdef0123456789",
                    ),
            )
        assertTrue(hugeDiff.toMarkdown().toByteArray(StandardCharsets.UTF_8).size > CliXrayOptionsSupport.MAX_GITHUB_SUMMARY_BYTES)
        val summary = CliXrayOptionsSupport.formatGitHubSummary(hugeDiff)
        val bytes = summary.toByteArray(StandardCharsets.UTF_8)
        assertTrue(bytes.size <= CliXrayOptionsSupport.MAX_GITHUB_SUMMARY_BYTES)
        assertTrue(summary.contains("Truncated to stay within GitHub Step Summary size limits"))
        assertTrue(summary.contains("</details>"))
        assertTrue(!summary.contains("\u001B[31m"))
        assertTrue(!summary.contains('\u202E'))
        assertTrue(!summary.contains('\uFFFD'))
        assertTrue(summary.contains("``base`tick` ``") || summary.contains("`` base`tick` ``"))
        assertTrue(summary.contains("unknown"))

        val mixedDiff =
            dev.mazewall.sbob.core.XrayDiffReport(
                baselineSubject = "b</details><DETAILS>",
                candidateSubject = "c",
                baselineCompleteness = dev.mazewall.sbob.core.XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                candidateCompleteness = dev.mazewall.sbob.core.XrayCompleteness.PARTIAL_UNVERIFIED,
                completenessRegressed = true,
                baselineUnanalyzedCount = 0,
                candidateUnanalyzedCount = 1,
                artifactDiffs =
                    listOf(
                        dev.mazewall.sbob.core.XrayArtifactDiff(
                            id = "com.ex:benign-added",
                            status = dev.mazewall.sbob.core.XrayArtifactDiffStatus.ADDED,
                            candidateVersion = "1.0",
                            location = "a.jar",
                            isEscalated = false,
                        ),
                        dev.mazewall.sbob.core.XrayArtifactDiff(
                            id = "com.ex:esc-matched",
                            status = dev.mazewall.sbob.core.XrayArtifactDiffStatus.ESCALATED,
                            baselineVersion = "1.0",
                            candidateVersion = "2.0",
                            location = "b.jar",
                            isEscalated = true,
                        ),
                        dev.mazewall.sbob.core.XrayArtifactDiff(
                            id = "com.ex:other",
                            status = dev.mazewall.sbob.core.XrayArtifactDiffStatus.CHANGED_NO_ESCALATION,
                            baselineVersion = "1.0",
                            candidateVersion = "1.1",
                            location = "c.jar",
                            isEscalated = false,
                        ),
                        dev.mazewall.sbob.core.XrayArtifactDiff(
                            id = "com.ex:rem",
                            status = dev.mazewall.sbob.core.XrayArtifactDiffStatus.REMOVED,
                            baselineVersion = "1.0",
                            location = "d.jar",
                            isEscalated = false,
                        ),
                    ),
            )
        val mixedSummary = CliXrayOptionsSupport.formatGitHubSummary(mixedDiff)
        assertTrue(mixedSummary.contains("## SBoB X-Ray Diff: PARTIAL_UNVERIFIED"))
        assertTrue(mixedSummary.contains("**Added/Removed/Other:** `1` / `1` / `1`"))
        assertEquals(1, Regex("</details>", RegexOption.IGNORE_CASE).findAll(mixedSummary).count())
        assertTrue(mixedSummary.contains("&lt;/details>"))
        assertTrue(mixedSummary.contains("&lt;DETAILS>"))

        val tiny = CliXrayOptionsSupport.formatGitHubSummary(hugeDiff, maxBytes = 120)
        assertTrue(tiny.toByteArray(StandardCharsets.UTF_8).size <= 120)
        assertTrue(tiny.contains("</details>"))
        assertEquals("(empty)", CliXrayOptionsSupport.mdCode("\u202E"))
        val dirEx =
            assertThrows(SbobFailureException::class.java) {
                CliXrayOptionsSupport.readXrayJsonNoSymlink(tempDir, "X-Ray baseline")
            }
        assertEquals(ExitCode.ERR_INVALID_INPUT.code, dirEx.exitCode.code)
    }

    @Test
    fun `xray-diff rejects invalid UTF-8 bytes in baseline and candidate with ERR_INVALID_INPUT`() {
        val jar = tempDir.resolve("utf8.jar")
        writeJar(jar, mapOf("com/demo/Utf8.class" to benignClass("com/demo/Utf8")))
        val validBase = tempDir.resolve("valid-base.json")
        assertEquals(0, runCli("xray", "--jar", jar.toString(), "--format", "json", "--output", validBase.toString()).first)
        val originalBaseText = Files.readString(validBase, StandardCharsets.UTF_8)

        val corrupt = tempDir.resolve("corrupt-utf8.json")
        val prefix = """{"subjectName":"app""".toByteArray(StandardCharsets.UTF_8)
        val suffix =
            """","completeness":"COMPLETE_WITH_STATIC_LIMITATIONS","guaranteeGaps":[],"artifacts":[]}"""
                .toByteArray(StandardCharsets.UTF_8)
        Files.write(corrupt, prefix + byteArrayOf(0xFF.toByte()) + suffix)

        val (baseCode, _, baseErr) = runCli("xray-diff", "--baseline", corrupt.toString(), "--jar", jar.toString())
        assertEquals(ExitCode.ERR_INVALID_INPUT.code, baseCode, baseErr)

        val (candCode, _, candErr) =
            runCli("xray-diff", "--baseline", validBase.toString(), "--candidate", corrupt.toString(), "--update-baseline")
        assertEquals(ExitCode.ERR_INVALID_INPUT.code, candCode, candErr)
        assertEquals(originalBaseText, Files.readString(validBase, StandardCharsets.UTF_8))
    }

    private fun writeEmptyOciLayoutDir(root: Path): Path {
        val blobsDir = Files.createDirectories(root.resolve("blobs/sha256"))
        val configBytes = """{"architecture":"amd64","os":"linux","config":{}}""".toByteArray(StandardCharsets.UTF_8)
        val configHex = sha256Hex(configBytes)
        Files.write(blobsDir.resolve(configHex), configBytes)
        val manifestBytes =
            """{"schemaVersion":2,"config":{"digest":"sha256:$configHex","size":${configBytes.size}},"layers":[]}"""
                .toByteArray(StandardCharsets.UTF_8)
        val manifestHex = sha256Hex(manifestBytes)
        Files.write(blobsDir.resolve(manifestHex), manifestBytes)
        Files.writeString(root.resolve("oci-layout"), """{"imageLayoutVersion":"1.0.0"}""")
        Files.writeString(
            root.resolve("index.json"),
            """{"schemaVersion":2,"manifests":[{"digest":"sha256:$manifestHex","platform":{"os":"linux","architecture":"amd64"}}]}""",
        )
        return root
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest
            .getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun runCli(vararg args: String): Triple<Int, String, String> {
        val out = StringWriter()
        val err = StringWriter()
        val code = SbobCli.execute(args.toList(), PrintWriter(out, true), PrintWriter(err, true))
        return Triple(code, out.toString(), err.toString())
    }

    private fun benignClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("ping", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { it.return_() }
        }

    private fun execClass(internalName: String): ByteArray =
        ClassFile.of().build(ClassDesc.ofInternalName(internalName)) { cb ->
            cb.withFlags(ClassFile.ACC_PUBLIC)
            cb.withMethodBody("go", ConstantDescs.MTD_void, ClassFile.ACC_PUBLIC) { code ->
                code.new_(ClassDesc.ofInternalName("java/lang/ProcessBuilder"))
                code.dup()
                code.iconst_0()
                code.anewarray(ConstantDescs.CD_String)
                code.invokespecial(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "<init>",
                    MethodTypeDesc.ofDescriptor("([Ljava/lang/String;)V"),
                )
                code.invokevirtual(
                    ClassDesc.ofInternalName("java/lang/ProcessBuilder"),
                    "start",
                    MethodTypeDesc.ofDescriptor("()Ljava/lang/Process;"),
                )
                code.pop()
                code.return_()
            }
        }

    private fun writeJar(
        dest: Path,
        entries: Map<String, ByteArray>,
    ) {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for ((name, bytes) in entries.toSortedMap()) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        Files.write(dest, out.toByteArray())
    }
}
