package dev.mazewall.sbob.cli

import dev.mazewall.sbob.cli.internal.CliXrayOptionsSupport
import dev.mazewall.sbob.core.XrayArtifactReport
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayReportDiffer
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class SbobCliM3FeaturesTest {
    @Test
    fun `xray-aggregate merges reports emits cyclonedx enforces partial exit 21 and rejects mixed args`(
        @TempDir tmp: Path,
    ) {
        val r1 =
            XrayReport(
                subjectName = "mod-a",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts = listOf(XrayArtifactReport(id = "com.acme:a", sha256 = "1".repeat(64), location = "a.jar")),
            )
        val r2 =
            XrayReport(
                subjectName = "mod-b",
                completeness = XrayCompleteness.PARTIAL_UNVERIFIED,
                unanalyzedArtifactCount = 1,
                artifacts = listOf(XrayArtifactReport(id = "com.acme:b", sha256 = "2".repeat(64), location = "b.jar")),
            )
        val f1 = tmp.resolve("a.json").also { Files.writeString(it, r1.toJson()) }
        val f2 = tmp.resolve("b.json").also { Files.writeString(it, r2.toJson()) }
        val cdxOut = tmp.resolve("agg.cdx.json")
        val htmlOut = tmp.resolve("agg.html")

        val mixed = runCli(listOf("xray-aggregate", f1.toString(), "--report", f2.toString()))
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION.code, mixed.first)

        val partial =
            runCli(
                listOf(
                    "xray-aggregate",
                    "--report",
                    f1.toString(),
                    "--report",
                    f2.toString(),
                    "--subject",
                    "mono",
                    "--cyclonedx-out",
                    cdxOut.toString(),
                    "--html-out",
                    htmlOut.toString(),
                    "--format",
                    "html",
                ),
            )
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED.code, partial.first)
        assertTrue(partial.second.contains("SBoB X-Ray Aggregate: mono"))
        assertTrue(Files.readString(cdxOut).contains("\"bomFormat\":\"CycloneDX\""))
        assertTrue(Files.size(htmlOut) > 0)

        val allowed =
            runCli(
                listOf(
                    "xray-aggregate",
                    f1.toString(),
                    f2.toString(),
                    "--allow-partial",
                    "--format",
                    "cyclonedx",
                ),
            )
        assertEquals(0, allowed.first)
        assertTrue(allowed.second.contains("\"specVersion\":\"1.5\""))
    }

    @Test
    fun `xray supports pom gradle-lockfile sbom and cyclonedx-out against local maven repo`(
        @TempDir tmp: Path,
    ) {
        val repoDir = tmp.resolve("repo")
        val cacheDir = tmp.resolve("cache")
        stageJarArtifact(repoDir, "com.acme", "lib", "1.0.0")
        val repoUrl = repoDir.toUri().toASCIIString()

        val pom = tmp.resolve("pom.xml")
        Files.writeString(
            pom,
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>com.acme</groupId>
              <artifactId>app</artifactId>
              <version>1.0.0-SNAPSHOT</version>
              <dependencies>
                <dependency>
                  <groupId>com.acme</groupId>
                  <artifactId>lib</artifactId>
                  <version>1.0.0</version>
                </dependency>
              </dependencies>
            </project>
            """.trimIndent(),
        )
        val cdxOut = tmp.resolve("out.cdx.json")
        val pomRes =
            runCli(
                listOf(
                    "xray",
                    "--pom",
                    pom.toString(),
                    "--maven-repo",
                    repoUrl,
                    "--m2-cache",
                    cacheDir.toString(),
                    "--cyclonedx-out",
                    cdxOut.toString(),
                ),
            )
        assertEquals(0, pomRes.first, pomRes.third)
        assertTrue(Files.readString(cdxOut).contains("com.acme:lib"))

        val lock = tmp.resolve("deps.lockfile")
        Files.writeString(lock, "com.acme:lib:1.0.0=runtimeClasspath\n")
        val lockRes =
            runCli(
                listOf(
                    "xray",
                    lock.toString(),
                    "--maven-repo",
                    repoUrl,
                    "--m2-cache",
                    cacheDir.toString(),
                    "--format",
                    "cyclonedx",
                ),
            )
        assertEquals(0, lockRes.first, lockRes.third)
        assertTrue(lockRes.second.contains("pkg:maven/com.acme/lib@1.0.0"))

        val sbom = tmp.resolve("sbom.cdx.json")
        Files.writeString(
            sbom,
            """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "components": [
                { "type": "library", "purl": "pkg:maven/com.acme/lib@1.0.0" },
                { "type": "library", "purl": "pkg:npm/left-pad@1.3.0" }
              ]
            }
            """.trimIndent(),
        )
        val sbomRes =
            runCli(
                listOf(
                    "xray",
                    "--sbom",
                    sbom.toString(),
                    "--maven-repo",
                    repoUrl,
                    "--m2-cache",
                    cacheDir.toString(),
                    "--format",
                    "json",
                ),
            )
        assertEquals(0, sbomRes.first, sbomRes.third)
        assertTrue(sbomRes.second.contains("NON_JVM_IMAGE_CONTENT_UNSCANNED"))
        assertTrue(sbomRes.second.contains("pkg:npm/left-pad@1.3.0"))
    }

    @Test
    fun `formatGitHubSummary includes collapsible policy snippet and respects tight maxBytes`() {
        val baseline =
            XrayReport(subjectName = "base", completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS)
        val candidate =
            XrayReport(
                subjectName = "cand",
                completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS,
                artifacts =
                    listOf(
                        XrayArtifactReport(
                            id = "com.acme:net",
                            sha256 = "3".repeat(64),
                            location = "net.jar",
                            effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        ),
                    ),
            )
        val diff = XrayReportDiffer.diff(baseline, candidate)
        val full = CliXrayOptionsSupport.formatGitHubSummary(diff)
        assertTrue(full.contains("<summary>Suggested xray-policy.yaml snippet (review before adopting)</summary>"))
        assertTrue(full.contains("com.acme:net"))
        assertTrue(full.contains("NET_CONNECT_TCP"))
        assertEquals(2, Regex("<details>").findAll(full).count())
        assertEquals(2, Regex("</details>").findAll(full).count())

        val tight = CliXrayOptionsSupport.formatGitHubSummary(diff, maxBytes = 120)
        assertTrue(tight.toByteArray(StandardCharsets.UTF_8).size <= 120)
        assertFalse(tight.contains("Suggested xray-policy.yaml snippet"))

        val tiny = CliXrayOptionsSupport.formatGitHubSummary(diff, maxBytes = 20)
        assertTrue(tiny.toByteArray(StandardCharsets.UTF_8).size <= 20)
        assertFalse(tiny.contains("</details>"))

        val largeArtifacts =
            listOf(
                XrayArtifactReport(
                    id = "com.acme:net-service",
                    sha256 = "4".repeat(64),
                    location = "net.jar",
                    effects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                ),
            ) +
                (1..25).map { idx ->
                    XrayArtifactReport(
                        id = "com.acme:reader-long-artifact-name-$idx",
                        sha256 = idx.toString(16).padStart(64, '0'),
                        location = "reader-$idx.jar",
                        effects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    )
                }
        val largeDiff = XrayReportDiffer.diff(baseline, candidate.copy(artifacts = largeArtifacts))
        val fullLarge = CliXrayOptionsSupport.formatGitHubSummary(largeDiff)
        val truncatedLimit = fullLarge.toByteArray(StandardCharsets.UTF_8).size - 1200
        val truncatedWithSnippet = CliXrayOptionsSupport.formatGitHubSummary(largeDiff, maxBytes = truncatedLimit)
        assertTrue(truncatedWithSnippet.toByteArray(StandardCharsets.UTF_8).size <= truncatedLimit)
        assertTrue(
            truncatedWithSnippet.contains("<summary>Suggested xray-policy.yaml snippet (review before adopting)</summary>"),
        )
        assertTrue(truncatedWithSnippet.contains("Truncated to stay within GitHub Step Summary size limits"))
        assertEquals(0, Regex("(?m)^```").findAll(truncatedWithSnippet).count() % 2)
        assertTrue(truncatedWithSnippet.trimEnd().endsWith("</details>"))
    }

    @Test
    fun `formatGitHubSummary closes unclosed markdown fence when truncating mid-fence`() {
        val baseline =
            XrayReport(subjectName = "base", completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS)
        val candidate =
            XrayReport(subjectName = "cand", completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS)
        val allHighImpactEffects =
            listOf(
                JvmEffect.JVM_EFFECT_PROCESS_EXEC,
                JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
                JvmEffect.JVM_EFFECT_NET_ACCEPT,
                JvmEffect.JVM_EFFECT_NET_DATAGRAM,
                JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
                JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
                JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
                JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
                JvmEffect.JVM_EFFECT_IO_URING,
                JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
            )
        val multiEffectArtifacts =
            (1..10).map { idx ->
                XrayArtifactReport(
                    id = "com.acme:multi-effect-artifact-$idx",
                    sha256 = (idx + 100).toString(16).padStart(64, '0'),
                    location = "multi-$idx.jar",
                    effects = allHighImpactEffects,
                )
            }
        val fenceDiff = XrayReportDiffer.diff(baseline, candidate.copy(artifacts = multiEffectArtifacts))
        val fenceBody = fenceDiff.toMarkdown().trimEnd('\n')
        val yamlIdx = fenceBody.indexOf("```yaml\n")
        assertTrue(yamlIdx > 0)
        val fullFence = CliXrayOptionsSupport.formatGitHubSummary(fenceDiff)
        val headerBytes = fullFence.substring(0, fullFence.indexOf("<details>")).toByteArray(StandardCharsets.UTF_8).size
        val bodyBeforeFenceBytes = fenceBody.substring(0, yamlIdx + 40).toByteArray(StandardCharsets.UTF_8).size
        val fenceLimit = headerBytes + bodyBeforeFenceBytes + 220
        val truncatedMidFence = CliXrayOptionsSupport.formatGitHubSummary(fenceDiff, maxBytes = fenceLimit)
        assertTrue(truncatedMidFence.toByteArray(StandardCharsets.UTF_8).size <= fenceLimit)
        assertTrue(truncatedMidFence.contains("```yaml"))
        assertTrue(truncatedMidFence.contains("Truncated to stay within GitHub Step Summary size limits"))
        assertEquals(0, Regex("(?m)^```").findAll(truncatedMidFence).count() % 2)
        assertTrue(truncatedMidFence.trimEnd().endsWith("</details>"))
    }

    @Test
    fun `xray-compare rejects manifests xray rejects symlinked parent manifest collision and xray-aggregate sanitizes subject`(
        @TempDir tmp: Path,
    ) {
        val pom = tmp.resolve("pom.xml")
        Files.writeString(pom, "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1.0</version></project>")
        val cmpPom = runCli(listOf("xray-compare", pom.toString(), pom.toString()))
        assertEquals(18, cmpPom.first)
        assertTrue(cmpPom.third.contains("xray-compare"))

        val realDir = Files.createDirectories(tmp.resolve("real"))
        val realLock = realDir.resolve("deps.lockfile")
        Files.writeString(realLock, "com.acme:lib:1.0.0=runtimeClasspath\n")
        val symDir = tmp.resolve("sym")
        Files.createSymbolicLink(symDir, realDir)
        val symCollision = runCli(listOf("xray", "--gradle-lockfile", symDir.resolve("deps.lockfile").toString(), "--output", realLock.toString()))
        assertEquals(18, symCollision.first)

        val rep = tmp.resolve("rep.json")
        Files.writeString(rep, XrayReport(subjectName = "ok", completeness = XrayCompleteness.COMPLETE_WITH_STATIC_LIMITATIONS).toJson())
        val agg = runCli(listOf("xray-aggregate", "--subject", "bad\u001B[31m\u202Esubj", "--report", rep.toString(), "--format", "json"))
        assertEquals(0, agg.first, agg.third)
        assertTrue(agg.second.contains("badsubj"))
        assertFalse(agg.second.contains('\u001B'))
        assertFalse(agg.second.contains('\u202E'))
    }

    private fun runCli(args: List<String>): Triple<Int, String, String> {
        val outBuf = StringWriter()
        val errBuf = StringWriter()
        val code = SbobCli.execute(args, PrintWriter(outBuf, true), PrintWriter(errBuf, true))
        return Triple(code, outBuf.toString(), errBuf.toString())
    }

    private fun stageJarArtifact(
        repoRoot: Path,
        group: String,
        artifact: String,
        version: String,
    ) {
        val dir = Files.createDirectories(repoRoot.resolve(group.replace('.', '/')).resolve(artifact).resolve(version))
        val pom =
            """
            <project>
              <modelVersion>4.0.0</modelVersion>
              <groupId>$group</groupId>
              <artifactId>$artifact</artifactId>
              <version>$version</version>
            </project>
            """.trimIndent()
        val pomBytes = pom.toByteArray(StandardCharsets.UTF_8)
        Files.write(dir.resolve("$artifact-$version.pom"), pomBytes)
        Files.writeString(dir.resolve("$artifact-$version.pom.sha256"), Sha256.hex(pomBytes))

        val jarPath = dir.resolve("$artifact-$version.jar")
        JarOutputStream(Files.newOutputStream(jarPath)).use { jos ->
            jos.putNextEntry(JarEntry("META-INF/MANIFEST.MF"))
            jos.write("Manifest-Version: 1.0\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
            jos.putNextEntry(JarEntry("META-INF/maven/$group/$artifact/pom.properties"))
            jos.write("groupId=$group\nartifactId=$artifact\nversion=$version\n".toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        Files.writeString(dir.resolve("$artifact-$version.jar.sha256"), Sha256.hex(Files.readAllBytes(jarPath)))
    }
}
