package io.mazewall.sbob.cli

import io.mazewall.sbob.cli.internal.CliXrayOptionsSupport
import io.mazewall.sbob.core.XrayArtifactReport
import io.mazewall.sbob.core.XrayCompleteness
import io.mazewall.sbob.core.XrayReport
import io.mazewall.sbob.core.XrayReportDiffer
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.Sha256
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
