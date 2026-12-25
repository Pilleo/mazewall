package io.mazewall.sbob.core

import io.mazewall.sbob.schema.ExecutionModel
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256
import io.mazewall.sbob.schema.TriggerType
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarEntry
import java.util.jar.JarOutputStream

class SbobProfileDifferTest {
    @Test
    fun `loads profiles from YAML directory and sealed JAR and fails closed on missing path`(
        @TempDir tmp: Path,
    ) {
        val profile = baseProfile()
        val yamlFile = tmp.resolve("sbob-jvm.yaml")
        Files.writeString(yamlFile, profile.toYaml(), StandardCharsets.UTF_8)
        assertEquals(profile, SbobProfileDiffer.loadProfile(yamlFile))

        val dir = Files.createDirectories(tmp.resolve("out"))
        Files.writeString(dir.resolve("sbob-jvm.yaml"), profile.toYaml(), StandardCharsets.UTF_8)
        assertEquals(profile, SbobProfileDiffer.loadProfile(dir))

        val nestedDir = Files.createDirectories(tmp.resolve("nested/META-INF/sbob"))
        Files.writeString(nestedDir.resolve("sbob-jvm.yaml"), profile.toYaml(), StandardCharsets.UTF_8)
        assertEquals(profile, SbobProfileDiffer.loadProfile(tmp.resolve("nested")))

        val jar = tmp.resolve("sealed.jar")
        JarOutputStream(Files.newOutputStream(jar)).use { jos ->
            jos.putNextEntry(JarEntry(SbobSealManifest.PATH_JVM_YAML))
            jos.write(profile.toYaml().toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        assertEquals(profile, SbobProfileDiffer.loadProfile(jar))

        val ex = assertThrows<SbobFailureException> { SbobProfileDiffer.loadProfile(tmp.resolve("missing.yaml")) }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
    }

    @Test
    fun `detects escalations ignores shrinking removals and renders TEXT JSON MARKDOWN and SARIF`() {
        val baseline = baseProfile()
        val shrinking =
            baseline.copy(
                processEffects =
                    SbobJvmProfile.ProcessEffects(
                        required = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    ),
            )
        val shrinkDiff = SbobProfileDiffer.diff(baseline, shrinking)
        assertFalse(shrinkDiff.hasEscalation)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_FS_READ), shrinkDiff.removedSteadyStateEffects)
        assertTrue(shrinkDiff.toMarkdown().contains("NO ESCALATION"))

        val candidate =
            baseline.copy(
                subject = baseline.subject.copy(jarName = "orders-2.0.jar"),
                runtimeInvariants = baseline.runtimeInvariants.copy(requiresNativeAccess = true),
                jdkModules = baseline.jdkModules.copy(jlinkModules = listOf("java.base", "java.net.http")),
                nativeLibraries =
                    SbobJvmProfile.NativeLibraries(
                        bundledLoadAllowed =
                            listOf(
                                SbobJvmProfile.BundledLibrary(
                                    entryPath = "lib/libnative.so",
                                    sha256 = Sha256.hexUtf8("native"),
                                    jniSummaryCatalogId = "custom",
                                ),
                            ),
                    ),
                processEffects =
                    SbobJvmProfile.ProcessEffects(
                        required = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                        absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    ),
                environmentContract =
                    SbobJvmProfile.EnvironmentContract(
                        appEnvVars = listOf("API_TOKEN"),
                        appSystemProperties = listOf("app.mode"),
                    ),
                scopedEntrypoints =
                    listOf(
                        baseline.scopedEntrypoints.first().copy(
                            envelopeEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
                        ),
                        SbobJvmProfile.ScopedEntrypoint(
                            id = "export-audit",
                            triggerType = TriggerType.WEB_ENDPOINT,
                            executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                            handlerEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            envelopeEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                            deniedEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        ),
                    ),
                audit =
                    SbobJvmProfile.Audit(
                        appliedWaivers =
                            listOf(
                                SbobJvmProfile.AppliedWaiver(
                                    id = "WAIVER-NEW-01",
                                    sha256 = Sha256.hexUtf8("waiver"),
                                ),
                            ),
                    ),
            )
        val diff = SbobProfileDiffer.diff(baseline, candidate)
        assertTrue(diff.hasEscalation)
        assertEquals(listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP), diff.addedSteadyStateEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in diff.addedStartupEffects)
        assertEquals(listOf("API_TOKEN"), diff.addedEnvVars)
        assertEquals(listOf("app.mode"), diff.addedSystemProperties)
        assertEquals(listOf("lib/libnative.so"), diff.addedBundledNativeLibraries)
        assertEquals(listOf("java.net.http"), diff.addedJdkModules)
        assertEquals(listOf("WAIVER-NEW-01"), diff.addedWaiverIds)
        assertTrue(diff.requiresNativeAccessEscalated)
        assertEquals(2, diff.scopedEntrypointEscalations.size)

        assertTrue(diff.render(SbobDiffFormat.TEXT).contains("hasEscalation=true"))
        val parsedJson = Json.parseToJsonElement(diff.render(SbobDiffFormat.JSON)).jsonObject
        assertEquals("true", parsedJson["hasEscalation"]?.jsonPrimitive?.content)
        val markdown = diff.render(SbobDiffFormat.MARKDOWN)
        assertTrue(markdown.contains("ESCALATION DETECTED"))
        assertTrue(markdown.contains("`export-audit`"))
        val sarif = Json.parseToJsonElement(diff.render(SbobDiffFormat.SARIF)).jsonObject
        assertEquals("2.1.0", sarif["version"]?.jsonPrimitive?.content)
        assertTrue(sarif["\$schema"]?.jsonPrimitive?.content?.contains("sarif-2.1.0") == true)
        val run = sarif["runs"]!!.jsonArray.single().jsonObject
        val ruleIds =
            run["tool"]!!
                .jsonObject["driver"]!!
                .jsonObject["rules"]!!
                .jsonArray
                .map { it.jsonObject["id"]!!.jsonPrimitive.content }
                .toSet()
        assertTrue("SBOB-DIFF-STEADY-EFFECT" in ruleIds)
        assertTrue("SBOB-DIFF-NATIVE-ACCESS" in ruleIds)
        assertTrue("SBOB-DIFF-SCOPED-ENTRYPOINT" in ruleIds)
        assertTrue(run["results"]!!.jsonArray.isNotEmpty())
    }

    private fun baseProfile(): SbobJvmProfile =
        SbobJvmProfile(
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders-1.0.jar",
                    unsealedArchiveSha256 = Sha256.hexUtf8("unsealed"),
                    canonicalContentSha256 = Sha256.hexUtf8("canonical"),
                    entryClass = "com.acme.OrdersApp",
                    analysisJdk = SbobJvmProfile.AnalysisJdk(version = "25", os = "linux", arch = "amd64"),
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = Sha256.hexUtf8("loader"),
                    allowlistSha256 = Sha256.hexUtf8("allow"),
                    proxyAllowlistSha256 = Sha256.hexUtf8("proxies"),
                ),
            jdkModules =
                SbobJvmProfile.JdkModules(
                    appJdkModules = listOf("java.base"),
                    jlinkModules = listOf("java.base"),
                ),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                    absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    steadyStatePostStartupDrop = emptyList(),
                ),
            scopedEntrypoints =
                listOf(
                    SbobJvmProfile.ScopedEntrypoint(
                        id = "read-orders",
                        triggerType = TriggerType.WEB_ENDPOINT,
                        executionModel = ExecutionModel.DEDICATED_EPHEMERAL_THREAD_OR_SUBPROCESS,
                        handlerEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        envelopeEffects = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        deniedEffects = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                    ),
                ),
        )
}
