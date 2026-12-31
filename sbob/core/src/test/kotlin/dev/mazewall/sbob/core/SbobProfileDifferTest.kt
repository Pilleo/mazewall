package dev.mazewall.sbob.core

import dev.mazewall.sbob.schema.ExecutionModel
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import dev.mazewall.sbob.schema.TriggerType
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
        val results = run["results"]!!.jsonArray
        assertTrue(results.isNotEmpty())
        assertTrue(results.all { it.jsonObject["locations"]!!.jsonArray.isNotEmpty() })
    }

    @Test
    fun `detects widened waivers swapped native sha256 wildcard flags bounded escapes invariant weakenings removed scopes markdown escaping and bad jar`(
        @TempDir tmp: Path,
    ) {
        val base =
            baseProfile().copy(
                subject = baseProfile().subject.copy(frameworkMetadata = mapOf("profileName" to "app`v1|<!--\nline")),
                runtimeInvariants =
                    SbobJvmProfile.RuntimeInvariants(
                        forbidJvmAotAndAppCdsCache = true,
                        requireReadOnlyAppRootMount = true,
                        landlockTsyncPolicy = dev.mazewall.sbob.schema.LandlockTsyncPolicy.ALWAYS_REQUIRE_ABI_V8_TSYNC,
                        profilePolicy = dev.mazewall.sbob.schema.ProfilePolicy.STRICT,
                        minClassfileMajor = 65,
                        maxClassfileMajor = 69,
                        requiredRuntimeProperties = mapOf("p" to "1"),
                        runtimePropertiesResourcePaths = listOf("app.properties"),
                        compiledActiveProfiles = listOf("prod"),
                    ),
                nativeLibraries =
                    SbobJvmProfile.NativeLibraries(
                        bundledLoadAllowed =
                            listOf(
                                SbobJvmProfile.BundledLibrary("lib/liba.so", Sha256.hexUtf8("v1"), "cat"),
                            ),
                    ),
                audit =
                    SbobJvmProfile.Audit(
                        appliedWaivers =
                            listOf(
                                SbobJvmProfile.AppliedWaiver("W1", Sha256.hexUtf8("h1"), coveredMethods = listOf("A#m")),
                            ),
                    ),
            )
        val cand =
            base.copy(
                runtimeInvariants =
                    base.runtimeInvariants.copy(
                        forbidExternalLoaderPath = false,
                        landlockTsyncPolicy = dev.mazewall.sbob.schema.LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
                        profilePolicy = dev.mazewall.sbob.schema.ProfilePolicy.CONFIG_ONLY,
                        allowedPackagingLayouts = listOf(dev.mazewall.sbob.schema.PackagingLayout.FAT_JAR, dev.mazewall.sbob.schema.PackagingLayout.CLASSPATH_DIR),
                        minClassfileMajor = 61,
                        maxClassfileMajor = null,
                        requiredRuntimeProperties = emptyMap(),
                        runtimePropertiesResourcePaths = emptyList(),
                        compiledActiveProfiles = listOf("dev"),
                        requiresPreviewFeatures = true,
                    ),
                environmentContract =
                    SbobJvmProfile.EnvironmentContract(
                        hasUnresolvedEnvLookup = true,
                        readsFullEnvironmentMap = true,
                        hasUnresolvedSystemPropertyLookup = true,
                        readsFullSystemProperties = true,
                    ),
                nativeLibraries =
                    SbobJvmProfile.NativeLibraries(
                        bundledLoadAllowed =
                            listOf(
                                SbobJvmProfile.BundledLibrary("lib/liba.so", Sha256.hexUtf8("v2"), "cat"),
                            ),
                    ),
                scopedEntrypoints = emptyList(),
                audit =
                    SbobJvmProfile.Audit(
                        appliedWaivers =
                            listOf(
                                SbobJvmProfile.AppliedWaiver("W1", Sha256.hexUtf8("h2"), coveredMethods = listOf("A#m", "A#evil")),
                            ),
                        boundedLibraryEscapes = listOf("lib/esc"),
                    ),
            )
        val diff = SbobProfileDiffer.diff(base, cand)
        assertTrue(diff.hasEscalation)
        assertTrue(diff.addedBundledNativeLibraries.any { it.startsWith("lib/liba.so (sha256:") })
        assertTrue(diff.removedBundledNativeLibraries.any { it.startsWith("lib/liba.so (sha256:") })
        assertTrue("<unresolved-env>" in diff.addedEnvVars)
        assertTrue("<full-env-map>" in diff.addedEnvVars)
        assertTrue("<unresolved-sysprop>" in diff.addedSystemProperties)
        assertTrue("<full-sysprops-map>" in diff.addedSystemProperties)
        assertTrue(diff.addedWaiverIds.any { it.startsWith("W1 (widened:") })
        assertTrue("boundedLibraryEscape:lib/esc" in diff.addedWaiverIds)
        assertTrue(diff.addedWaiverIds.any { it.contains("forbidExternalLoaderPath=false") })
        assertTrue(diff.addedWaiverIds.any { it.contains("profilePolicy=CONFIG_ONLY") })
        assertTrue(diff.addedWaiverIds.any { it.contains("maxClassfileMajor=unbounded") })
        assertTrue(diff.addedWaiverIds.any { it.contains("minClassfileMajor=61") })
        assertEquals(listOf("read-orders (removed)"), diff.scopedEntrypointEscalations.map { it.id })

        val md = diff.render(SbobDiffFormat.MARKDOWN)
        assertFalse(md.contains("app`v1|<!--\nline"))
        assertTrue(md.contains("removed"))

        val sarif = Json.parseToJsonElement(diff.render(SbobDiffFormat.SARIF)).jsonObject
        val results =
            sarif["runs"]!!
                .jsonArray
                .single()
                .jsonObject["results"]!!
                .jsonArray
        assertTrue(results.all { it.jsonObject["locations"]!!.jsonArray.isNotEmpty() })

        // Reject JAR failing ZipHygieneScanner (trailing bytes).
        val goodJar = tmp.resolve("good.jar")
        JarOutputStream(Files.newOutputStream(goodJar)).use { jos ->
            jos.putNextEntry(JarEntry(SbobSealManifest.PATH_JVM_YAML))
            jos.write(base.toYaml().toByteArray(StandardCharsets.UTF_8))
            jos.closeEntry()
        }
        val badJar = tmp.resolve("bad.jar")
        Files.write(badJar, Files.readAllBytes(goodJar) + "TRAIL".toByteArray(StandardCharsets.UTF_8))
        assertThrows<SbobFailureException> { SbobProfileDiffer.loadProfile(badJar) }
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

    @Test
    fun `strips ANSI CSI OSC and BiDi characters from SARIF message text`() {
        val nasty = "\u001B[31mRED\u001B]8;;https://evil\u0007\u202E\u2066\u061C\u200E"
        val base = baseProfile()
        val cand =
            base.copy(
                subject = base.subject.copy(frameworkMetadata = mapOf("profileName" to "cand$nasty")),
                runtimeInvariants = base.runtimeInvariants.copy(requiresNativeAccess = true),
                jdkModules = base.jdkModules.copy(jlinkModules = listOf("java.base", "mod$nasty")),
                nativeLibraries =
                    SbobJvmProfile.NativeLibraries(
                        bundledLoadAllowed =
                            listOf(
                                SbobJvmProfile.BundledLibrary("lib/n$nasty.so", Sha256.hexUtf8("n"), "c"),
                            ),
                    ),
                environmentContract =
                    SbobJvmProfile.EnvironmentContract(
                        appEnvVars = listOf("ENV$nasty"),
                        hasUnresolvedSystemPropertyLookup = true,
                    ),
                scopedEntrypoints =
                    listOf(
                        base.scopedEntrypoints.first().copy(id = "ep$nasty", envelopeEffects = listOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)),
                    ),
                audit =
                    SbobJvmProfile.Audit(
                        appliedWaivers = listOf(SbobJvmProfile.AppliedWaiver("W$nasty", Sha256.hexUtf8("w"))),
                    ),
            )
        val sarif = Json.parseToJsonElement(SbobProfileDiffer.diff(base, cand).render(SbobDiffFormat.SARIF)).jsonObject
        val results =
            sarif["runs"]!!
                .jsonArray
                .single()
                .jsonObject["results"]!!
                .jsonArray
        assertTrue(results.isNotEmpty())
        results.forEach { el ->
            val msg =
                el
                    .jsonObject["message"]!!
                    .jsonObject["text"]!!
                    .jsonPrimitive.content
            assertFalse('\u001B' in msg, "ANSI leaked: $msg")
            assertFalse('\u202E' in msg, "BiDi leaked: $msg")
            assertFalse('\u2066' in msg, "BiDi isolate leaked: $msg")
            assertFalse('\u061C' in msg, "ALM leaked: $msg")
            assertFalse('\u200E' in msg, "LRM leaked: $msg")
        }
    }
}
