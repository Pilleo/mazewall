package dev.mazewall.sbob.adapters

import dev.mazewall.sbob.core.ExplodedAotUniverse
import dev.mazewall.sbob.core.NativeBinarySealer
import dev.mazewall.sbob.core.NativeSealMode
import dev.mazewall.sbob.core.SbobGenerator
import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

internal class SbobMicronautGraalvmNativeParityIntegrationTest {
    @Test
    fun `achieves JVM vs GRAALVM_NATIVE static parity and seals ELF64 binary in embedded and detached modes`(
        @TempDir tmp: Path,
    ) {
        val compileSupportJar = RealMicronautAotHarness.requireCompileSupportJar()
        val processorLibs = RealMicronautAotHarness.resolveJars("sbob.micronaut.processorClasspath")
        val appLibs = RealMicronautAotHarness.resolveJars("sbob.micronaut.appRuntimeClasspath")
        val paths = RealMicronautAotHarness.createFixturePaths(tmp)

        val classesDir = tmp.resolve("mn-native-classes")
        val resourcesDir = tmp.resolve("mn-native-resources")
        val srcDir = tmp.resolve("mn-native-src")
        RealMicronautAotHarness.compileMicronautApp(
            classesDir = classesDir,
            resourcesDir = resourcesDir,
            srcDir = srcDir,
            appLibs = appLibs,
            processorLibs = processorLibs,
            compileSupportJar = compileSupportJar,
            dbFile = paths.dbFile,
        )

        val waivers = RealMicronautAotHarness.fixtureWaivers()
        val jvmBuilt =
            RealMicronautAotHarness.buildAndSealClasspathDir(
                tmp = tmp,
                classesDir = classesDir,
                resourcesDir = resourcesDir,
                appLibs = appLibs,
                options =
                    RealMicronautAotHarness.fixtureOptions(
                        layout = PackagingLayout.CLASSPATH_DIR,
                        profileName = "micronaut-orders-jvm",
                        waivers = waivers,
                    ),
            )
        val nativeUniverse =
            ExplodedAotUniverse.openPreNativeClasspath(
                classesDirs = listOf(classesDir, resourcesDir),
                dependencyJars = appLibs,
                entryClass = "com.acme.micronaut.Application",
                artifactName = "orders-mn-native",
            )
        val nativeOptions =
            RealMicronautAotHarness.fixtureOptions(
                layout = PackagingLayout.NATIVE_BINARY,
                profileName = "micronaut-orders-native",
                waivers = waivers,
            )
        val nativeResult = SbobGenerator.analyze(nativeUniverse, nativeOptions)

        val jvmProfile = jvmBuilt.verified.jvmProfile
        val nativeProfile = nativeResult.jvmProfile
        assertEquals(RuntimeKind.GRAALVM_NATIVE, nativeProfile.runtimeKind)
        assertEquals("micronaut", jvmProfile.subject.frameworkMetadata["framework"])
        assertEquals("micronaut", nativeProfile.subject.frameworkMetadata["framework"])
        assertEquals(jvmProfile.subject.entryClass, nativeProfile.subject.entryClass)
        assertFalse("com/acme/micronaut/DeadRceGadget" in jvmBuilt.reachableClasses)
        assertFalse("com/acme/micronaut/DeadRceGadget" in nativeResult.callGraph.reachableClasses)

        val jvmEnclave = jvmProfile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        val nativeEnclave = nativeProfile.scopedEntrypoints.firstOrNull { it.id == "pure-compute-enclave" }
        assertNotNull(jvmEnclave)
        assertNotNull(nativeEnclave)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in checkNotNull(jvmEnclave).deniedEffects)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in checkNotNull(nativeEnclave).deniedEffects)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in jvmProfile.processEffects.steadyStatePostStartupDrop)
        assertTrue(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in nativeProfile.processEffects.steadyStatePostStartupDrop)
        val jvmExecDenied =
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in jvmProfile.processEffects.absentAndDenied ||
                JvmEffect.JVM_EFFECT_PROCESS_EXEC in jvmProfile.processEffects.steadyStatePostStartupDrop
        val nativeExecDenied =
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in nativeProfile.processEffects.absentAndDenied ||
                JvmEffect.JVM_EFFECT_PROCESS_EXEC in nativeProfile.processEffects.steadyStatePostStartupDrop
        assertTrue(jvmExecDenied && nativeExecDenied)

        val marker = "SBOB_ELF_PAYLOAD_INTEGRITY_MARKER_0123456789"
        val stubSource = tmp.resolve("orders-mn-native.c")
        val unsealedElf = tmp.resolve("orders-mn-native")
        Files.writeString(
            stubSource,
            """
            const char marker[] = "$marker";
            int main(void) { return marker[0] == 'S' ? 0 : 1; }
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )
        val gcc =
            ProcessBuilder("gcc", "-O1", "-o", unsealedElf.toString(), stubSource.toString())
                .redirectErrorStream(true)
                .start()
        assertTrue(gcc.waitFor(30, TimeUnit.SECONDS), "gcc timed out")
        assertEquals(0, gcc.exitValue(), "gcc failed: ${gcc.inputStream.bufferedReader().readText()}")

        val embeddedElf = tmp.resolve("orders-mn-native-sealed")
        val embeddedRes =
            NativeBinarySealer.sealFromGeneratorResult(
                inputBinary = unsealedElf,
                result = nativeResult,
                outputPath = embeddedElf,
                mode = NativeSealMode.EMBEDDED_ELF_SECTION,
            )
        assertEquals(NativeSealMode.EMBEDDED_ELF_SECTION, embeddedRes.mode)
        val embeddedVerified = SealVerifier.loadVerifiedNativeBinary(embeddedElf)
        assertEquals(RuntimeKind.GRAALVM_NATIVE, embeddedVerified.jvmProfile.runtimeKind)
        val runSealed = ProcessBuilder(embeddedElf.toString()).start()
        assertTrue(runSealed.waitFor(10, TimeUnit.SECONDS))
        assertEquals(0, runSealed.exitValue(), "Sealed ELF executable must run cleanly and exit 0")

        val artifactsDir = tmp.resolve("native-artifacts")
        val artifacts =
            mapOf(
                SbobSealManifest.PATH_BASE_YAML to RuntimeProfileCodec.toYaml(nativeResult.baseProfile),
                SbobSealManifest.PATH_JVM_YAML to nativeResult.jvmProfile.toYaml(),
                SbobSealManifest.PATH_CLASSES_ALLOW to nativeResult.classesAllow,
                SbobSealManifest.PATH_PROXIES_ALLOW to nativeResult.proxiesAllow,
                SbobSealManifest.PATH_LOADER_SHA256 to nativeResult.loaderSha256,
                SbobSealManifest.PATH_SEAL_YAML to nativeResult.sealManifest.toYaml(),
            )
        for ((relPath, content) in artifacts) {
            val dest = artifactsDir.resolve(relPath)
            dest.parent?.let(Files::createDirectories)
            Files.writeString(dest, content, StandardCharsets.UTF_8)
        }
        val sidecarPath = NativeBinarySealer.defaultDetachedSealPath(unsealedElf)
        val detachedRes =
            NativeBinarySealer.sealFromArtifactsDir(
                inputBinary = unsealedElf,
                sbobArtifactsDir = artifactsDir,
                outputPath = sidecarPath,
                mode = NativeSealMode.DETACHED_SIDECAR,
            )
        assertEquals(NativeSealMode.DETACHED_SIDECAR, detachedRes.mode)
        val detachedVerified = SealVerifier.loadVerifiedNativeBinary(unsealedElf, detachedSealPath = sidecarPath)
        assertEquals(detachedRes.canonicalBinarySha256, detachedVerified.jvmProfile.subject.canonicalContentSha256)

        val tamperedElf = tmp.resolve("orders-mn-native-tampered")
        val elfBytes = Files.readAllBytes(embeddedElf)
        val markerBytes = marker.toByteArray(StandardCharsets.UTF_8)
        val markerIndex = findSubarray(elfBytes, markerBytes)
        assertTrue(markerIndex >= 0, "Expected integrity marker inside compiled ELF .rodata")
        elfBytes[markerIndex] = 'X'.code.toByte()
        Files.write(tamperedElf, elfBytes)
        val tamperEx =
            assertThrows<SbobFailureException> {
                SealVerifier.loadVerifiedNativeBinary(tamperedElf)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, tamperEx.exitCode)
    }

    private fun findSubarray(
        haystack: ByteArray,
        needle: ByteArray,
    ): Int {
        for (i in 0..(haystack.size - needle.size)) {
            var match = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    match = false
                    break
                }
            }
            if (match) return i
        }
        return -1
    }
}
