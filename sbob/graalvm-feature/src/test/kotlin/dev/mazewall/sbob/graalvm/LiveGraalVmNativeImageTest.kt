package dev.mazewall.sbob.graalvm

import dev.mazewall.sbob.core.NativeBinarySealer
import dev.mazewall.sbob.core.NativeSealMode
import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobSealManifest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

@Tag("live-graalvm")
class LiveGraalVmNativeImageTest {
    @Test
    @Timeout(value = 5, unit = TimeUnit.MINUTES)
    fun `compiles native binary via SbobNativeImageFeature seals ELF64 executes and rejects text tamper`(
        @TempDir tmp: Path,
    ) {
        val graalHome = findGraalVmHome()
        assertNotNull(
            graalHome,
            "GraalVM 25 native-image installation not found (checked sbob.graalvm.home, GRAALVM_HOME, JAVA_HOME, ~/.local/jdks)",
        )
        val resolvedGraalHome = graalHome!!
        val featureClasspath =
            requireNotNull(System.getProperty("sbob.graalvm.featureClasspath")) {
                "Missing -Dsbob.graalvm.featureClasspath (run via :sbob:graalvm-feature:liveGraalvmTest)"
            }

        val classesDir = compileFixtureClasses(resolvedGraalHome, tmp)
        val sbobOutDir = tmp.resolve("sbob-out")
        Files.createDirectories(sbobOutDir)
        val unsealedBinary = tmp.resolve("live-native-app")

        buildNativeImageWithFeature(
            graalHome = resolvedGraalHome,
            workDir = tmp,
            classesDir = classesDir,
            featureClasspath = featureClasspath,
            sbobOutDir = sbobOutDir,
            outputBinary = unsealedBinary,
        )

        assertArtifactDirectoryAndProfile(sbobOutDir)

        val sealedBinary = tmp.resolve("live-native-app-sealed")
        val sealResult =
            NativeBinarySealer.sealFromArtifactsDir(
                inputBinary = unsealedBinary,
                sbobArtifactsDir = sbobOutDir,
                outputPath = sealedBinary,
                mode = NativeSealMode.EMBEDDED_ELF_SECTION,
            )
        assertEquals(NativeSealMode.EMBEDDED_ELF_SECTION, sealResult.mode)

        val verified = SealVerifier.loadVerifiedNativeBinary(sealedBinary)
        assertEquals(PackagingLayout.NATIVE_BINARY, verified.layout)
        assertEquals(RuntimeKind.GRAALVM_NATIVE, verified.jvmProfile.runtimeKind)
        assertTrue(JvmEffect.JVM_EFFECT_FS_READ in verified.jvmProfile.processEffects.required)
        assertFalse(JvmEffect.JVM_EFFECT_PROCESS_EXEC in verified.jvmProfile.processEffects.required)

        val inputFile = tmp.resolve("greeting.txt")
        Files.writeString(inputFile, "hello-mazewall-native\n", StandardCharsets.UTF_8)
        val execResult = runProcess(listOf(sealedBinary.toString(), inputFile.toString()), tmp, null, 30L)
        assertEquals(0, execResult.exitCode, "Sealed binary failed:\n${execResult.output}")
        assertTrue(
            execResult.output.contains("LIVE_NATIVE_OK:hello-mazewall-native"),
            "Unexpected sealed binary output:\n${execResult.output}",
        )

        val tamperedBinary = tmp.resolve("live-native-app-tampered")
        val bytes = Files.readAllBytes(sealedBinary)
        val textOffset = findTextSectionOffset(sealedBinary)
        bytes[textOffset] = (bytes[textOffset].toInt() xor 0x01).toByte()
        Files.write(tamperedBinary, bytes)

        val failure =
            assertThrows(SbobFailureException::class.java) {
                SealVerifier.verifyNativeBinary(tamperedBinary)
            }
        assertEquals(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, failure.exitCode)
    }

    private fun compileFixtureClasses(
        graalHome: Path,
        tmp: Path,
    ): Path {
        val srcRoot = tmp.resolve("fixture-src/com/acme/livenative")
        Files.createDirectories(srcRoot)
        val appSource = srcRoot.resolve("LiveNativeApp.java")
        val aotSource = srcRoot.resolve("LiveNativeApp__ApplicationContextInitializer.java")
        Files.writeString(
            appSource,
            """
            package com.acme.livenative;

            import java.nio.file.Files;
            import java.nio.file.Path;

            public final class LiveNativeApp {
                private LiveNativeApp() {}

                public static void main(String[] args) throws Exception {
                    if (args.length > 0) {
                        String payload = Files.readString(Path.of(args[0]));
                        System.out.println("LIVE_NATIVE_OK:" + payload.trim());
                    } else {
                        System.out.println("LIVE_NATIVE_READY");
                    }
                }

                static void unreachableExecBranch() throws Exception {
                    new ProcessBuilder("/bin/true").start().waitFor();
                }
            }
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )
        Files.writeString(
            aotSource,
            """
            package com.acme.livenative;

            public final class LiveNativeApp__ApplicationContextInitializer {
                public LiveNativeApp__ApplicationContextInitializer() {}
            }
            """.trimIndent() + "\n",
            StandardCharsets.UTF_8,
        )

        val classesDir = tmp.resolve("fixture-classes")
        Files.createDirectories(classesDir)
        val javac = graalHome.resolve("bin/javac")
        val result =
            runProcess(
                command = listOf(javac.toString(), "-d", classesDir.toString(), appSource.toString(), aotSource.toString()),
                workDir = tmp,
                envOverrides = mapOf("JAVA_HOME" to graalHome.toString()),
                timeoutSeconds = 60L,
            )
        assertEquals(0, result.exitCode, "Fixture javac failed:\n${result.output}")
        return classesDir
    }

    private fun buildNativeImageWithFeature(
        graalHome: Path,
        workDir: Path,
        classesDir: Path,
        featureClasspath: String,
        sbobOutDir: Path,
        outputBinary: Path,
    ) {
        val nativeImage = graalHome.resolve("bin/native-image")
        val command =
            listOf(
                nativeImage.toString(),
                "-Ob",
                "--features=dev.mazewall.sbob.graalvm.MazewallForeignAccessFeature,dev.mazewall.sbob.graalvm.SbobNativeImageFeature",
                "-cp",
                "$classesDir${File.pathSeparator}$featureClasspath",
                "-J--add-exports=org.graalvm.nativeimage.builder/com.oracle.svm.hosted=ALL-UNNAMED",
                "-J--add-exports=jdk.internal.vm.ci/jdk.vm.ci.meta=ALL-UNNAMED",
                "-J-D${SbobNativeImageFeature.PROP_OUTPUT_DIR}=$sbobOutDir",
                "-J-D${SbobNativeImageFeature.PROP_CLASSES_DIRS}=$classesDir",
                "-J-D${SbobNativeImageFeature.PROP_NATIVE_BINARY_PATH}=/app/${outputBinary.fileName}",
                "-J-D${SbobNativeImageFeature.PROP_START_CLASS}=com.acme.livenative.LiveNativeApp",
                "-J-D${SbobNativeImageFeature.PROP_PROFILE_NAME}=live-native-app",
                "-o",
                outputBinary.toString(),
                "com.acme.livenative.LiveNativeApp",
            )
        val result =
            runProcess(
                command = command,
                workDir = workDir,
                envOverrides = mapOf("JAVA_HOME" to graalHome.toString()),
                timeoutSeconds = 240L,
            )
        assertEquals(0, result.exitCode, "native-image failed:\n${result.output}")
        assertTrue(Files.isExecutable(outputBinary), "Expected compiled binary at $outputBinary")
    }

    private fun assertArtifactDirectoryAndProfile(sbobOutDir: Path) {
        val expectedFiles =
            listOf(
                SbobSealManifest.PATH_BASE_YAML,
                SbobSealManifest.PATH_JVM_YAML,
                SbobSealManifest.PATH_CLASSES_ALLOW,
                SbobSealManifest.PATH_PROXIES_ALLOW,
                SbobSealManifest.PATH_LOADER_SHA256,
            )
        for (rel in expectedFiles) {
            assertTrue(Files.isRegularFile(sbobOutDir.resolve(rel)), "Missing SBoB artifact: $rel")
        }

        val jvmYaml = Files.readString(sbobOutDir.resolve(SbobSealManifest.PATH_JVM_YAML), StandardCharsets.UTF_8)
        val profile = SbobJvmProfile.fromYaml(jvmYaml)
        assertEquals(RuntimeKind.GRAALVM_NATIVE, profile.runtimeKind)
        assertTrue(
            JvmEffect.JVM_EFFECT_FS_READ in profile.processEffects.required,
            "Expected FS_READ in required effects, got ${profile.processEffects.required}",
        )
        assertFalse(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.required,
            "Expected unreachable ProcessBuilder exec to be pruned, got ${profile.processEffects.required}",
        )
        assertTrue(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC in profile.processEffects.absentAndDenied,
            "Expected PROCESS_EXEC in absentAndDenied, got ${profile.processEffects.absentAndDenied}",
        )

        val allowLines =
            Files
                .readAllLines(sbobOutDir.resolve(SbobSealManifest.PATH_CLASSES_ALLOW), StandardCharsets.UTF_8)
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
        assertTrue(allowLines.isNotEmpty(), "Expected non-empty sbob-classes.allow")
        assertTrue("com/acme/livenative/LiveNativeApp" in allowLines, "Expected LiveNativeApp in sbob-classes.allow")
        val primitiveTokens = setOf("B", "C", "D", "F", "I", "J", "S", "Z", "V")
        val pollutedEntries = allowLines.filter { it.startsWith("[") || it in primitiveTokens }
        assertTrue(
            pollutedEntries.isEmpty(),
            "sbob-classes.allow must not contain array or primitive descriptors, found: $pollutedEntries",
        )
    }

    private fun runProcess(
        command: List<String>,
        workDir: Path,
        envOverrides: Map<String, String>?,
        timeoutSeconds: Long,
    ): ProcessResult {
        val pb =
            ProcessBuilder(command)
                .directory(workDir.toFile())
                .redirectErrorStream(true)
        if (envOverrides != null) {
            pb.environment().putAll(envOverrides)
        }
        val proc = pb.start()
        val output = proc.inputStream.readAllBytes().toString(StandardCharsets.UTF_8)
        val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            proc.destroyForcibly()
            error("Command timed out after ${timeoutSeconds}s: ${command.joinToString(" ")}\n$output")
        }
        return ProcessResult(proc.exitValue(), output)
    }

    private fun findGraalVmHome(): Path? {
        val candidates = mutableListOf<Path>()
        System.getProperty("sbob.graalvm.home")?.takeIf { it.isNotBlank() }?.let { candidates.add(Path.of(it)) }
        System.getenv("GRAALVM_HOME")?.takeIf { it.isNotBlank() }?.let { candidates.add(Path.of(it)) }
        System.getenv("JAVA_HOME")?.takeIf { it.isNotBlank() }?.let { candidates.add(Path.of(it)) }
        val localJdks = Path.of(System.getProperty("user.home"), ".local", "jdks")
        if (Files.isDirectory(localJdks)) {
            Files.list(localJdks).use { entries ->
                entries
                    .filter { Files.isDirectory(it) && it.fileName.toString().startsWith("graalvm") }
                    .sorted(Comparator.reverseOrder())
                    .forEach { candidates.add(it) }
            }
        }
        return candidates.firstOrNull { Files.isExecutable(it.resolve("bin/native-image")) }
    }

    private fun findTextSectionOffset(elfPath: Path): Int {
        val raw = Files.readAllBytes(elfPath)
        val buf = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val shoff = buf.getLong(40).toInt()
        val shentsize = buf.getShort(58).toInt() and 0xFFFF
        val shnum = buf.getShort(60).toInt() and 0xFFFF
        val shstrndx = buf.getShort(62).toInt() and 0xFFFF
        val shstrBase = shoff + shstrndx * shentsize
        val shstrOff = buf.getLong(shstrBase + 24).toInt()
        val shstrSize = buf.getLong(shstrBase + 32).toInt()
        val shstr = raw.copyOfRange(shstrOff, shstrOff + shstrSize)
        for (i in 0 until shnum) {
            val base = shoff + i * shentsize
            val nameOff = buf.getInt(base)
            var end = nameOff
            while (end < shstr.size && shstr[end] != 0.toByte()) {
                end++
            }
            if (String(shstr, nameOff, end - nameOff, StandardCharsets.UTF_8) == ".text") {
                return buf.getLong(base + 24).toInt()
            }
        }
        error("No .text section found in $elfPath")
    }

    private data class ProcessResult(
        val exitCode: Int,
        val output: String,
    )
}
