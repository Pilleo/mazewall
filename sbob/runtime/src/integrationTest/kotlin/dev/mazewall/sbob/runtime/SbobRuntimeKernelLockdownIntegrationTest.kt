package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LandlockTsyncPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.Sha256
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AccessDeniedException
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-sbob-static-generator.md

class SbobRuntimeKernelLockdownIntegrationTest {
    @Test
    fun `enforces Stage K1 seccomp and Landlock and rejects native staging symlink or path escapes in child JVM`(
        @TempDir tmp: Path,
    ) {
        val caps = SbobKernelLockdown.defaultBackend().probeCapabilities()
        Assumptions.assumeTrue(
            caps.seccompSupported && caps.seccompTsyncSupported && caps.landlockSupported && caps.landlockAbiVersion >= 1,
            "Requires Linux kernel with Seccomp TSYNC and Landlock ABI v1+ (detected abi=${caps.landlockAbiVersion})",
        )

        val allowedDir = Files.createDirectories(tmp.resolve("allowed"))
        val deniedDir = Files.createDirectories(tmp.resolve("denied"))
        val readableFile = Files.writeString(allowedDir.resolve("readable.txt"), "ALLOWED_READ_PAYLOAD", StandardCharsets.UTF_8)
        val existingDeniedFile = Files.writeString(deniedDir.resolve("protected.txt"), "IMMUTABLE", StandardCharsets.UTF_8)
        val stageParent = Files.createDirectories(tmp.resolve("stage-root"))
        val validSo = Files.write(tmp.resolve("libdriver.so"), "ELF-INTEGRATION-DRIVER-V1".toByteArray(StandardCharsets.UTF_8))
        val symlinkSo = Files.createSymbolicLink(tmp.resolve("liblink.so"), validSo)

        val javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val classPath = System.getProperty("java.class.path")
        val process =
            ProcessBuilder(
                javaBin,
                "--enable-native-access=ALL-UNNAMED",
                "-cp",
                classPath,
                ChildProbeMain::class.java.name,
                allowedDir.toString(),
                deniedDir.toString(),
                readableFile.toString(),
                existingDeniedFile.toString(),
                stageParent.toString(),
                validSo.toString(),
                symlinkSo.toString(),
            ).redirectErrorStream(false)
                .start()

        val finished = process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
        }
        val stdout = process.inputStream.bufferedReader(StandardCharsets.UTF_8).readText()
        val stderr = process.errorStream.bufferedReader(StandardCharsets.UTF_8).readText()
        assertTrue(finished, "Child JVM timed out after ${TIMEOUT_SECONDS}s\nstdout=$stdout\nstderr=$stderr")
        assertEquals(0, process.exitValue(), "Child JVM failed with exit=${process.exitValue()}\nstdout=$stdout\nstderr=$stderr")

        val lines =
            stdout
                .lineSequence()
                .map(String::trim)
                .filter(String::isNotEmpty)
                .toSet()
        for (marker in EXPECTED_MARKERS) {
            assertTrue(marker in lines, "Missing expected marker '$marker' in stdout:\n$stdout\nstderr:\n$stderr")
        }
    }

    internal object ChildProbeMain {
        @JvmStatic
        fun main(args: Array<String>) {
            val allowedDir = Path.of(args[0])
            val deniedDir = Path.of(args[1])
            val readableFile = Path.of(args[2])
            val existingDeniedFile = Path.of(args[3])
            val stageParent = Path.of(args[4])
            val validSo = Path.of(args[5])
            val symlinkSo = Path.of(args[6])

            verifyNativeStaging(stageParent, validSo, symlinkSo)

            val profile = stageK1Profile()
            val receipt =
                SbobKernelLockdown.engageStageK1(
                    StageK1Request(
                        profile = profile,
                        writableOverridePaths = setOf(allowedDir),
                    ),
                )
            check(receipt.seccompTsyncApplied) { "Expected Stage K1 Seccomp TSYNC to be applied" }
            println("K1_LOCKDOWN_ENGAGED")

            val readContent = Files.readString(readableFile, StandardCharsets.UTF_8)
            check(readContent == "ALLOWED_READ_PAYLOAD") { "Unexpected read content: $readContent" }
            println("K1_ALLOWED_READ_OK")

            val execBlocked =
                try {
                    val child = ProcessBuilder("/bin/true").start()
                    child.destroyForcibly()
                    false
                } catch (_: IOException) {
                    true
                }
            check(execBlocked) { "Expected /bin/true exec to fail closed after Stage K1" }
            println("K1_EXEC_BLOCKED")

            val writeBlocked =
                try {
                    Files.writeString(deniedDir.resolve("escape.txt"), "DENIED", StandardCharsets.UTF_8)
                    false
                } catch (_: AccessDeniedException) {
                    true
                } catch (_: FileSystemException) {
                    true
                } catch (_: IOException) {
                    true
                }
            check(writeBlocked) { "Expected write to denied directory to fail closed after Stage K1" }
            println("K1_DENIED_WRITE_BLOCKED")

            val deleteBlocked =
                try {
                    Files.delete(existingDeniedFile)
                    false
                } catch (_: AccessDeniedException) {
                    true
                } catch (_: FileSystemException) {
                    true
                } catch (_: IOException) {
                    true
                }
            check(deleteBlocked) { "Expected unlink of denied file to fail closed after Stage K1" }
            println("K1_DENIED_UNLINK_BLOCKED")
        }

        private fun verifyNativeStaging(
            stageParent: Path,
            validSo: Path,
            symlinkSo: Path,
        ) {
            val originalBytes = Files.readAllBytes(validSo)
            val sha = Sha256.hex(originalBytes)
            val evaluator =
                NativeLibraryGuardEvaluator(
                    policy =
                        NativeLibraryGuardPolicy(
                            allowedSha256 = setOf(sha),
                            denyAtStartup = false,
                            denyAfterStageK1 = true,
                        ),
                    stagingRootParent = stageParent,
                )

            val staged = evaluator.verifyAndStagePath(validSo)
            check(staged != validSo.toAbsolutePath()) { "Staged path must differ from untrusted source" }
            check(staged.startsWith(stageParent.toAbsolutePath())) { "Staged path must stay under staging root" }
            check(PosixFilePermissions.toString(Files.getPosixFilePermissions(staged.parent)) == "rwx------") {
                "Expected 0700 permissions on staging dir"
            }
            check(PosixFilePermissions.toString(Files.getPosixFilePermissions(staged)) == "r-x------") {
                "Expected 0500 permissions on staged binary"
            }
            Files.writeString(validSo, "TAMPERED_SOURCE_BYTES", StandardCharsets.UTF_8)
            check(Files.readAllBytes(staged).contentEquals(originalBytes)) {
                "Source mutation must not affect already-staged bytes"
            }
            println("NATIVE_STAGE_VERIFIED")

            val symlinkRejected =
                try {
                    evaluator.verifyAndStagePath(symlinkSo)
                    false
                } catch (_: SecurityException) {
                    true
                }
            check(symlinkRejected) { "Expected symlink native library target to be rejected" }
            println("NATIVE_STAGE_SYMLINK_REJECTED")

            val pathEscapeRejected =
                try {
                    evaluator.verifyLibraryName("../escape.so")
                    false
                } catch (_: SecurityException) {
                    true
                }
            check(pathEscapeRejected) { "Expected path-traversal library name to be rejected" }
            println("NATIVE_STAGE_PATH_ESCAPE_REJECTED")
        }

        private fun stageK1Profile(): SbobJvmProfile =
            SbobJvmProfile(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                subject =
                    SbobJvmProfile.Subject(
                        jarName = "runtime-it.jar",
                        unsealedArchiveSha256 = ZERO_SHA,
                        canonicalContentSha256 = ZERO_SHA,
                        entryClass = "dev/mazewall/sbob/runtime/SbobRuntimeKernelLockdownIntegrationTest",
                        analysisJdk = SbobJvmProfile.AnalysisJdk("25", "linux", "amd64"),
                    ),
                runtimeInvariants =
                    SbobJvmProfile.RuntimeInvariants(
                        allowedPackagingLayouts = listOf(PackagingLayout.CLASSPATH_DIR),
                        landlockTsyncPolicy = LandlockTsyncPolicy.ALLOW_SECCOMP_FALLBACK_PRE_V8,
                    ),
                classUniverse =
                    SbobJvmProfile.ClassUniverse(
                        loaderDigestSha256 = ZERO_SHA,
                        allowlistSha256 = ZERO_SHA,
                        proxyAllowlistSha256 = ZERO_SHA,
                    ),
                jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
                processEffects =
                    SbobJvmProfile.ProcessEffects(
                        required = listOf(JvmEffect.JVM_EFFECT_FS_READ),
                        absentAndDenied = listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
                        steadyStatePostStartupDrop = listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
                    ),
            )
    }

    private companion object {
        const val TIMEOUT_SECONDS: Long = 30L
        val ZERO_SHA: String = "0".repeat(64)
        val EXPECTED_MARKERS: List<String> =
            listOf(
                "NATIVE_STAGE_VERIFIED",
                "NATIVE_STAGE_SYMLINK_REJECTED",
                "NATIVE_STAGE_PATH_ESCAPE_REJECTED",
                "K1_LOCKDOWN_ENGAGED",
                "K1_ALLOWED_READ_OK",
                "K1_EXEC_BLOCKED",
                "K1_DENIED_WRITE_BLOCKED",
                "K1_DENIED_UNLINK_BLOCKED",
            )
    }
}
