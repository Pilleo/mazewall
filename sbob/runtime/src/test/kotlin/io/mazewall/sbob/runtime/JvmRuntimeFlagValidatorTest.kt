package io.mazewall.sbob.runtime

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.WriteProfile
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.nio.file.Path

class JvmRuntimeFlagValidatorTest {
    private val zeroSha = "0".repeat(64)

    @Test
    fun `rejects Leyden AOT caches and active AppCDS while allowing off flags`() {
        val profile = sampleProfile()
        assertFalse(JvmRuntimeFlagValidator.isForbiddenCacheFlag("-XX:AOTMode=off"))
        assertFalse(JvmRuntimeFlagValidator.isForbiddenCacheFlag("-Xshare:off"))
        assertTrue(JvmRuntimeFlagValidator.isForbiddenCacheFlag("-XX:AOTMode=create"))
        assertTrue(JvmRuntimeFlagValidator.isForbiddenCacheFlag("-XX:AOTCache=/tmp/app.aot"))
        assertTrue(JvmRuntimeFlagValidator.isForbiddenCacheFlag("-XX:SharedArchiveFile=/tmp/app.jsa"))

        JvmRuntimeFlagValidator.validateStartup(
            profile,
            StartupFlagCheckInput(
                vmArgs = listOf("-XX:AOTMode=off", "-Xshare:off", "-XX:+UseZGC"),
                springPropertiesContent = "spring.aot.enabled=true\n",
            ),
        )

        for (badFlag in listOf("-XX:AOTCache=/tmp/a.aot", "-XX:AOTMode=on", "-XX:AOTConfiguration=a.conf", "-Xshare:on", "-Xshare:dump", "-XX:ArchiveClassesAtExit=x.jsa")) {
            val ex =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profile,
                        StartupFlagCheckInput(
                            vmArgs = listOf(badFlag),
                            springPropertiesContent = "spring.aot.enabled=true\n",
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG, ex.exitCode)
        }
    }

    @Test
    fun `enforces spring aot precedence and rejects PropertiesLauncher external properties`() {
        val profile = sampleProfile()
        JvmRuntimeFlagValidator.validateStartup(
            profile,
            StartupFlagCheckInput(
                vmArgs = emptyList(),
                systemProperties = mapOf("spring.aot.enabled" to "true"),
                springPropertiesContent = null,
            ),
        )

        val missingAot =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateStartup(
                    profile,
                    StartupFlagCheckInput(vmArgs = emptyList(), springPropertiesContent = null),
                )
            }
        assertEquals(ExitCode.ERR_MISSING_SPRING_AOT, missingAot.exitCode)

        val overriddenFalse =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateStartup(
                    profile,
                    StartupFlagCheckInput(
                        vmArgs = emptyList(),
                        systemProperties = mapOf("spring.aot.enabled" to "false"),
                        springPropertiesContent = "spring.aot.enabled=true\n",
                    ),
                )
            }
        assertEquals(ExitCode.ERR_MISSING_SPRING_AOT, overriddenFalse.exitCode)

        val loaderInjected =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateStartup(
                    profile,
                    StartupFlagCheckInput(
                        vmArgs = emptyList(),
                        systemProperties = mapOf("loader.path" to "/tmp/plugins"),
                        springPropertiesContent = "spring.aot.enabled=true\n",
                    ),
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_LAUNCHER, loaderInjected.exitCode)
    }

    @Test
    fun `validates xlog, JFR, heap dump, and HotSpotDiagnosticMXBean flags against WriteProfile`() {
        val profileW1 = sampleProfile(writeProfile = WriteProfile.W1)
        JvmRuntimeFlagValidator.validateStartup(
            profileW1,
            StartupFlagCheckInput(
                vmArgs =
                    listOf(
                        "-Xlog",
                        "-Xlog:async",
                        "-Xlog:async:drop",
                        "-Xlog:async:stall",
                        "-Xlog:gc*:stdout",
                        "-Xlog:gc*:stderr",
                        "-XX:StartFlightRecording=disk=false",
                    ),
                springPropertiesContent = "spring.aot.enabled=true\n",
            ),
        )

        val writers =
            listOf(
                "-Xlog:gc*:file=/tmp/gc.log",
                "-Xlog:gc*:\"/tmp/quoted.log\"",
                "-Xlog:gc*:bare.log",
                "-XX:StartFlightRecording",
                "-XX:StartFlightRecording=name=disk=false",
                "-XX:StartFlightRecording=disk=false,disk=true",
                "-XX:StartFlightRecording=disk=false,dumponexit=TRUE",
                "-XX:StartFlightRecording=filename=/tmp/rec.jfr",
                "-XX:StartFlightRecording=dumponexit=true",
                "-XX:FlightRecorderOptions=repository=/tmp/jfr",
                "-XX:FlightRecorderOptions:dumppath=/tmp/jfr",
                "-XX:+HeapDumpOnOutOfMemoryError",
                "-XX:+HeapDumpBeforeFullGC",
                "-XX:+HeapDumpAfterFullGC",
                "-XX:HeapDumpPath=/tmp/oom.hprof",
                "-XX:ErrorFile=/tmp/hs_err_%p.log",
                "-XX:AllocateHeapAt=/dev/shm",
                "-XX:+LogVMOutput",
                "-XX:+LogCompilation",
                "-XX:LogFile=/tmp/vm.log",
                "-XX:+PerfDataSaveToFile",
                "-XX:+DumpPerfMapAtExit",
                "-Xloggc:/tmp/gc.log",
            )
        for (writerFlag in writers) {
            val ex =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = listOf(writerFlag),
                            springPropertiesContent = "spring.aot.enabled=true\n",
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.exitCode)
        }

        for (diagMap in listOf(
            mapOf("HeapDumpOnOutOfMemoryError" to "true"),
            mapOf("HeapDumpPath" to "/tmp/oom.hprof"),
            mapOf("ErrorFile" to "/tmp/hs_err.log"),
            mapOf("AllocateHeapAt" to "/dev/shm"),
        )) {
            val mxBeanEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = emptyList(),
                            springPropertiesContent = "spring.aot.enabled=true\n",
                            diagnosticFlags = diagMap,
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, mxBeanEx.exitCode)
        }

        JvmRuntimeFlagValidator.validateStartup(
            sampleProfile(writeProfile = WriteProfile.W2),
            StartupFlagCheckInput(
                vmArgs = listOf("-Xlog:gc*:file=/var/log/app/gc.log", "-XX:+HeapDumpOnOutOfMemoryError"),
                springPropertiesContent = "spring.aot.enabled=true\n",
            ),
        )
        JvmRuntimeFlagValidator.validateStartup(
            profileW1,
            StartupFlagCheckInput(
                vmArgs = listOf("-XX:HeapDumpPath=/var/dumps/app.hprof"),
                springPropertiesContent = "spring.aot.enabled=true\n",
                writableOverridePaths = setOf(Path.of("/var/dumps")),
            ),
        )
    }

    @Test
    fun `enforces Stage K1 profile strictness and file-logging environment overrides`() {
        val strictProfile = sampleProfile(profilePolicy = ProfilePolicy.STRICT, compiledProfiles = listOf("prod"))
        JvmRuntimeFlagValidator.validateEnvironment(
            profile = strictProfile,
            activeProfiles = listOf("prod"),
        )

        val badProfile =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateEnvironment(
                    profile = strictProfile,
                    activeProfiles = listOf("prod", "dev"),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, badProfile.exitCode)

        val logEnvFail =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateEnvironment(
                    profile = strictProfile,
                    activeProfiles = listOf("prod"),
                    envVars = mapOf("LOGGING_FILE_NAME" to "/tmp/app.log"),
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, logEnvFail.exitCode)
    }

    private fun sampleProfile(
        writeProfile: WriteProfile = WriteProfile.W1,
        profilePolicy: ProfilePolicy = ProfilePolicy.CONFIG_ONLY,
        compiledProfiles: List<String> = emptyList(),
    ): SbobJvmProfile {
        val (absent, drops) =
            when (writeProfile) {
                WriteProfile.W0 ->
                    listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE) to emptyList()
                WriteProfile.W1 ->
                    listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC) to listOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
                WriteProfile.W2 ->
                    listOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC) to emptyList()
            }
        return SbobJvmProfile(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            subject =
                SbobJvmProfile.Subject(
                    jarName = "orders.jar",
                    unsealedArchiveSha256 = zeroSha,
                    canonicalContentSha256 = zeroSha,
                    springBootVersion = "4.2.0",
                    startClass = "com/acme/orders/OrderApplication",
                    aotInitializer = "com/acme/orders/OrderApplication__ApplicationContextInitializer",
                    analysisJdk = SbobJvmProfile.AnalysisJdk("25.0.5", "linux", "amd64"),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    profilePolicy = profilePolicy,
                    compiledActiveProfiles = compiledProfiles,
                ),
            classUniverse =
                SbobJvmProfile.ClassUniverse(
                    loaderDigestSha256 = zeroSha,
                    allowlistSha256 = zeroSha,
                    proxyAllowlistSha256 = zeroSha,
                ),
            jdkModules = SbobJvmProfile.JdkModules(listOf("java.base"), listOf("java.base")),
            processEffects =
                SbobJvmProfile.ProcessEffects(
                    required = listOf(JvmEffect.JVM_EFFECT_NET_ACCEPT, JvmEffect.JVM_EFFECT_FS_READ),
                    absentAndDenied = absent,
                    steadyStatePostStartupDrop = drops,
                ),
        )
    }
}
