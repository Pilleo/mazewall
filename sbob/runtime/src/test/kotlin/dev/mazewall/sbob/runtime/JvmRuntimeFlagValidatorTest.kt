package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.ProfilePolicy
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.WriteProfile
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
                archiveProperties = mapOf("framework.aot.enabled" to "true"),
            ),
        )

        for (badFlag in listOf("-XX:AOTCache=/tmp/a.aot", "-XX:AOTMode=on", "-XX:AOTConfiguration=a.conf", "-Xshare:on", "-Xshare:dump", "-XX:ArchiveClassesAtExit=x.jsa")) {
            val ex =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profile,
                        StartupFlagCheckInput(
                            vmArgs = listOf(badFlag),
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG, ex.exitCode)
        }
    }

    @Test
    fun `enforces required runtime property precedence and rejects external loader path properties`() {
        val profile = sampleProfile()
        JvmRuntimeFlagValidator.validateStartup(
            profile,
            StartupFlagCheckInput(
                vmArgs = emptyList(),
                systemProperties = mapOf("framework.aot.enabled" to "true"),
                archiveProperties = emptyMap(),
            ),
        )

        val missingProp =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateStartup(
                    profile,
                    StartupFlagCheckInput(vmArgs = emptyList(), archiveProperties = emptyMap()),
                )
            }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, missingProp.exitCode)

        val overriddenFalse =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateStartup(
                    profile,
                    StartupFlagCheckInput(
                        vmArgs = emptyList(),
                        systemProperties = mapOf("framework.aot.enabled" to "false"),
                        archiveProperties = mapOf("framework.aot.enabled" to "true"),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT, overriddenFalse.exitCode)

        val loaderInjected =
            assertThrows<SbobFailureException> {
                JvmRuntimeFlagValidator.validateStartup(
                    profile,
                    StartupFlagCheckInput(
                        vmArgs = emptyList(),
                        systemProperties = mapOf("loader.path" to "/tmp/plugins"),
                        archiveProperties = mapOf("framework.aot.enabled" to "true"),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_UNSUPPORTED_LAUNCHER, loaderInjected.exitCode)

        val universalProfile = sampleProfile(requiredRuntimeProperties = emptyMap())
        JvmRuntimeFlagValidator.validateStartup(
            universalProfile,
            StartupFlagCheckInput(vmArgs = emptyList(), archiveProperties = emptyMap()),
        )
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
                archiveProperties = mapOf("framework.aot.enabled" to "true"),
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
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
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
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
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
                archiveProperties = mapOf("framework.aot.enabled" to "true"),
            ),
        )
        JvmRuntimeFlagValidator.validateStartup(
            profileW1,
            StartupFlagCheckInput(
                vmArgs = listOf("-XX:HeapDumpPath=/var/dumps/app.hprof"),
                archiveProperties = mapOf("framework.aot.enabled" to "true"),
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

        for (overrideKey in listOf(
            "logger.config",
            "LOGGER_CONFIG",
            "logging.config",
            "LOGGING_CONFIG",
            "logging-file-name",
            "logback.configurationFile",
            "LOGBACK_CONFIGURATION_FILE",
            "log4j2.configurationFile",
            "log4j.configurationFile",
            "java.util.logging.config.file",
        )) {
            val ex =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateEnvironment(
                        profile = strictProfile,
                        activeProfiles = listOf("prod"),
                        properties = mapOf(overrideKey to "file:///tmp/evil-logging.xml"),
                    )
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, ex.exitCode)
        }
    }

    @Test
    fun `rejects implicit JVM environment options in both validateStartup and validateEnvironment`() {
        val strictEnvProfile =
            sampleProfile(requiredRuntimeProperties = emptyMap()).copy(
                runtimeInvariants =
                    SbobJvmProfile.RuntimeInvariants(
                        forbidImplicitJvmEnvOptions = true,
                    ),
            )
        for (envKey in listOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")) {
            val startupEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        strictEnvProfile,
                        StartupFlagCheckInput(
                            vmArgs = emptyList(),
                            envVars = mapOf(envKey to "-javaagent:/tmp/evil.jar"),
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, startupEx.exitCode)

            val envEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateEnvironment(
                        profile = strictEnvProfile,
                        activeProfiles = emptyList(),
                        envVars = mapOf(envKey to "-Xmx1g"),
                    )
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, envEx.exitCode)
        }
        val allowedProfile =
            strictEnvProfile.copy(
                runtimeInvariants = strictEnvProfile.runtimeInvariants.copy(forbidImplicitJvmEnvOptions = false),
            )
        JvmRuntimeFlagValidator.validateStartup(
            allowedProfile,
            StartupFlagCheckInput(vmArgs = emptyList(), envVars = mapOf("JAVA_TOOL_OPTIONS" to "-Xmx1g")),
        )
    }

    @Test
    fun `normalizes logging override keys across validateStartup and SPRING_APPLICATION_JSON`() {
        val profileW1 = sampleProfile(writeProfile = WriteProfile.W1)
        for (overrideKey in listOf(
            "logging.fileName",
            "LOGGING_FILENAME",
            "logging.filePath",
            "logback.configuration.file",
            "log4j2.configuration.file",
            "log4j.configuration.file",
        )) {
            assertTrue(JvmRuntimeFlagValidator.isLoggingOverrideKey(overrideKey), "Expected override key: $overrideKey")
            val propEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = emptyList(),
                            systemProperties = mapOf(overrideKey to "/tmp/app.log"),
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, propEx.exitCode)

            val envEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = emptyList(),
                            envVars = mapOf(overrideKey to "/tmp/app.log"),
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, envEx.exitCode)

            val vmArgEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = listOf("-D$overrideKey=/tmp/app.log"),
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG, vmArgEx.exitCode)
        }

        val deepJson = "{\"a\":".repeat(33) + "1" + "}".repeat(33)
        for ((badJson, expectedExit) in listOf(
            """{"logging":{"file":{"name":"/tmp/app.log"}}}""" to ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG,
            """{"logging.fileName":"/tmp/app.log"}""" to ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG,
            """{not-valid-json""" to ExitCode.ERR_INVALID_CONFIGURATION,
            """["not","an","object"]""" to ExitCode.ERR_INVALID_CONFIGURATION,
            deepJson to ExitCode.ERR_INVALID_CONFIGURATION,
        )) {
            val startupJsonEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = emptyList(),
                            envVars = mapOf("SPRING_APPLICATION_JSON" to badJson),
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
                        ),
                    )
                }
            assertEquals(expectedExit, startupJsonEx.exitCode, "Startup exit mismatch for $badJson")

            val envJsonEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateEnvironment(
                        profile = profileW1,
                        activeProfiles = emptyList(),
                        properties = mapOf("spring.application.json" to badJson),
                    )
                }
            assertEquals(expectedExit, envJsonEx.exitCode, "Env exit mismatch for $badJson")
        }

        JvmRuntimeFlagValidator.validateStartup(
            profileW1,
            StartupFlagCheckInput(
                vmArgs = emptyList(),
                envVars = mapOf("SPRING_APPLICATION_JSON" to """{"server":{"port":8080}}"""),
                archiveProperties = mapOf("framework.aot.enabled" to "true"),
            ),
        )
        JvmRuntimeFlagValidator.validateStartup(
            profileW1,
            StartupFlagCheckInput(
                vmArgs = emptyList(),
                envVars = mapOf("SPRING_APPLICATION_JSON" to """{"note":"${"[".repeat(50)}\"quoted${"]".repeat(50)}"}"""),
                archiveProperties = mapOf("framework.aot.enabled" to "true"),
            ),
        )

        val deepArrayJson = "{\"a\":" + "[".repeat(500) + "]".repeat(500) + "}"
        val oversizedJson = "{\"a\":\"" + "x".repeat(1024 * 1024) + "\"}"
        for (badJson in listOf(deepArrayJson, oversizedJson)) {
            val startupEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateStartup(
                        profileW1,
                        StartupFlagCheckInput(
                            vmArgs = emptyList(),
                            envVars = mapOf("SPRING_APPLICATION_JSON" to badJson),
                            archiveProperties = mapOf("framework.aot.enabled" to "true"),
                        ),
                    )
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, startupEx.exitCode)

            val envEx =
                assertThrows<SbobFailureException> {
                    JvmRuntimeFlagValidator.validateEnvironment(
                        profile = profileW1,
                        activeProfiles = emptyList(),
                        properties = mapOf("spring.application.json" to badJson),
                    )
                }
            assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, envEx.exitCode)
        }
    }

    private fun sampleProfile(
        writeProfile: WriteProfile = WriteProfile.W1,
        profilePolicy: ProfilePolicy = ProfilePolicy.CONFIG_ONLY,
        compiledProfiles: List<String> = emptyList(),
        requiredRuntimeProperties: Map<String, String> = mapOf("framework.aot.enabled" to "true"),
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
                    entryClass = "com/acme/orders/OrderApplication",
                    analysisJdk = SbobJvmProfile.AnalysisJdk("25.0.5", "linux", "amd64"),
                ),
            runtimeInvariants =
                SbobJvmProfile.RuntimeInvariants(
                    requiredRuntimeProperties = requiredRuntimeProperties,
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
