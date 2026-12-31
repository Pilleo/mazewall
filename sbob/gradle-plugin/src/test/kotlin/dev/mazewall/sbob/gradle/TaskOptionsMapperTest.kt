package dev.mazewall.sbob.gradle

import dev.mazewall.sbob.gradle.internal.TaskOptionsMapper
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate

class TaskOptionsMapperTest {
    @Test
    fun `maps minimal default request`() {
        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(layout = PackagingLayout.FAT_JAR),
            )

        assertEquals(PackagingLayout.FAT_JAR, options.packagingLayout)
        assertNull(options.containerJarPath)
        assertNull(options.nativeBinaryPath)
        assertNull(options.profileName)
        assertFalse(options.assertVendor)
        assertTrue(options.embedFrameworkProperties)
        assertFalse(options.strictLibraryClassLoading)
        assertNull(options.referenceDateUtc)
        assertTrue(options.metadataRepos.isEmpty())
        assertTrue(options.adapterJars.isEmpty())
        assertNull(options.entryClass)
        assertTrue(options.waivers.waivers.isEmpty())
        assertTrue(options.libraryCapabilities.useBuiltinCatalog)
        assertTrue(options.libraryCapabilities.overrides.isEmpty())
    }

    @Test
    fun `maps explicit optional paths flags and blank reference date`() {
        val metaRepo = Path.of("build/meta-repo")
        val adapterJar = Path.of("build/adapter.jar")
        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.NATIVE_BINARY,
                    containerJarPath = "/app/service.jar",
                    nativeBinaryPath = "/app/service",
                    profileName = "prod-api",
                    assertVendor = true,
                    embedFrameworkProperties = false,
                    strictLibraryClassLoading = true,
                    referenceDateRaw = "",
                    metadataRepos = listOf(metaRepo),
                    entryClass = "com.acme.App",
                    adapterJars = listOf(adapterJar),
                ),
            )

        assertEquals(PackagingLayout.NATIVE_BINARY, options.packagingLayout)
        assertEquals("/app/service.jar", options.containerJarPath)
        assertEquals("/app/service", options.nativeBinaryPath)
        assertEquals("prod-api", options.profileName)
        assertTrue(options.assertVendor)
        assertFalse(options.embedFrameworkProperties)
        assertTrue(options.strictLibraryClassLoading)
        assertNull(options.referenceDateUtc)
        assertEquals(listOf(metaRepo), options.metadataRepos)
        assertEquals("com.acme.App", options.entryClass)
        assertEquals(listOf(adapterJar), options.adapterJars)
    }

    @Test
    fun `parses valid ISO-8601 reference date and rejects invalid date`() {
        val valid =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    referenceDateRaw = "2026-12-22",
                ),
            )
        assertEquals(LocalDate.of(2026, 12, 22), valid.referenceDateUtc)

        val ex =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        referenceDateRaw = "22-12-2026",
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("22-12-2026"))
    }

    @Test
    fun `loads waivers file and rejects missing waivers file`(
        @TempDir tmp: Path,
    ) {
        val waiversFile =
            Files
                .writeString(
                    tmp.resolve("sbob-waivers.yaml"),
                    "schemaVersion: \"${dev.mazewall.sbob.schema.SbobJvmProfile.SCHEMA_VERSION}\"\nwaivers: []\n",
                ).toFile()

        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    waiversFile = waiversFile,
                ),
            )
        assertTrue(options.waivers.waivers.isEmpty())

        val missing = tmp.resolve("missing-waivers.yaml").toFile()
        val ex =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        waiversFile = missing,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("Missing waivers file"))
    }

    @Test
    fun `merges library capabilities file with builtin flag and rejects missing file`(
        @TempDir tmp: Path,
    ) {
        val capsEnabled =
            Files
                .writeString(
                    tmp.resolve("caps-enabled.yaml"),
                    "useBuiltinCatalog: true\noverrides: []\n",
                ).toFile()
        val capsDisabled =
            Files
                .writeString(
                    tmp.resolve("caps-disabled.yaml"),
                    "useBuiltinCatalog: false\noverrides: []\n",
                ).toFile()

        val keptEnabled =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    useBuiltinLibrarySummaries = true,
                    libraryCapabilitiesFile = capsEnabled,
                ),
            )
        assertTrue(keptEnabled.libraryCapabilities.useBuiltinCatalog)

        val disabledByRequest =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    useBuiltinLibrarySummaries = false,
                    libraryCapabilitiesFile = capsEnabled,
                ),
            )
        assertFalse(disabledByRequest.libraryCapabilities.useBuiltinCatalog)

        val disabledByFile =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    useBuiltinLibrarySummaries = true,
                    libraryCapabilitiesFile = capsDisabled,
                ),
            )
        assertFalse(disabledByFile.libraryCapabilities.useBuiltinCatalog)

        val missing = tmp.resolve("missing-caps.yaml").toFile()
        val ex =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        libraryCapabilitiesFile = missing,
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, ex.exitCode)
        assertTrue(ex.message.orEmpty().contains("Missing library capabilities file"))
    }

    @Test
    fun `parses ALLOW ALLOW_STARTUP and DISABLE library capability overrides`() {
        val options =
            TaskOptionsMapper.buildOptions(
                TaskOptionsMapper.OptionsRequest(
                    layout = PackagingLayout.FAT_JAR,
                    libraryCapabilityOverrides =
                        listOf(
                            "ALLOW|ch.qos.logback:*|JVM_EFFECT_NET_CONNECT_TCP, ,JVM_EFFECT_PROCESS_EXEC",
                            "ALLOW_STARTUP|io.netty:netty-common|JVM_EFFECT_PROCESS_EXEC",
                            "DISABLE|org.demo:raw|",
                        ),
                ),
            )

        val overrides = options.libraryCapabilities.overrides
        assertEquals(3, overrides.size)

        assertEquals("ch.qos.logback:*", overrides[0].module)
        assertEquals(
            setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP, JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            overrides[0].allowEffects,
        )
        assertFalse(overrides[0].disableSummary)

        assertEquals("io.netty:netty-common", overrides[1].module)
        assertEquals(setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC), overrides[1].allowStartupOnlyEffects)
        assertFalse(overrides[1].disableSummary)

        assertEquals("org.demo:raw", overrides[2].module)
        assertTrue(overrides[2].disableSummary)
    }

    @Test
    fun `rejects malformed unknown action and unsupported effect overrides`() {
        val malformed =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        libraryCapabilityOverrides = listOf("ALLOW|missing-effects"),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, malformed.exitCode)
        assertTrue(malformed.message.orEmpty().contains("Malformed library capability override"))

        val unknownAction =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        libraryCapabilityOverrides = listOf("DENY|org.demo:raw|"),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, unknownAction.exitCode)
        assertTrue(unknownAction.message.orEmpty().contains("Unknown library capability override action"))

        val unsupportedEffect =
            assertThrows(SbobFailureException::class.java) {
                TaskOptionsMapper.buildOptions(
                    TaskOptionsMapper.OptionsRequest(
                        layout = PackagingLayout.FAT_JAR,
                        libraryCapabilityOverrides = listOf("ALLOW|org.demo:raw|JVM_EFFECT_DOES_NOT_EXIST"),
                    ),
                )
            }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, unsupportedEffect.exitCode)
        assertTrue(unsupportedEffect.message.orEmpty().contains("Unsupported JvmEffect"))
    }
}
