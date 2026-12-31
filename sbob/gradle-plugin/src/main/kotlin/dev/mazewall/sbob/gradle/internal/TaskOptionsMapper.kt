package dev.mazewall.sbob.gradle.internal

import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LibraryCapabilityOverride
import dev.mazewall.sbob.schema.LibraryCapabilityPolicy
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobWaivers
import java.io.File
import java.nio.file.Path
import java.time.LocalDate
import java.time.format.DateTimeParseException

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object TaskOptionsMapper {
    data class OptionsRequest(
        val layout: PackagingLayout,
        val containerJarPath: String? = null,
        val nativeBinaryPath: String? = null,
        val profileName: String? = null,
        val waiversFile: File? = null,
        val assertVendor: Boolean = false,
        val embedFrameworkProperties: Boolean = true,
        val strictLibraryClassLoading: Boolean = false,
        val referenceDateRaw: String? = null,
        val metadataRepos: List<Path> = emptyList(),
        val useBuiltinLibrarySummaries: Boolean = true,
        val libraryCapabilitiesFile: File? = null,
        val libraryCapabilityOverrides: List<String> = emptyList(),
        val entryClass: String? = null,
        val adapterJars: List<Path> = emptyList(),
        val observeReports: List<Path> = emptyList(),
        val appPackagePrefixes: Set<String> = emptySet(),
    )

    fun buildOptions(request: OptionsRequest): GeneratorOptions {
        val waivers =
            request.waiversFile?.toPath()?.let { waiversPath ->
                SbobWaivers.fromYaml(GradleTaskIoSupport.readRegularTextFile(waiversPath, "waivers file"))
            } ?: SbobWaivers()
        val refDate = request.referenceDateRaw?.takeIf { it.isNotEmpty() }?.let(::parseReferenceDate)
        return GeneratorOptions(
            packagingLayout = request.layout,
            containerJarPath = request.containerJarPath,
            nativeBinaryPath = request.nativeBinaryPath,
            profileName = request.profileName,
            assertVendor = request.assertVendor,
            waivers = waivers,
            referenceDateUtc = refDate,
            embedFrameworkProperties = request.embedFrameworkProperties,
            strictLibraryClassLoading = request.strictLibraryClassLoading,
            metadataRepos = request.metadataRepos,
            observeReports = request.observeReports,
            libraryCapabilities = buildLibraryPolicy(request),
            entryClass = request.entryClass,
            adapterJars = request.adapterJars,
            appPackagePrefixes = request.appPackagePrefixes,
        )
    }

    private fun parseReferenceDate(raw: String): LocalDate =
        try {
            LocalDate.parse(raw)
        } catch (ex: DateTimeParseException) {
            invalidSpec("Invalid ISO-8601 reference date '$raw': ${ex.message.orEmpty()}")
        }

    private fun buildLibraryPolicy(request: OptionsRequest): LibraryCapabilityPolicy {
        val base =
            request.libraryCapabilitiesFile?.toPath()?.let { policyPath ->
                LibraryCapabilityPolicy.fromYaml(GradleTaskIoSupport.readRegularTextFile(policyPath, "library capabilities file"))
            } ?: LibraryCapabilityPolicy()
        val mergedOverrides = base.overrides + request.libraryCapabilityOverrides.map(::parseOverrideSpec)
        return base.copy(
            useBuiltinCatalog = base.useBuiltinCatalog && request.useBuiltinLibrarySummaries,
            overrides = mergedOverrides,
        )
    }

    private fun parseOverrideSpec(raw: String): LibraryCapabilityOverride {
        val parts = raw.split('|', limit = OVERRIDE_SPEC_PARTS)
        if (parts.size != OVERRIDE_SPEC_PARTS) {
            invalidSpec("Malformed library capability override '$raw'")
        }
        val action = parts[0]
        val module = parts[1]
        GradleTaskIoSupport.validateModuleSpec(module)
        if ('|' in parts[2]) {
            invalidSpec("Malformed library capability override '$raw'; unexpected '|' in effects payload")
        }
        val effects = parseEffects(parts[2], raw)
        return when (action) {
            "ALLOW" -> {
                if (effects.isEmpty()) {
                    invalidSpec("ALLOW library capability override '$raw' must specify at least one JvmEffect")
                }
                LibraryCapabilityOverride(module = module, allowEffects = effects)
            }
            "ALLOW_STARTUP" -> {
                if (effects.isEmpty()) {
                    invalidSpec("ALLOW_STARTUP library capability override '$raw' must specify at least one JvmEffect")
                }
                LibraryCapabilityOverride(module = module, allowStartupOnlyEffects = effects)
            }
            "DISABLE" -> {
                if (parts[2].isNotBlank()) {
                    invalidSpec("DISABLE library capability override '$raw' must have an empty effects payload")
                }
                LibraryCapabilityOverride(module = module, disableSummary = true)
            }
            else -> invalidSpec("Unknown library capability override action '$action'")
        }
    }

    private fun parseEffects(
        rawEffects: String,
        fullSpec: String,
    ): Set<JvmEffect> =
        rawEffects
            .split(',')
            .filter(String::isNotBlank)
            .map { name ->
                JvmEffect.entries.firstOrNull { it.name == name }
                    ?: invalidSpec("Unsupported JvmEffect '$name' in library capability override '$fullSpec'")
            }.toSet()

    private fun invalidSpec(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)

    private const val OVERRIDE_SPEC_PARTS = 3
}
