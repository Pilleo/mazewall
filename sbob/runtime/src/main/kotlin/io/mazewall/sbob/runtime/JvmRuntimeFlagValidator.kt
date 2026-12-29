package io.mazewall.sbob.runtime

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.WriteProfile
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Inputs evaluated at Stage K0 (`premain` / early startup) against signed `sbob-jvm.yaml` invariants.
 */
public data class StartupFlagCheckInput(
    public val vmArgs: List<String>,
    public val systemProperties: Map<String, String> = emptyMap(),
    public val archiveProperties: Map<String, String> = emptyMap(),
    public val writableOverridePaths: Set<Path> = emptySet(),
    public val diagnosticFlags: Map<String, String> = emptyMap(),
    public val envVars: Map<String, String> = emptyMap(),
)

/**
 * Deterministic startup-flag and runtime-environment validator enforcing Exit Codes `12`, `17`,
 * `18`, `22`, and `25` identically across HotSpot AOT agents and GraalVM native runtimes.
 */
public object JvmRuntimeFlagValidator {
    private val loggingOverrideKeys =
        setOf(
            "logging.file.name",
            "logging.file.path",
            "logger.config",
            "logging.config",
            "logback.configurationfile",
            "logback.configuration.file",
            "log4j2.configurationfile",
            "log4j2.configuration.file",
            "log4j.configurationfile",
            "log4j.configuration.file",
            "java.util.logging.config.file",
        )

    private val externalLoaderProperties = setOf("loader.path", "loader.home", "loader.config.location")
    private val implicitJvmEnvOptionsKeys = setOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
    private val safeAotModes = setOf("-XX:AOTMode=off", "-Xshare:off")

    /** Validates Stage K0 startup JVM arguments, system properties, and sealed archive runtime properties. */
    public fun validateStartup(
        profile: SbobJvmProfile,
        input: StartupFlagCheckInput,
    ) {
        if (profile.runtimeInvariants.forbidJvmAotAndAppCdsCache) {
            checkNoForbiddenCacheFlags(input.vmArgs)
        }
        if (profile.runtimeInvariants.forbidExternalLoaderPath) {
            checkNoExternalLoaderProperties(input.systemProperties)
        }
        checkNoImplicitJvmEnvOptions(profile, input.envVars)
        if (profile.runtimeInvariants.requiredRuntimeProperties.isNotEmpty() && profile.runtimeKind == RuntimeKind.HOTSPOT_AOT) {
            checkRequiredRuntimeProperties(
                required = profile.runtimeInvariants.requiredRuntimeProperties,
                systemProperties = input.systemProperties,
                archiveProperties = input.archiveProperties,
            )
        }
        val writeProfile = profile.processEffects.writeProfile
        if (writeProfile != WriteProfile.W2 && input.writableOverridePaths.isEmpty()) {
            checkNoFileWriterFlags(input.vmArgs, input.diagnosticFlags, writeProfile)
        }
    }

    /** Validates Stage K1 runtime environment properties, file-logging overrides, and profile policy. */
    public fun validateEnvironment(
        profile: SbobJvmProfile,
        activeProfiles: List<String>,
        properties: Map<String, String> = emptyMap(),
        envVars: Map<String, String> = emptyMap(),
        writableOverridePaths: Set<Path> = emptySet(),
    ) {
        if (profile.runtimeInvariants.profilePolicy == ProfilePolicy.STRICT) {
            val compiled = profile.runtimeInvariants.compiledActiveProfiles.toSet()
            val unexpected = activeProfiles.filter { it.isNotBlank() && it !in compiled }
            if (unexpected.isNotEmpty()) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_CONFIGURATION,
                    "Unexpected active runtime profile(s) $unexpected under ProfilePolicy.STRICT (compiled=$compiled)",
                )
            }
        }
        checkNoImplicitJvmEnvOptions(profile, envVars)
        val blockFileLogging =
            profile.runtimeInvariants.forbidFileLoggingOverride &&
                profile.processEffects.writeProfile != WriteProfile.W2 &&
                writableOverridePaths.isEmpty()
        if (blockFileLogging) {
            val offendingProp = findLoggingOverride(properties) ?: findLoggingOverride(envVars)
            if (offendingProp != null) {
                throw SbobFailureException(
                    ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG,
                    "File logging override '$offendingProp' conflicts with WriteProfile.${profile.processEffects.writeProfile}",
                )
            }
        }
    }

    private fun checkNoImplicitJvmEnvOptions(
        profile: SbobJvmProfile,
        envVars: Map<String, String>,
    ) {
        if (!profile.runtimeInvariants.forbidImplicitJvmEnvOptions) {
            return
        }
        val offendingEnv = implicitJvmEnvOptionsKeys.firstOrNull { key -> !envVars[key].isNullOrBlank() }
        if (offendingEnv != null) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Implicit JVM environment option '$offendingEnv' is forbidden by sbob-jvm.yaml runtimeInvariants",
            )
        }
    }

    /** Checks whether any single JVM argument configures Leyden AOT Cache or active AppCDS. */
    public fun isForbiddenCacheFlag(arg: String): Boolean {
        val normalized = arg.trim()
        if (safeAotModes.any { normalized.equals(it, ignoreCase = true) }) {
            return false
        }
        return normalized.startsWith("-XX:AOTCache") ||
            normalized.startsWith("-XX:AOTConfiguration") ||
            normalized.startsWith("-XX:AOTMode=") ||
            normalized.startsWith("-XX:SharedArchiveFile") ||
            normalized.startsWith("-XX:ArchiveClassesAtExit") ||
            normalized.equals("-Xshare:on", ignoreCase = true) ||
            normalized.equals("-Xshare:dump", ignoreCase = true)
    }

    /** Checks whether any single JVM argument triggers HotSpot/SubstrateVM disk file creation. */
    public fun isFileWriterVmFlag(arg: String): Boolean = JvmFileWriterFlagMatcher.isFileWriterVmFlag(arg)

    private fun checkNoForbiddenCacheFlags(vmArgs: List<String>) {
        val forbidden = vmArgs.firstOrNull(::isForbiddenCacheFlag)
        if (forbidden != null) {
            throw SbobFailureException(
                ExitCode.ERR_FORBIDDEN_JVM_CACHE_FLAG,
                "Forbidden HotSpot Leyden AOT Cache or AppCDS flag detected under SBoB enforcement: '$forbidden'",
            )
        }
    }

    private fun checkNoExternalLoaderProperties(systemProperties: Map<String, String>) {
        for (key in externalLoaderProperties) {
            val value = systemProperties[key]
            if (!value.isNullOrBlank()) {
                throw SbobFailureException(
                    ExitCode.ERR_UNSUPPORTED_LAUNCHER,
                    "External launcher path override '$key=$value' is forbidden",
                )
            }
        }
    }

    private fun checkRequiredRuntimeProperties(
        required: Map<String, String>,
        systemProperties: Map<String, String>,
        archiveProperties: Map<String, String>,
    ) {
        for ((key, expectedValue) in required) {
            val sysVal = systemProperties[key]?.trim()
            if (sysVal != null && !sysVal.equals(expectedValue, ignoreCase = true)) {
                throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "System property '$key=$sysVal' violates required runtime invariant '$key=$expectedValue'",
                )
            }
            val effective = sysVal ?: archiveProperties[key]?.trim()
            if (effective == null || !effective.equals(expectedValue, ignoreCase = true)) {
                throw SbobFailureException(
                    ExitCode.ERR_MISSING_ENTRYPOINT_CONTRACT,
                    "Required runtime property '$key=$expectedValue' is missing from system properties and sealed archive properties",
                )
            }
        }
    }

    private fun checkNoFileWriterFlags(
        vmArgs: List<String>,
        diagnosticFlags: Map<String, String>,
        writeProfile: WriteProfile,
    ) {
        val offendingFlag = vmArgs.firstOrNull(::isFileWriterVmFlag)
        if (offendingFlag != null) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG,
                "File-writing JVM flag '$offendingFlag' is rejected under WriteProfile.$writeProfile without writable override",
            )
        }
        val heapDumpOnOom = diagnosticFlags["HeapDumpOnOutOfMemoryError"]?.trim()?.lowercase(Locale.ROOT) == "true"
        val heapDumpPath = diagnosticFlags["HeapDumpPath"]?.trim().orEmpty()
        val errorFile = diagnosticFlags["ErrorFile"]?.trim().orEmpty()
        val allocateHeapAt = diagnosticFlags["AllocateHeapAt"]?.trim().orEmpty()
        if (heapDumpOnOom || heapDumpPath.isNotEmpty() || errorFile.isNotEmpty() || allocateHeapAt.isNotEmpty()) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG,
                "HotSpotDiagnosticMXBean enables file-writing option(s) (HeapDumpOnOutOfMemoryError/HeapDumpPath/ErrorFile/AllocateHeapAt) under WriteProfile.$writeProfile",
            )
        }
    }

    private fun normalizePropertyKey(raw: String): String =
        raw
            .trim()
            .lowercase(Locale.ROOT)
            .replace('_', '.')
            .replace('-', '.')

    private fun findLoggingOverride(source: Map<String, String>): String? =
        source.entries
            .firstOrNull { (key, value) -> value.isNotBlank() && normalizePropertyKey(key) in loggingOverrideKeys }
            ?.key
}
