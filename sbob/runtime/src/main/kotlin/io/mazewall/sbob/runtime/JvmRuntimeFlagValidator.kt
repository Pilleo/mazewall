package io.mazewall.sbob.runtime

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.WriteProfile
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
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
    private const val MAX_SPRING_JSON_DEPTH = 32
    private const val MAX_SPRING_JSON_LENGTH = 1024 * 1024
    private const val SPRING_APP_JSON_NORMALIZED_KEY = "springapplicationjson"
    private val normalizedLoggingOverrideKeys =
        setOf(
            "loggingfilename",
            "loggingfilepath",
            "loggerconfig",
            "loggingconfig",
            "logbackconfigurationfile",
            "log4j2configurationfile",
            "log4jconfigurationfile",
            "javautilloggingconfigfile",
        )

    private val externalLoaderProperties = setOf("loader.path", "loader.home", "loader.config.location")
    private val implicitJvmEnvOptionsKeys = setOf("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
    private val safeAotModes = setOf("-XX:AOTMode=off", "-Xshare:off")

    /** Returns true when [key] matches a known file-logging override after stripping `.`, `_`, and `-`. */
    @JvmStatic
    public fun isLoggingOverrideKey(key: String): Boolean = normalizePropertyKey(key) in normalizedLoggingOverrideKeys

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
            if (profile.runtimeInvariants.forbidFileLoggingOverride) {
                val vmSysProps = parseDashDProperties(input.vmArgs)
                checkNoLoggingOverrides(writeProfile, input.systemProperties, input.envVars, vmSysProps)
            }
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
            checkNoLoggingOverrides(profile.processEffects.writeProfile, properties, envVars)
        }
    }

    private fun checkNoLoggingOverrides(
        writeProfile: WriteProfile,
        vararg sources: Map<String, String>,
    ) {
        val offendingProp = sources.firstNotNullOfOrNull(::findLoggingOverride)
        if (offendingProp != null) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_JVM_FILE_WRITER_FLAG,
                "File logging override '$offendingProp' conflicts with WriteProfile.$writeProfile",
            )
        }
    }

    private fun parseDashDProperties(vmArgs: List<String>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (arg in vmArgs) {
            val trimmed = arg.trim()
            if (!trimmed.startsWith("-D")) continue
            val body = trimmed.removePrefix("-D")
            val eqIdx = body.indexOf('=')
            if (eqIdx > 0) {
                out[body.substring(0, eqIdx)] = body.substring(eqIdx + 1)
            }
        }
        return out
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

    private fun normalizePropertyKey(raw: String): String {
        val lowered = raw.trim().lowercase(Locale.ROOT)
        val out = StringBuilder(lowered.length)
        for (ch in lowered) {
            if (ch != '.' && ch != '_' && ch != '-') {
                out.append(ch)
            }
        }
        return out.toString()
    }

    private fun findLoggingOverride(source: Map<String, String>): String? {
        for ((key, value) in source) {
            if (value.isBlank()) continue
            val normalized = normalizePropertyKey(key)
            if (normalized in normalizedLoggingOverrideKeys) {
                return key
            }
            if (normalized == SPRING_APP_JSON_NORMALIZED_KEY) {
                findLoggingOverrideInJson(key, value)?.let { return it }
            }
        }
        return null
    }

    private fun findLoggingOverrideInJson(
        sourceKey: String,
        rawJson: String,
    ): String? {
        validateJsonDepthAndSize(sourceKey, rawJson)
        val parsed =
            try {
                Json.parseToJsonElement(rawJson)
            } catch (ex: SerializationException) {
                failConfig("Malformed $sourceKey JSON payload: ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                failConfig("Malformed $sourceKey JSON payload: ${ex.message.orEmpty()}", ex)
            }
        val root = parsed as? JsonObject ?: failConfig("$sourceKey payload must be a JSON object")
        return scanJsonForLoggingKey(root, prefix = "", sourceKey = sourceKey, depth = 0)
    }

    private fun validateJsonDepthAndSize(
        sourceKey: String,
        rawJson: String,
    ) {
        if (rawJson.length > MAX_SPRING_JSON_LENGTH) {
            failConfig("$sourceKey JSON payload exceeds maximum length of $MAX_SPRING_JSON_LENGTH characters")
        }
        var inString = false
        var escaped = false
        var depth = 0
        for (ch in rawJson) {
            if (inString) {
                when {
                    escaped -> escaped = false
                    ch == '\\' -> escaped = true
                    ch == '"' -> inString = false
                }
                continue
            }
            when (ch) {
                '"' -> inString = true
                '{', '[' -> {
                    depth++
                    if (depth > MAX_SPRING_JSON_DEPTH) {
                        failConfig("$sourceKey JSON nesting exceeds $MAX_SPRING_JSON_DEPTH")
                    }
                }
                '}', ']' -> depth = (depth - 1).coerceAtLeast(0)
            }
        }
    }

    private fun failConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)

    private fun scanJsonForLoggingKey(
        element: JsonElement,
        prefix: String,
        sourceKey: String,
        depth: Int,
    ): String? {
        if (depth > MAX_SPRING_JSON_DEPTH) {
            failConfig("$sourceKey JSON nesting exceeds $MAX_SPRING_JSON_DEPTH")
        }
        return when (element) {
            is JsonObject -> scanJsonObject(element, prefix, sourceKey, depth)
            is JsonArray ->
                element.firstNotNullOfOrNull { item ->
                    scanJsonForLoggingKey(item, prefix, sourceKey, depth + 1)
                }
            is JsonPrimitive -> null
        }
    }

    private fun scanJsonObject(
        obj: JsonObject,
        prefix: String,
        sourceKey: String,
        depth: Int,
    ): String? {
        for ((key, value) in obj) {
            val fullKey = if (prefix.isEmpty()) key else "$prefix.$key"
            if (isLoggingOverrideKey(fullKey) && isNonBlankJsonValue(value)) {
                return "$sourceKey:$fullKey"
            }
            scanJsonForLoggingKey(value, fullKey, sourceKey, depth + 1)?.let { return it }
        }
        return null
    }

    private fun isNonBlankJsonValue(value: JsonElement): Boolean =
        when (value) {
            is JsonNull -> false
            is JsonPrimitive -> value.content.isNotBlank()
            is JsonArray -> value.isNotEmpty()
            is JsonObject -> value.isNotEmpty()
        }
}
