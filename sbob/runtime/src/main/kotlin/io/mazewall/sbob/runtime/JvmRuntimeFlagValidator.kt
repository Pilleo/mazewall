package io.mazewall.sbob.runtime

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.ProfilePolicy
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.WriteProfile
import java.io.StringReader
import java.nio.file.Path
import java.util.Locale
import java.util.Properties

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Inputs evaluated at Stage K0 (`premain` / early startup) against signed `sbob-jvm.yaml` invariants.
 */
public data class StartupFlagCheckInput(
    public val vmArgs: List<String>,
    public val systemProperties: Map<String, String> = emptyMap(),
    public val springPropertiesContent: String? = null,
    public val writableOverridePaths: Set<Path> = emptySet(),
    public val diagnosticFlags: Map<String, String> = emptyMap(),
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
            "LOGGING_FILE_NAME",
            "LOGGING_FILE_PATH",
        )

    private val externalLoaderProperties = setOf("loader.path", "loader.home", "loader.config.location")
    private val xlogNonFileOutputs = setOf("", "stdout", "stderr")
    private val xlogSafeBodies = setOf("", "help", "disable", "async", "async:drop", "async:stall")
    private val safeAotModes = setOf("-XX:AOTMode=off", "-Xshare:off")

    /** Validates Stage K0 startup JVM arguments, system properties, and archive `spring.properties`. */
    public fun validateStartup(
        profile: SbobJvmProfile,
        input: StartupFlagCheckInput,
    ) {
        if (profile.runtimeInvariants.forbidJvmAotAndAppCdsCache) {
            checkNoForbiddenCacheFlags(input.vmArgs)
        }
        if (profile.runtimeInvariants.forbidPropertiesLauncherExternalPath) {
            checkNoExternalLoaderProperties(input.systemProperties)
        }
        if (profile.runtimeInvariants.requireSpringAotEnabled && profile.runtimeKind == RuntimeKind.HOTSPOT_AOT) {
            checkSpringAotEnabled(input.systemProperties, input.springPropertiesContent)
        }
        val writeProfile = profile.processEffects.writeProfile
        if (writeProfile != WriteProfile.W2 && input.writableOverridePaths.isEmpty()) {
            checkNoFileWriterFlags(input.vmArgs, input.diagnosticFlags, writeProfile)
        }
    }

    /** Validates Stage K1 Spring environment properties, file-logging overrides, and profile policy. */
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
                    "Unexpected active Spring profile(s) $unexpected under ProfilePolicy.STRICT (compiled=$compiled)",
                )
            }
        }
        val blockFileLogging =
            profile.runtimeInvariants.forbidFileLoggingEnvOverride &&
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
    public fun isFileWriterVmFlag(arg: String): Boolean {
        val trimmed = arg.trim()
        val staticWriter =
            trimmed.startsWith("-XX:AllocateHeapAt=") ||
                trimmed.startsWith("-XX:ErrorFile=") ||
                trimmed == "-XX:+HeapDumpOnOutOfMemoryError" ||
                trimmed == "-XX:+HeapDumpBeforeFullGC" ||
                trimmed == "-XX:+HeapDumpAfterFullGC" ||
                trimmed.startsWith("-XX:HeapDumpPath=") ||
                trimmed == "-XX:+LogVMOutput" ||
                trimmed == "-XX:+LogCompilation" ||
                trimmed.startsWith("-XX:LogFile=") ||
                trimmed == "-XX:+PerfDataSaveToFile" ||
                trimmed == "-XX:+DumpPerfMapAtExit" ||
                trimmed.startsWith("-Xloggc:")
        return staticWriter ||
            isDiskFlightRecorderFlag(trimmed) ||
            isXlogFileTarget(trimmed)
    }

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
                    "External PropertiesLauncher override '$key=$value' is forbidden",
                )
            }
        }
    }

    private fun checkSpringAotEnabled(
        systemProperties: Map<String, String>,
        springPropertiesContent: String?,
    ) {
        val sysVal = systemProperties["spring.aot.enabled"]?.trim()?.lowercase()
        if (sysVal == "false") {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "System property 'spring.aot.enabled=false' disables required Spring AOT artifacts",
            )
        }
        val archiveVal = parseSpringAotProperty(springPropertiesContent)
        val effective = sysVal == "true" || (sysVal == null && archiveVal == "true")
        if (!effective) {
            throw SbobFailureException(
                ExitCode.ERR_MISSING_SPRING_AOT,
                "Spring AOT must be enabled via '-Dspring.aot.enabled=true' or archive BOOT-INF/classes/spring.properties",
            )
        }
    }

    private fun parseSpringAotProperty(content: String?): String? {
        if (content.isNullOrBlank()) {
            return null
        }
        val props = Properties()
        props.load(StringReader(content))
        return props.getProperty("spring.aot.enabled")?.trim()?.lowercase()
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

    private fun isDiskFlightRecorderFlag(arg: String): Boolean =
        when {
            arg.startsWith("-XX:StartFlightRecording") -> isStartFlightRecordingToDisk(arg)
            arg.startsWith("-XX:FlightRecorderOptions") ->
                extractJfrOptions(arg, "-XX:FlightRecorderOptions")
                    ?.any { (key, value) -> (key == "repository" || key == "dumppath") && value.isNotEmpty() }
                    ?: false
            else -> false
        }

    private fun isStartFlightRecordingToDisk(arg: String): Boolean {
        val options = extractJfrOptions(arg, "-XX:StartFlightRecording") ?: return true
        val lastDiskValue = options.lastOrNull { (key, _) -> key == "disk" }?.second
        val writesFile =
            options.any { (key, value) ->
                (key == "filename" && value.isNotEmpty()) || (key == "dumponexit" && value != "false")
            }
        return lastDiskValue != "false" || writesFile
    }

    private fun extractJfrOptions(
        arg: String,
        prefix: String,
    ): List<Pair<String, String>>? {
        val rest = arg.removePrefix(prefix)
        if (rest.isEmpty()) {
            return null
        }
        if (rest[0] != '=' && rest[0] != ':') {
            return null
        }
        return rest
            .substring(1)
            .split(',')
            .mapNotNull { token ->
                val eq = token.indexOf('=')
                if (eq <= 0) {
                    null
                } else {
                    val key = token.substring(0, eq).trim().lowercase(Locale.ROOT)
                    val value = token.substring(eq + 1).trim().lowercase(Locale.ROOT)
                    key to value
                }
            }
    }

    private fun isXlogFileTarget(arg: String): Boolean {
        val body = arg.removePrefix("-Xlog:")
        val firstColon = body.indexOf(':')
        return when {
            arg == "-Xlog" || !arg.startsWith("-Xlog:") -> false
            body in xlogSafeBodies -> false
            firstColon < 0 -> false
            else -> {
                val secondColon = body.indexOf(':', firstColon + 1)
                val rawOutput =
                    if (secondColon < 0) body.substring(firstColon + 1) else body.substring(firstColon + 1, secondColon)
                unquoteOutputToken(rawOutput) !in xlogNonFileOutputs
            }
        }
    }

    private fun unquoteOutputToken(raw: String): String {
        val strippedFilePrefix = raw.removePrefix("file=")
        return if (strippedFilePrefix.length >= 2 && strippedFilePrefix.startsWith('"') && strippedFilePrefix.endsWith('"')) {
            strippedFilePrefix.substring(1, strippedFilePrefix.length - 1)
        } else {
            strippedFilePrefix
        }
    }

    private fun findLoggingOverride(source: Map<String, String>): String? = loggingOverrideKeys.firstOrNull { key -> !source[key].isNullOrBlank() }
}
