package io.mazewall.profiler.api

import io.mazewall.profiler.internal.EbpfLoadDto
import io.mazewall.profiler.internal.PathResolutionCauseDto
import io.mazewall.profiler.internal.PathResolutionFailureDto
import io.mazewall.profiler.internal.ProfileDocumentDto
import io.mazewall.profiler.internal.ProfileEnvironmentDto
import io.mazewall.profiler.internal.ProfileIntegrityDto
import io.mazewall.profiler.internal.ProfilingCoverageDto
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Versioned, operator-portable profile evidence. It carries the observed SBoB and
 * the coverage measured for that observation; it is not a signed artifact.
 */
public class ProfileDocument private constructor(
    public val formatVersion: Int,
    public val behavior: BillOfBehavior,
    public val coverage: ProfilingCoverage,
) {
    public fun toJson(): String =
        serializer.encodeToString(
            ProfileDocumentDto(
                formatVersion = formatVersion,
                behavior = behavior.toDto(),
                coverage = coverage.toDto(),
            ),
        )

    /** Exports the observed behavior and measured coverage as an SBOB v0.4.0 `RuntimeProfile`. */
    @JvmOverloads
    public fun toRuntimeProfile(
        name: String,
        subject: String = io.mazewall.profiler.compiler.RuntimeProfileExporter.DEFAULT_SUBJECT,
    ): io.mazewall.sbob.schema.RuntimeProfileDocument = behavior.toRuntimeProfile(name, subject, coverage)

    /** Serializes the observed behavior and measured coverage as deterministic SBOB v0.4.0 YAML. */
    @JvmOverloads
    public fun toRuntimeProfileYaml(
        name: String,
        subject: String = io.mazewall.profiler.compiler.RuntimeProfileExporter.DEFAULT_SUBJECT,
    ): String = behavior.toRuntimeProfileYaml(name, subject, coverage)

    @io.mazewall.enforcer.api.MazewallExperimental
    @org.jetbrains.annotations.ApiStatus.Experimental
    @JvmOverloads
    public fun toProcessSandboxSpec(
        base: io.mazewall.enforcer.api.ProcessSandboxSpec,
        allowUnrestrictedNetworkFallback: Boolean = false,
    ): ProcessSandboxCompilation =
        io.mazewall.profiler.compiler.SubprocessSpecCompiler.compile(
            behavior = behavior,
            coverage = coverage,
            base = base,
            allowUnrestrictedNetworkFallback = allowUnrestrictedNetworkFallback,
        )

    /**
     * Exports an operator-reviewable `LiveCorridorPlan` v1 JSON artifact from this profile document
     * using offline JDK 25 `java.lang.classfile` verification over `jrt:/modules/java.base` and
     * operator-pinned JARs. Never grants authorization on its own: callers must review and pin the
     * returned document SHA-256 via `LiveCorridorPlan.loadReviewed(...)`.
     *
     * @throws IllegalArgumentException if no eligible corridor reaches [entry]
     */
    @io.mazewall.enforcer.api.MazewallExperimental
    @org.jetbrains.annotations.ApiStatus.Experimental
    @JvmOverloads
    public fun toLiveCorridorPlanJson(
        entry: io.mazewall.enforcer.api.execution.LiveCorridorFrame,
        pinnedJars: Map<String, java.nio.file.Path>,
        readRoot: java.nio.file.Path? = null,
        includeCanonicalPaths: Boolean = true,
    ): String {
        val specs =
            pinnedJars.entries
                .sortedBy { it.key }
                .map { (label, path) ->
                    io.mazewall.profiler.compiler.PinnedJarSpec(
                        label = label,
                        jarPath = path,
                        includeCanonicalPath = includeCanonicalPaths,
                    )
                }
        return when (
            val result =
                io.mazewall.profiler.compiler.LiveCorridorPlanExporter.export(
                    document = this,
                    options =
                        io.mazewall.profiler.compiler.LiveCorridorExportOptions(
                            entry = entry,
                            pinnedJars = specs,
                            readRoot = readRoot,
                        ),
                )
        ) {
            is io.mazewall.profiler.compiler.LiveCorridorExportResult.Success -> result.planJson
            is io.mazewall.profiler.compiler.LiveCorridorExportResult.NoEligibleCorridors ->
                throw IllegalArgumentException(
                    "No eligible LiveCorridorPlan corridors for ${entry.owner}#${entry.name}${entry.descriptor} " +
                        "(skipped=${result.review.skipped.size})",
                )
        }
    }

    public companion object {
        public const val CURRENT_FORMAT_VERSION: Int = 1

        @JvmStatic
        public fun from(result: ProfilingResult<*>): ProfileDocument = ProfileDocument(CURRENT_FORMAT_VERSION, result.behavior, result.coverage)

        @JvmStatic
        public fun fromJson(json: String): ProfileDocument {
            val dto = serializer.decodeFromString<ProfileDocumentDto>(json)
            require(dto.formatVersion == CURRENT_FORMAT_VERSION) { "Unsupported profile document format version: ${dto.formatVersion}" }
            val coverage = dto.coverage.toDomain()
            val behavior = BillOfBehavior.fromDto(dto.behavior, requireKnownSyscalls = coverage.complete)
            return ProfileDocument(dto.formatVersion, behavior, coverage.boundTo(behavior))
        }
    }
}

@OptIn(ExperimentalSerializationApi::class)
private val serializer = Json {
    prettyPrint = true
    encodeDefaults = true
    explicitNulls = false
    ignoreUnknownKeys = false
}

private fun ProfilingCoverage.toDto(): ProfilingCoverageDto =
    ProfilingCoverageDto(
        strategy = collectorKind.name,
        strategyReason = strategyReason,
        processWide = processWide,
        ioUring = ioUring.name,
        pathResolution = pathResolution.name,
        stacks = stacks.name,
        droppedEvents = droppedEvents,
        drainComplete = drainComplete,
        environment =
            ProfileEnvironmentDto(
                kernelRelease = environment.kernelRelease,
                ebpfLoad = environment.ebpfLoad.toDto(),
                landlockAbi = environment.landlockAbi,
                ioUringDisabled = environment.ioUringDisabled,
            ),
        integrity =
            ProfileIntegrityDto(
                complete = complete,
                warnings = warnings,
            ),
        pathFailures =
            pathFailures.map { failure ->
                PathResolutionFailureDto(
                    operandIndex = failure.operandIndex,
                    reason = encodePathFailureReason(failure.reason),
                    detail = failure.detail,
                    cause = failure.cause?.let { PathResolutionCauseDto(it.type, it.message) },
                )
            },
    )

private fun EbpfLoad.toDto(): EbpfLoadDto =
    when (this) {
        EbpfLoad.Available -> EbpfLoadDto(kind = "AVAILABLE")
        EbpfLoad.UserNamespaceRoot -> EbpfLoadDto(kind = "USER_NAMESPACE_ROOT")
        is EbpfLoad.Denied -> EbpfLoadDto(kind = "DENIED", reason = reason)
    }

private fun ProfilingCoverageDto.toDomain(): ProfilingCoverage {
    val collectorKind = enumValueOf<ProfileCollectorKind>(strategy)
    return ProfilingCoverage(
        selection = CollectorSelection(collectorKind.toStrategyOrNull(), collectorKind),
        strategyReason = strategyReason,
        processWide = processWide,
        ioUring = enumValueOf(ioUring),
        pathResolution = enumValueOf(pathResolution),
        stacks = enumValueOf(stacks),
        droppedEvents = droppedEvents,
        drainComplete = drainComplete,
        environment =
            ProfileEnvironment(
                kernelRelease = environment.kernelRelease,
                ebpfLoad = environment.ebpfLoad.toDomain(),
                landlockAbi = environment.landlockAbi,
                ioUringDisabled = environment.ioUringDisabled,
            ),
        integrity =
            ProfileIntegrity(
                complete = integrity.complete,
                warnings = integrity.warnings,
                pathFailures = pathFailures.map(PathResolutionFailureDto::toDomain),
            ),
    )
}

private fun EbpfLoadDto.toDomain(): EbpfLoad =
    when (kind) {
        "AVAILABLE" -> EbpfLoad.Available
        "USER_NAMESPACE_ROOT" -> EbpfLoad.UserNamespaceRoot
        "DENIED" -> EbpfLoad.Denied(requireNotNull(reason) { "eBPF load status 'DENIED' is missing 'reason'" })
        else -> throw IllegalArgumentException("Unknown eBPF load status")
    }

private fun PathResolutionFailureDto.toDomain(): PathResolutionFailure =
    PathResolutionFailure(
        operandIndex = operandIndex,
        reason =
            when (reason) {
                "VmReadDenied" -> PathResolutionFailure.Reason.VmReadDenied
                "Missing" -> PathResolutionFailure.Reason.Missing
                "DirFdUnresolved" -> PathResolutionFailure.Reason.DirFdUnresolved
                "Truncated" -> PathResolutionFailure.Reason.Truncated
                else -> throw IllegalArgumentException("Unknown path failure reason")
            },
        detail = detail,
        cause = cause?.let { PathResolutionCause(it.type, it.message) },
    )

private fun encodePathFailureReason(reason: PathResolutionFailure.Reason): String =
    when (reason) {
        PathResolutionFailure.Reason.VmReadDenied -> "VmReadDenied"
        PathResolutionFailure.Reason.Missing -> "Missing"
        PathResolutionFailure.Reason.DirFdUnresolved -> "DirFdUnresolved"
        PathResolutionFailure.Reason.Truncated -> "Truncated"
    }
