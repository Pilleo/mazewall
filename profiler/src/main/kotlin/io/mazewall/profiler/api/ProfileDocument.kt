package io.mazewall.profiler.api

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

/**
 * Versioned, operator-portable profile evidence. It carries the observed SBoB and
 * the coverage measured for that observation; it is not a signed artifact.
 */
public class ProfileDocument private constructor(
    public val formatVersion: Int,
    public val behavior: BillOfBehavior,
    public val coverage: ProfilingCoverage,
) {
    public fun toJson(): String = serializer.encodeToString(JsonObject.serializer(), encoded())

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

    private fun encoded(): JsonObject =
        buildJsonObject {
            put("formatVersion", formatVersion)
            put("behavior", serializer.parseToJsonElement(behavior.encodeBehaviorJson()))
            put("coverage", coverage.encode())
        }

    public companion object {
        public const val CURRENT_FORMAT_VERSION: Int = 1

        @JvmStatic
        public fun from(result: ProfilingResult<*>): ProfileDocument = ProfileDocument(CURRENT_FORMAT_VERSION, result.behavior, result.coverage)

        @JvmStatic
        public fun fromJson(json: String): ProfileDocument {
            val root = serializer.parseToJsonElement(json).jsonObject
            val version = root.requiredInt("formatVersion")
            require(version == CURRENT_FORMAT_VERSION) { "Unsupported profile document format version: $version" }
            val coverage = root.required("coverage").jsonObject.decodeCoverage()
            val behavior = BillOfBehavior.decodeJson(root.required("behavior").toString(), requireKnownSyscalls = coverage.complete)
            return ProfileDocument(version, behavior, coverage.boundTo(behavior))
        }
    }
}

private val serializer = Json {
    prettyPrint = true
    ignoreUnknownKeys = false
}

private fun ProfilingCoverage.encode(): JsonObject =
    buildJsonObject {
        put("strategy", strategy.name)
        put("strategyReason", strategyReason)
        put("processWide", processWide)
        put("ioUring", ioUring.name)
        put("pathResolution", pathResolution.name)
        put("stacks", stacks.name)
        put("droppedEvents", droppedEvents)
        put("drainComplete", drainComplete)
        put(
            "environment",
            buildJsonObject {
                put("kernelRelease", environment.kernelRelease)
                put("ebpfLoad", environment.ebpfLoad.encode())
                environment.landlockAbi?.let { put("landlockAbi", it) }
                environment.ioUringDisabled?.let { put("ioUringDisabled", it) }
            },
        )
        put(
            "integrity",
            buildJsonObject {
                put("complete", complete)
                put("warnings", buildJsonArray { warnings.forEach { add(JsonPrimitive(it)) } })
            },
        )
        put(
            "pathFailures",
            buildJsonArray {
                pathFailures.forEach { failure ->
                    add(
                        buildJsonObject {
                            put("operandIndex", failure.operandIndex)
                            put("reason", encodePathFailureReason(failure.reason))
                            put("detail", failure.detail)
                            failure.cause?.let { cause ->
                                put(
                                    "cause",
                                    buildJsonObject {
                                        put("type", cause.type)
                                        cause.message?.let { put("message", it) }
                                    },
                                )
                            }
                        },
                    )
                }
            },
        )
    }

private fun EbpfLoad.encode(): JsonObject =
    buildJsonObject {
        when (this@encode) {
            EbpfLoad.Available -> put("kind", "AVAILABLE")
            EbpfLoad.UserNamespaceRoot -> put("kind", "USER_NAMESPACE_ROOT")
            is EbpfLoad.Denied -> {
                put("kind", "DENIED")
                put("reason", reason)
            }
        }
    }

private fun JsonObject.decodeCoverage(): ProfilingCoverage {
    val environment = required("environment").jsonObject
    val integrity = required("integrity").jsonObject
    val decoded =
        ProfilingCoverage(
            strategy = enumValueOf(requiredString("strategy")),
            strategyReason = requiredString("strategyReason"),
            processWide = requiredBoolean("processWide"),
            ioUring = enumValueOf(requiredString("ioUring")),
            pathResolution = enumValueOf(requiredString("pathResolution")),
            stacks = enumValueOf(requiredString("stacks")),
            droppedEvents = requiredInt("droppedEvents"),
            drainComplete = requiredBoolean("drainComplete"),
            environment = ProfileEnvironment(
                kernelRelease = environment.requiredString("kernelRelease"),
                ebpfLoad = environment.required("ebpfLoad").jsonObject.decodeEbpfLoad(),
                landlockAbi = environment["landlockAbi"]?.takeUnless { it is JsonNull }?.jsonPrimitive?.int,
                ioUringDisabled = environment["ioUringDisabled"]?.takeUnless { it is JsonNull }?.jsonPrimitive?.boolean,
            ),
            integrity = ProfileIntegrity(
                complete = integrity.requiredBoolean("complete"),
                warnings = integrity.required("warnings").jsonArray.map { it.jsonPrimitive.content },
            ),
        )
    return decoded.withPathFailures(required("pathFailures").jsonArray.map(JsonElement::decodePathFailure))
}

private fun JsonObject.decodeEbpfLoad(): EbpfLoad =
    when (requiredString("kind")) {
        "AVAILABLE" -> EbpfLoad.Available
        "USER_NAMESPACE_ROOT" -> EbpfLoad.UserNamespaceRoot
        "DENIED" -> EbpfLoad.Denied(requiredString("reason"))
        else -> throw IllegalArgumentException("Unknown eBPF load status")
    }

private fun JsonElement.decodePathFailure(): PathResolutionFailure {
    val raw = jsonObject
    val cause =
        raw["cause"]?.takeUnless { it is JsonNull }?.jsonObject?.let {
            PathResolutionCause(
                it.requiredString("type"),
                it["message"]?.takeUnless { msg -> msg is JsonNull }?.jsonPrimitive?.content,
            )
        }
    return PathResolutionFailure(
        operandIndex = raw.requiredInt("operandIndex"),
        reason =
            when (raw.requiredString("reason")) {
                "VmReadDenied" -> PathResolutionFailure.Reason.VmReadDenied
                "Missing" -> PathResolutionFailure.Reason.Missing
                "DirFdUnresolved" -> PathResolutionFailure.Reason.DirFdUnresolved
                "Truncated" -> PathResolutionFailure.Reason.Truncated
                else -> throw IllegalArgumentException("Unknown path failure reason")
            },
        detail = raw.requiredString("detail"),
        cause = cause,
    )
}

private fun encodePathFailureReason(reason: PathResolutionFailure.Reason): String =
    when (reason) {
        PathResolutionFailure.Reason.VmReadDenied -> "VmReadDenied"
        PathResolutionFailure.Reason.Missing -> "Missing"
        PathResolutionFailure.Reason.DirFdUnresolved -> "DirFdUnresolved"
        PathResolutionFailure.Reason.Truncated -> "Truncated"
    }

private fun JsonObject.required(name: String): JsonElement = requireNotNull(this[name]) { "Profile document is missing '$name'" }

private fun JsonObject.requiredString(name: String): String = required(name).jsonPrimitive.content

private fun JsonObject.requiredInt(name: String): Int = required(name).jsonPrimitive.int

private fun JsonObject.requiredBoolean(name: String): Boolean = required(name).jsonPrimitive.boolean
