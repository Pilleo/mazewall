package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.MarkdownSanitizer
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Configuration source queried by JVM bytecode. */
public enum class ConfigSourceKind {
    ENV_VAR,
    SYSTEM_PROPERTY,
}

/** Static resolution precision of an environment-variable or system-property lookup. */
public enum class ConfigResolutionKind {
    LITERAL,
    UNRESOLVED_KEY,
    FULL_MAP_DUMP,
}

/** Static record of an environment-variable or system-property lookup reachable from the subject. */
public data class DiscoveredConfigAccess(
    public val source: ConfigSourceKind,
    public val resolution: ConfigResolutionKind,
    public val key: String?,
    public val tier: SinkSiteTier,
    public val callerMethods: List<String>,
)

/** Summary of a single I/O effect domain with statically inferred literal targets and sample callers. */
public data class DiscoveredIoChannel(
    public val effect: JvmEffect,
    public val literalTargets: List<String>,
    public val unresolvedCallsiteCount: Int,
    public val sampleCallers: List<String>,
)

/** Java runtime requirements inferred from reachable classfiles and native/FFM usage. */
public data class SbobRuntimeSummary(
    public val minClassfileMajor: Int?,
    public val maxClassfileMajor: Int?,
    public val requiresPreviewFeatures: Boolean,
    public val requiresNativeAccess: Boolean,
    public val appJdkModules: List<String>,
    public val jlinkModules: List<String>,
)

/** Unified developer-facing I/O, configuration, and Java runtime surface ("App X-Ray"). */
public data class SbobIoSurface(
    public val inboundEndpoints: List<String> = emptyList(),
    public val environmentReads: List<DiscoveredConfigAccess> = emptyList(),
    public val systemPropertyReads: List<DiscoveredConfigAccess> = emptyList(),
    public val inputChannels: List<DiscoveredIoChannel> = emptyList(),
    public val outputChannels: List<DiscoveredIoChannel> = emptyList(),
    public val bundledNativeLibraries: List<String> = emptyList(),
    public val runtimeSummary: SbobRuntimeSummary? = null,
) {
    /** Renders this surface as deterministic human-readable text lines appended to [sb]. */
    public fun appendText(sb: StringBuilder) {
        sb.appendLine("Static I/O & Runtime Surface (App X-Ray)")
        runtimeSummary?.let { appendRuntimeSummary(sb, it) }
        appendSimpleList(sb, "  inboundEndpoints", inboundEndpoints)
        appendConfigReads(sb, "  environmentReads", environmentReads)
        appendConfigReads(sb, "  systemPropertyReads", systemPropertyReads)
        appendChannels(sb, "  inputChannels", inputChannels)
        appendChannels(sb, "  outputChannels", outputChannels)
        appendSimpleList(sb, "  bundledNativeLibraries", bundledNativeLibraries)
        sb.appendLine()
    }

    /** Serializes this surface as a deterministic JSON object without reflection. */
    public fun toJsonObject(): JsonObject =
        buildJsonObject {
            put("inboundEndpoints", stringArray(inboundEndpoints))
            put("environmentReads", configReadsArray(environmentReads))
            put("systemPropertyReads", configReadsArray(systemPropertyReads))
            put("inputChannels", channelsArray(inputChannels))
            put("outputChannels", channelsArray(outputChannels))
            put("bundledNativeLibraries", stringArray(bundledNativeLibraries))
            runtimeSummary?.let { put("runtimeSummary", runtimeSummaryJson(it)) }
        }

    private fun term(value: String): String = MarkdownSanitizer.sanitizeTerminal(value)

    private fun appendRuntimeSummary(
        sb: StringBuilder,
        rt: SbobRuntimeSummary,
    ) {
        val majorRange =
            if (rt.minClassfileMajor != null && rt.maxClassfileMajor != null) {
                "${rt.minClassfileMajor}..${rt.maxClassfileMajor}"
            } else {
                "unknown"
            }
        sb.appendLine(
            "  runtime: classfileMajor=$majorRange preview=${rt.requiresPreviewFeatures} " +
                "nativeAccess=${rt.requiresNativeAccess}",
        )
        appendSimpleList(sb, "  appJdkModules", rt.appJdkModules)
        appendSimpleList(sb, "  jlinkModules", rt.jlinkModules)
    }

    private fun appendSimpleList(
        sb: StringBuilder,
        label: String,
        values: List<String>,
    ) {
        val rendered = if (values.isEmpty()) "(none)" else values.joinToString(", ") { term(it) }
        sb.appendLine("$label: $rendered")
    }

    private fun appendConfigReads(
        sb: StringBuilder,
        label: String,
        reads: List<DiscoveredConfigAccess>,
    ) {
        if (reads.isEmpty()) {
            sb.appendLine("$label: (none)")
            return
        }
        sb.appendLine("$label:")
        for (read in reads) {
            val keyPart = read.key?.let(::term) ?: read.resolution.name
            val callers = read.callerMethods.joinToString(", ") { term(it) }
            sb.appendLine("    - $keyPart [${read.resolution.name}, ${read.tier.name}] callers=$callers")
        }
    }

    private fun appendChannels(
        sb: StringBuilder,
        label: String,
        channels: List<DiscoveredIoChannel>,
    ) {
        if (channels.isEmpty()) {
            sb.appendLine("$label: (none)")
            return
        }
        sb.appendLine("$label:")
        for (channel in channels) {
            val targets = if (channel.literalTargets.isEmpty()) "(dynamic)" else channel.literalTargets.joinToString(", ") { term(it) }
            val callers = channel.sampleCallers.joinToString(", ") { term(it) }
            sb.appendLine(
                "    - ${channel.effect.name}: targets=$targets unresolved=${channel.unresolvedCallsiteCount} " +
                    "callers=$callers",
            )
        }
    }

    private fun configReadsArray(reads: List<DiscoveredConfigAccess>): JsonArray =
        buildJsonArray {
            for (read in reads) {
                add(
                    buildJsonObject {
                        put("source", read.source.name)
                        put("resolution", read.resolution.name)
                        read.key?.let { put("key", it) }
                        put("tier", read.tier.name)
                        put("callerMethods", stringArray(read.callerMethods))
                    },
                )
            }
        }

    private fun channelsArray(channels: List<DiscoveredIoChannel>): JsonArray =
        buildJsonArray {
            for (channel in channels) {
                add(
                    buildJsonObject {
                        put("effect", channel.effect.name)
                        put("literalTargets", stringArray(channel.literalTargets))
                        put("unresolvedCallsiteCount", channel.unresolvedCallsiteCount)
                        put("sampleCallers", stringArray(channel.sampleCallers))
                    },
                )
            }
        }

    private fun runtimeSummaryJson(rt: SbobRuntimeSummary): JsonObject =
        buildJsonObject {
            rt.minClassfileMajor?.let { put("minClassfileMajor", it) }
            rt.maxClassfileMajor?.let { put("maxClassfileMajor", it) }
            put("requiresPreviewFeatures", rt.requiresPreviewFeatures)
            put("requiresNativeAccess", rt.requiresNativeAccess)
            put("appJdkModules", stringArray(rt.appJdkModules))
            put("jlinkModules", stringArray(rt.jlinkModules))
        }

    private fun stringArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }
}
