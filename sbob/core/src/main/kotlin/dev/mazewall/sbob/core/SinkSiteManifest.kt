package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.MarkdownSanitizer
import dev.mazewall.sbob.core.internal.XrayReportRenderer
import dev.mazewall.sbob.schema.JvmEffect
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

/**
 * Tier classifying ownership of a statically reachable sink site in [SinkSiteManifest].
 *
 * The primary completeness denominator covers [APPLICATION] and [LIBRARY_BOUNDARY] only;
 * [LIBRARY_INTERNAL] sites are aggregated per JAR so library plumbing does not swamp coverage ratios.
 */
public enum class SinkSiteTier {
    APPLICATION,
    LIBRARY_BOUNDARY,
    LIBRARY_INTERNAL,
}

/** Category of static attribution root used by [SinkSiteManifest] (separate from enforced `TriggerType`). */
public enum class AttributionRootKind {
    SBOB_SCOPE,
    AI_TOOL,
    WEB_ENDPOINT,
    MESSAGE_LISTENER,
    SCHEDULED_TASK,
    STARTUP_ENTRYPOINT,
    PHASE_B_AMBIENT,
}

/** Reachability phase assigned to a [SinkSite]. */
public enum class SinkReachabilityWindow {
    PHASE_A_STARTUP_ONLY,
    PHASE_B_AMBIENT,
    PHASE_B_SCOPED,
}

/** Mechanism that introduced a [SinkSite] during static analysis. */
public enum class SinkOriginKind {
    JDK_CATALOG,
    JDK_METHOD_HANDLE,
    JNI_BUILTIN,
    JNI_WAIVER,
    FFI_DOWNCALL,
    LOGGING_CONFIG,
}

/** Statically inferred constant target argument at a [SinkSite], or [Unresolved] when dynamic/ambiguous. */
public sealed interface StaticHoleArgument {
    /** Compile-time constant path, `host:port`, `:port`, or command literal inferred at the callsite. */
    public data class StaticLiteral(
        public val value: String,
    ) : StaticHoleArgument

    /** Dynamic, multi-branch, or non-constant target requiring runtime binding. */
    public data object Unresolved : StaticHoleArgument
}

/**
 * Single statically reachable OS-facing sink site or app-to-library boundary edge.
 *
 * Experimental build/explain artifact; never consumed by runtime enforcement.
 */
public data class SinkSite(
    public val id: String,
    public val tier: SinkSiteTier,
    public val callerMethod: String,
    public val sinkCallee: String,
    public val bytecodeIndex: Int,
    public val lineNumber: Int? = null,
    public val occurrenceOrdinal: Int = 0,
    public val originKind: SinkOriginKind,
    public val originLabel: String,
    public val matchedSummaryId: String? = null,
    public val phase: SinkReachabilityWindow,
    public val effects: List<JvmEffect>,
    public val reachableFromRoots: List<String> = emptyList(),
    public val witnessChain: List<String> = emptyList(),
    public val argumentHint: StaticHoleArgument = StaticHoleArgument.Unresolved,
    public val sourceFile: String? = null,
) {
    /** Binary-compatible 15-argument constructor omitting [sourceFile]. */
    public constructor(
        id: String,
        tier: SinkSiteTier,
        callerMethod: String,
        sinkCallee: String,
        bytecodeIndex: Int,
        lineNumber: Int?,
        occurrenceOrdinal: Int,
        originKind: SinkOriginKind,
        originLabel: String,
        matchedSummaryId: String?,
        phase: SinkReachabilityWindow,
        effects: List<JvmEffect>,
        reachableFromRoots: List<String>,
        witnessChain: List<String>,
        argumentHint: StaticHoleArgument,
    ) : this(
        id = id,
        tier = tier,
        callerMethod = callerMethod,
        sinkCallee = sinkCallee,
        bytecodeIndex = bytecodeIndex,
        lineNumber = lineNumber,
        occurrenceOrdinal = occurrenceOrdinal,
        originKind = originKind,
        originLabel = originLabel,
        matchedSummaryId = matchedSummaryId,
        phase = phase,
        effects = effects,
        reachableFromRoots = reachableFromRoots,
        witnessChain = witnessChain,
        argumentHint = argumentHint,
        sourceFile = null,
    )
}

/** Attribution root (enforced scope or `@Scheduled` task) with O(V) spanning-tree witness chains. */
public data class AttributionRoot(
    public val id: String,
    public val method: String,
    public val kind: AttributionRootKind,
    public val reachableSinkSiteIds: List<String>,
    public val witnessesBySinkSiteId: Map<String, List<String>> = emptyMap(),
)

/** Rollup of Tier 3 [SinkSiteTier.LIBRARY_INTERNAL] sites grouped by JAR and ADR-006 summary ID. */
public data class LibraryInternalSummary(
    public val jarName: String,
    public val matchedSummaryId: String?,
    public val siteCount: Int,
    public val effects: List<JvmEffect>,
    public val siteIds: List<String>,
)

/** Sink site suppressed by an ADR-006 library capability summary (diagnostic / explain only). */
public data class CappedSinkSite(
    public val callerMethod: String,
    public val sinkCallee: String,
    public val bytecodeIndex: Int,
    public val librarySummaryId: String,
    public val suppressedEffects: List<JvmEffect>,
)

/**
 * Three-tier static sink-site inventory emitted alongside `sbob explain` for offline reconciliation.
 *
 * Experimental build-time artifact: it is never embedded inside `META-INF/sbob/sbob-jvm.yaml` and
 * carries no runtime enforcement authority.
 */
public data class SinkSiteManifest(
    public val schemaVersion: String = SCHEMA_VERSION,
    public val jarName: String,
    public val profileName: String,
    public val canonicalContentSha256: String,
    public val sinkSites: List<SinkSite>,
    public val attributionRoots: List<AttributionRoot>,
    public val libraryInternalSummaries: List<LibraryInternalSummary> = emptyList(),
    public val cappedSites: List<CappedSinkSite> = emptyList(),
) {
    /** Primary completeness denominator: Tier 1 ([SinkSiteTier.APPLICATION]) + Tier 2 ([SinkSiteTier.LIBRARY_BOUNDARY]). */
    public val primaryDenominatorSites: List<SinkSite>
        get() = sinkSites.filter { it.tier == SinkSiteTier.APPLICATION || it.tier == SinkSiteTier.LIBRARY_BOUNDARY }

    /** Renders a human-readable three-tier sink-site inventory report. */
    public fun toText(): String =
        buildString {
            appendLine("SBoB Sink-Site Manifest (v$schemaVersion)")
            appendLine("  jarName: ${term(jarName)}")
            appendLine("  profileName: ${term(profileName)}")
            appendLine("  canonicalContentSha256: $canonicalContentSha256")
            val appSites = sinkSites.filter { it.tier == SinkSiteTier.APPLICATION }
            val boundarySites = sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_BOUNDARY }
            val libSites = sinkSites.filter { it.tier == SinkSiteTier.LIBRARY_INTERNAL }
            appendLine(
                "  tiers: primary=${appSites.size + boundarySites.size} " +
                    "(app=${appSites.size}, libraryBoundary=${boundarySites.size}), " +
                    "libraryInternal=${libSites.size}, capped=${cappedSites.size}",
            )
            appendLine()
            appendTierSites(this, "Tier 1: Application Sink Sites", appSites)
            appendTierSites(this, "Tier 2: Library Boundary Edges", boundarySites)
            appendLibrarySummaries(this)
            appendAttributionRoots(this)
            appendCappedSites(this)
        }

    /** Renders deterministic pretty-printed JSON without reflection. */
    public fun toJson(): String {
        val root =
            buildJsonObject {
                put("schemaVersion", schemaVersion)
                put("jarName", jarName)
                put("profileName", profileName)
                put("canonicalContentSha256", canonicalContentSha256)
                put("sinkSites", buildJsonArray { sinkSites.forEach { add(encodeSite(it)) } })
                put("attributionRoots", buildJsonArray { attributionRoots.forEach { add(encodeRoot(it)) } })
                put("libraryInternalSummaries", buildJsonArray { libraryInternalSummaries.forEach { add(encodeLibSummary(it)) } })
                put("cappedSites", buildJsonArray { cappedSites.forEach { add(encodeCapped(it)) } })
            }
        return PRETTY_JSON.encodeToString(JsonObject.serializer(), root)
    }

    private fun term(value: String): String = MarkdownSanitizer.sanitizeTerminal(value)

    private fun appendTierSites(
        sb: StringBuilder,
        title: String,
        sites: List<SinkSite>,
    ) {
        sb.appendLine(title)
        if (sites.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (site in sites) {
                val baseLoc = site.lineNumber?.let { "bci=${site.bytecodeIndex}, line=$it" } ?: "bci=${site.bytecodeIndex}"
                val loc = site.sourceFile?.let { "$baseLoc, source=${term(it)}" } ?: baseLoc
                val lit = (site.argumentHint as? StaticHoleArgument.StaticLiteral)?.let { " literal=${term(it.value)}" }.orEmpty()
                sb.appendLine("  - [${term(site.id)}] ${site.phase.name} ($loc)$lit ${site.effects.joinToString(",") { it.name }}")
                sb.appendLine("    ${term(site.callerMethod)} -> ${term(site.sinkCallee)}")
                if (site.reachableFromRoots.isNotEmpty()) {
                    sb.appendLine("    roots: ${site.reachableFromRoots.joinToString(", ") { term(it) }}")
                }
            }
        }
        sb.appendLine()
    }

    private fun appendLibrarySummaries(sb: StringBuilder) {
        sb.appendLine("Tier 3: Library-Internal Sites (Aggregated, Excluded From Denominator)")
        if (libraryInternalSummaries.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (summary in libraryInternalSummaries) {
                val sumLabel = summary.matchedSummaryId?.let { " summary=${term(it)}" }.orEmpty()
                sb.appendLine(
                    "  - ${term(summary.jarName)}$sumLabel sites=${summary.siteCount} " +
                        "effects=${summary.effects.joinToString(",") { it.name }}",
                )
            }
        }
        sb.appendLine()
    }

    private fun appendAttributionRoots(sb: StringBuilder) {
        sb.appendLine("Attribution Roots")
        if (attributionRoots.isEmpty()) {
            sb.appendLine("  (none)")
        } else {
            for (root in attributionRoots) {
                sb.appendLine("  - ${root.kind.name} ${term(root.id)} (${term(root.method)}) sites=${root.reachableSinkSiteIds.size}")
            }
        }
        sb.appendLine()
    }

    private fun appendCappedSites(sb: StringBuilder) {
        sb.appendLine("ADR-006 Capped Sink Sites (Diagnostic Only)")
        if (cappedSites.isEmpty()) {
            sb.appendLine("  (none)")
            return
        }
        for (capped in cappedSites) {
            sb.appendLine(
                "  - ${term(capped.callerMethod)} -> ${term(capped.sinkCallee)} (bci=${capped.bytecodeIndex}, " +
                    "summary=${term(capped.librarySummaryId)}, suppressed=${capped.suppressedEffects.joinToString(",") { it.name }})",
            )
        }
    }

    public companion object {
        public const val SCHEMA_VERSION: String = "0.1.0"

        private val PRETTY_JSON: Json = Json { prettyPrint = true }

        /** Parses a [SinkSiteManifest] previously produced by [toJson]. */
        public fun fromJson(json: String): SinkSiteManifest {
            val root =
                PRETTY_JSON.parseToJsonElement(json) as? JsonObject
                    ?: throw IllegalArgumentException("Expected JSON object for SinkSiteManifest")
            val schemaVersion = root.reqString("schemaVersion")
            require(schemaVersion == SCHEMA_VERSION) {
                "Unsupported SinkSiteManifest schemaVersion '$schemaVersion'; expected '$SCHEMA_VERSION'"
            }
            val sites = root.optArray("sinkSites")?.map { decodeSite(it.reqObj("sinkSites")) }.orEmpty()
            val seenSiteIds = HashSet<String>(sites.size)
            for (site in sites) {
                require(seenSiteIds.add(site.id)) { "Duplicate SinkSite id '${site.id}' in SinkSiteManifest JSON" }
            }
            val roots = root.optArray("attributionRoots")?.map { decodeRoot(it.reqObj("attributionRoots")) }.orEmpty()
            val seenRootIds = HashSet<String>(roots.size)
            for (attributionRoot in roots) {
                require(seenRootIds.add(attributionRoot.id)) {
                    "Duplicate AttributionRoot id '${attributionRoot.id}' in SinkSiteManifest JSON"
                }
            }
            return SinkSiteManifest(
                schemaVersion = schemaVersion,
                jarName = root.reqString("jarName"),
                profileName = root.reqString("profileName"),
                canonicalContentSha256 = root.reqString("canonicalContentSha256"),
                sinkSites = sites,
                attributionRoots = roots,
                libraryInternalSummaries =
                    root.optArray("libraryInternalSummaries")?.map { decodeLibSummary(it.reqObj("libraryInternalSummaries")) }.orEmpty(),
                cappedSites = root.optArray("cappedSites")?.map { decodeCapped(it.reqObj("cappedSites")) }.orEmpty(),
            )
        }

        private fun encodeSite(site: SinkSite): JsonObject =
            buildJsonObject {
                put("id", site.id)
                put("tier", site.tier.name)
                put("callerMethod", site.callerMethod)
                put("sinkCallee", site.sinkCallee)
                put("bytecodeIndex", site.bytecodeIndex)
                site.lineNumber?.let { put("lineNumber", it) }
                site.sourceFile?.let { put("sourceFile", it) }
                put("occurrenceOrdinal", site.occurrenceOrdinal)
                put("originKind", site.originKind.name)
                put("originLabel", site.originLabel)
                site.matchedSummaryId?.let { put("matchedSummaryId", it) }
                put("phase", site.phase.name)
                put("effects", buildJsonArray { site.effects.forEach { add(JsonPrimitive(it.name)) } })
                put("reachableFromRoots", strArray(site.reachableFromRoots))
                put("witnessChain", strArray(site.witnessChain))
                val hint = site.argumentHint
                if (hint is StaticHoleArgument.StaticLiteral) {
                    put(
                        "argumentHint",
                        buildJsonObject {
                            put("kind", "STATIC_LITERAL")
                            put("value", hint.value)
                        },
                    )
                }
            }

        private fun decodeSite(obj: JsonObject): SinkSite =
            SinkSite(
                id = obj.reqString("id"),
                tier = SinkSiteTier.valueOf(obj.reqString("tier")),
                callerMethod = obj.reqString("callerMethod"),
                sinkCallee = obj.reqString("sinkCallee"),
                bytecodeIndex = obj.reqInt("bytecodeIndex"),
                lineNumber = obj.optInt("lineNumber"),
                occurrenceOrdinal = obj.optInt("occurrenceOrdinal") ?: 0,
                originKind = SinkOriginKind.valueOf(obj.reqString("originKind")),
                originLabel = obj.reqString("originLabel"),
                matchedSummaryId = obj.optString("matchedSummaryId"),
                phase = SinkReachabilityWindow.valueOf(obj.reqString("phase")),
                effects = obj.effectsList("effects"),
                reachableFromRoots = obj.strList("reachableFromRoots"),
                witnessChain = obj.strList("witnessChain"),
                argumentHint = decodeArgumentHint(obj.optObject("argumentHint")),
                sourceFile =
                    obj.optString("sourceFile")?.also { raw ->
                        require(XrayReportRenderer.isSafeSourceFileName(raw)) {
                            "Invalid sourceFile '$raw' in SinkSiteManifest JSON"
                        }
                    },
            )

        private fun decodeArgumentHint(obj: JsonObject?): StaticHoleArgument =
            if (obj != null && obj.reqString("kind") == "STATIC_LITERAL") {
                StaticHoleArgument.StaticLiteral(obj.reqString("value"))
            } else {
                StaticHoleArgument.Unresolved
            }

        private fun encodeRoot(root: AttributionRoot): JsonObject =
            buildJsonObject {
                put("id", root.id)
                put("method", root.method)
                put("kind", root.kind.name)
                put("reachableSinkSiteIds", strArray(root.reachableSinkSiteIds))
                put(
                    "witnessesBySinkSiteId",
                    buildJsonObject {
                        root.witnessesBySinkSiteId.entries
                            .sortedBy { it.key }
                            .forEach { (k, v) -> put(k, strArray(v)) }
                    },
                )
            }

        private fun decodeRoot(obj: JsonObject): AttributionRoot {
            val witnesses =
                obj
                    .optObject("witnessesBySinkSiteId")
                    ?.entries
                    ?.associate { (k, v) ->
                        val arr =
                            v as? JsonArray
                                ?: throw IllegalArgumentException(
                                    "Expected JSON array for witnessesBySinkSiteId['$k'] in SinkSiteManifest JSON",
                                )
                        k to arr.map { elem -> elem.reqStringScalar("witnessesBySinkSiteId['$k']") }
                    }.orEmpty()
            return AttributionRoot(
                id = obj.reqString("id"),
                method = obj.reqString("method"),
                kind = AttributionRootKind.valueOf(obj.reqString("kind")),
                reachableSinkSiteIds = obj.strList("reachableSinkSiteIds"),
                witnessesBySinkSiteId = witnesses,
            )
        }

        private fun encodeLibSummary(summary: LibraryInternalSummary): JsonObject =
            buildJsonObject {
                put("jarName", summary.jarName)
                summary.matchedSummaryId?.let { put("matchedSummaryId", it) }
                put("siteCount", summary.siteCount)
                put("effects", buildJsonArray { summary.effects.forEach { add(JsonPrimitive(it.name)) } })
                put("siteIds", strArray(summary.siteIds))
            }

        private fun decodeLibSummary(obj: JsonObject): LibraryInternalSummary =
            LibraryInternalSummary(
                jarName = obj.reqString("jarName"),
                matchedSummaryId = obj.optString("matchedSummaryId"),
                siteCount = obj.reqInt("siteCount"),
                effects = obj.effectsList("effects"),
                siteIds = obj.strList("siteIds"),
            )

        private fun encodeCapped(capped: CappedSinkSite): JsonObject =
            buildJsonObject {
                put("callerMethod", capped.callerMethod)
                put("sinkCallee", capped.sinkCallee)
                put("bytecodeIndex", capped.bytecodeIndex)
                put("librarySummaryId", capped.librarySummaryId)
                put("suppressedEffects", buildJsonArray { capped.suppressedEffects.forEach { add(JsonPrimitive(it.name)) } })
            }

        private fun decodeCapped(obj: JsonObject): CappedSinkSite =
            CappedSinkSite(
                callerMethod = obj.reqString("callerMethod"),
                sinkCallee = obj.reqString("sinkCallee"),
                bytecodeIndex = obj.reqInt("bytecodeIndex"),
                librarySummaryId = obj.reqString("librarySummaryId"),
                suppressedEffects = obj.effectsList("suppressedEffects"),
            )

        private fun strArray(values: List<String>): JsonArray = buildJsonArray { values.forEach { add(JsonPrimitive(it)) } }

        private fun kotlinx.serialization.json.JsonElement.reqObj(key: String): JsonObject =
            this as? JsonObject ?: throw IllegalArgumentException("Expected JSON object element in '$key' of SinkSiteManifest JSON")

        private fun kotlinx.serialization.json.JsonElement.reqStringScalar(key: String): String {
            val primitive =
                this as? JsonPrimitive
                    ?: throw IllegalArgumentException("Expected string element in '$key' of SinkSiteManifest JSON")
            require(primitive.isString) { "Expected string element in '$key' of SinkSiteManifest JSON" }
            return requireNotNull(primitive.contentOrNull) { "Expected string element in '$key' of SinkSiteManifest JSON" }
        }

        private fun JsonObject.reqString(key: String): String {
            val raw = this[key] ?: throw IllegalArgumentException("Missing '$key' in SinkSiteManifest JSON")
            return raw.reqStringScalar(key)
        }

        private fun JsonObject.optString(key: String): String? {
            val raw = this[key] ?: return null
            return if (raw is kotlinx.serialization.json.JsonNull) null else raw.reqStringScalar(key)
        }

        private fun JsonObject.reqInt(key: String): Int {
            val primitive =
                this[key] as? JsonPrimitive
                    ?: throw IllegalArgumentException("Missing integer '$key' in SinkSiteManifest JSON")
            require(!primitive.isString) { "Missing integer '$key' in SinkSiteManifest JSON" }
            return requireNotNull(primitive.intOrNull) { "Missing integer '$key' in SinkSiteManifest JSON" }
        }

        private fun JsonObject.optInt(key: String): Int? {
            val raw = this[key] ?: return null
            return if (raw is kotlinx.serialization.json.JsonNull) {
                null
            } else {
                val primitive = raw as? JsonPrimitive ?: throw IllegalArgumentException("Expected integer '$key' in SinkSiteManifest JSON")
                require(!primitive.isString) { "Expected integer '$key' in SinkSiteManifest JSON" }
                requireNotNull(primitive.intOrNull) { "Expected integer '$key' in SinkSiteManifest JSON" }
            }
        }

        private fun JsonObject.optArray(key: String): JsonArray? {
            val raw = this[key] ?: return null
            return if (raw is kotlinx.serialization.json.JsonNull) {
                null
            } else {
                raw as? JsonArray ?: throw IllegalArgumentException("Expected JSON array '$key' in SinkSiteManifest JSON")
            }
        }

        private fun JsonObject.optObject(key: String): JsonObject? {
            val raw = this[key] ?: return null
            return if (raw is kotlinx.serialization.json.JsonNull) {
                null
            } else {
                raw as? JsonObject ?: throw IllegalArgumentException("Expected JSON object '$key' in SinkSiteManifest JSON")
            }
        }

        private fun JsonObject.strList(key: String): List<String> = optArray(key)?.map { it.reqStringScalar(key) }.orEmpty()

        private fun JsonObject.effectsList(key: String): List<JvmEffect> = optArray(key)?.map { JvmEffect.valueOf(it.reqStringScalar(key)) }.orEmpty()
    }
}
