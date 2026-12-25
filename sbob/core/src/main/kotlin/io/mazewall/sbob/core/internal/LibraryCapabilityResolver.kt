package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.LibraryJarOrigin
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.LibraryCapabilityOverride
import io.mazewall.sbob.schema.LibraryCapabilityPolicy
import io.mazewall.sbob.schema.LibraryCapabilitySummary
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.SbobLibraryManifest
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md
// @ref: docs/decisions/ADR-006-library-capability-summaries-over-bytecode-heuristics.md

/**
 * Loads built-in, offline-repository (`capability-summary.json`), and user-configured
 * [LibraryCapabilitySummary] definitions, matches them per library JAR origin (never across
 * unrelated JARs), applies widening/disable overrides, and caps library-attributed effects.
 */
internal object LibraryCapabilityResolver {
    const val BUILTIN_CATALOG_RESOURCE: String = "/io/mazewall/sbob/core/library-capability-catalog.json"

    private const val SOURCE_PRIORITY_BUILTIN = 1
    private const val SOURCE_PRIORITY_EMBEDDED_LIBRARY = 2
    private const val SOURCE_PRIORITY_REPO = 3
    private const val SOURCE_PRIORITY_CUSTOM = 4
    private const val MIN_TWO_SEGMENT_GROUP_PARTS = 3

    private val json = Json { ignoreUnknownKeys = true }

    internal data class PrioritizedSummary(
        val summary: LibraryCapabilitySummary,
        val sourcePriority: Int,
    )

    internal data class EffectiveLibrarySummary(
        val id: String,
        val module: String,
        val matchedJar: String,
        val matchedVersion: String?,
        val ceilingEffects: Set<JvmEffect>,
        val steadyStateEffects: Set<JvmEffect>,
        val sha256: String,
        val embeddedManifest: SbobLibraryManifest? = null,
    )

    internal class ResolvedLibrarySummaries(
        private val byClass: Map<String, EffectiveLibrarySummary>,
    ) {
        private val touchedJars = TreeSet<String>()
        private val summaryByJar =
            LinkedHashMap<String, EffectiveLibrarySummary>().apply {
                for (entry in byClass.values) {
                    putIfAbsent(entry.matchedJar, entry)
                }
            }
        private val cappedByJar = TreeMap<String, MutableSet<JvmEffect>>()

        fun markTouched(internalClassName: String) {
            byClass[internalClassName]?.let { touchedJars.add(it.matchedJar) }
        }

        fun capEffects(
            internalClassName: String,
            rawEffects: Set<JvmEffect>,
            steadyState: Boolean,
        ): Set<JvmEffect> {
            val summary = byClass[internalClassName] ?: return rawEffects
            touchedJars.add(summary.matchedJar)
            val allowed = if (steadyState) summary.steadyStateEffects else summary.ceilingEffects
            val kept = rawEffects.filterTo(LinkedHashSet()) { it in allowed }
            val removed = rawEffects.filter { it !in allowed }
            if (removed.isNotEmpty()) {
                cappedByJar.computeIfAbsent(summary.matchedJar) { TreeSet() }.addAll(removed)
            }
            return kept
        }

        fun cap(
            internalClassName: String,
            rawEffects: Set<JvmEffect>,
            steadyState: Boolean,
            readOnly: Boolean,
        ): Set<JvmEffect> =
            if (readOnly) {
                capEffectsReadOnly(internalClassName, rawEffects, steadyState)
            } else {
                capEffects(internalClassName, rawEffects, steadyState)
            }

        fun capEffectsReadOnly(
            internalClassName: String,
            rawEffects: Set<JvmEffect>,
            steadyState: Boolean,
        ): Set<JvmEffect> {
            val summary = byClass[internalClassName] ?: return rawEffects
            val allowed = if (steadyState) summary.steadyStateEffects else summary.ceilingEffects
            return rawEffects.filterTo(LinkedHashSet()) { it in allowed }
        }

        fun summaryIdForJar(jarName: String): String? = summaryByJar[jarName]?.id

        fun allByJar(): Map<String, EffectiveLibrarySummary> = summaryByJar

        fun allByClass(): Map<String, EffectiveLibrarySummary> = byClass

        fun toAppliedAuditList(): List<SbobJvmProfile.AppliedLibrarySummary> =
            touchedJars
                .mapNotNull { jar -> summaryByJar[jar] }
                .sortedWith(compareBy({ it.module }, { it.matchedJar }, { it.id }))
                .map { summary ->
                    SbobJvmProfile.AppliedLibrarySummary(
                        id = summary.id,
                        module = summary.module,
                        matchedJar = summary.matchedJar,
                        matchedVersion = summary.matchedVersion,
                        ceilingEffects = summary.ceilingEffects.sortedBy { it.ordinal },
                        steadyStateEffects = summary.steadyStateEffects.sortedBy { it.ordinal },
                        cappedEffects = cappedByJar[summary.matchedJar].orEmpty().sortedBy { it.ordinal },
                        sha256 = summary.sha256,
                    )
                }

        companion object {
            val EMPTY = ResolvedLibrarySummaries(emptyMap())
        }
    }

    internal data class JarSummaryMatch(
        val summary: LibraryCapabilitySummary,
        val matchedModule: String,
        val matchedVersion: String?,
    )

    fun loadBuiltinCatalog(): List<LibraryCapabilitySummary> {
        val stream =
            LibraryCapabilityResolver::class.java.getResourceAsStream(BUILTIN_CATALOG_RESOURCE)
                ?: throw invalidConfig("Missing built-in library capability catalog resource $BUILTIN_CATALOG_RESOURCE")
        val raw = stream.use { String(it.readAllBytes(), StandardCharsets.UTF_8) }
        return parseSummaryDocument(raw, BUILTIN_CATALOG_RESOURCE, defaultModule = null)
    }

    fun resolve(
        universe: ClasspathUniverse,
        metadataRepos: List<Path>,
        policy: LibraryCapabilityPolicy,
    ): ResolvedLibrarySummaries {
        val snapshot = universe as? SnapshotUniverse ?: return ResolvedLibrarySummaries.EMPTY
        val repoDocs = OfflineMetadataRepoResolver.resolveCapabilitySummaries(universe, metadataRepos)
        val candidates = collectCandidates(policy, repoDocs)
        val hasEmbedded = snapshot.libraryOriginsByJar.values.any { it.embeddedLibraryManifestYaml != null }
        val effectiveByJar =
            if ((candidates.isEmpty() && !hasEmbedded) || snapshot.libraryOriginsByJar.isEmpty()) {
                emptyMap()
            } else {
                resolveEffectiveByJar(snapshot.libraryOriginsByJar, candidates, policy.overrides)
            }
        if (effectiveByJar.isEmpty()) {
            return ResolvedLibrarySummaries.EMPTY
        }
        val byClass = LinkedHashMap<String, EffectiveLibrarySummary>()
        for ((internalClass, jarName) in snapshot.classToLibraryJar) {
            if (internalClass in snapshot.appClassNames) {
                continue
            }
            effectiveByJar[jarName]?.let { byClass[internalClass] = it }
        }
        return ResolvedLibrarySummaries(byClass)
    }

    private fun collectCandidates(
        policy: LibraryCapabilityPolicy,
        repoDocs: List<OfflineMetadataRepoResolver.CapabilitySummaryDocument>,
    ): List<PrioritizedSummary> {
        val candidates = mutableListOf<PrioritizedSummary>()
        if (policy.useBuiltinCatalog) {
            loadBuiltinCatalog().forEach { candidates.add(PrioritizedSummary(it, SOURCE_PRIORITY_BUILTIN)) }
        }
        for (doc in repoDocs) {
            parseSummaryDocument(doc.content, doc.sourceLabel, doc.defaultModule)
                .forEach { candidates.add(PrioritizedSummary(it, SOURCE_PRIORITY_REPO)) }
        }
        policy.customSummaries.forEach { candidates.add(PrioritizedSummary(it, SOURCE_PRIORITY_CUSTOM)) }
        return candidates
    }

    private fun resolveEffectiveByJar(
        originsByJar: Map<String, LibraryJarOrigin>,
        candidates: List<PrioritizedSummary>,
        overrides: List<LibraryCapabilityOverride>,
    ): Map<String, EffectiveLibrarySummary> {
        val result = LinkedHashMap<String, EffectiveLibrarySummary>()
        for (jarName in originsByJar.keys.sorted()) {
            val origin = originsByJar.getValue(jarName)
            val embeddedManifest =
                origin.embeddedLibraryManifestYaml?.let { yaml ->
                    io.mazewall.sbob.schema.SbobLibraryManifest
                        .fromYaml(yaml)
                }
            val jarCandidates =
                if (embeddedManifest != null) {
                    candidates + PrioritizedSummary(embeddedManifest.toCapabilitySummary(), SOURCE_PRIORITY_EMBEDDED_LIBRARY)
                } else {
                    candidates
                }
            val match =
                selectBestMatch(origin, jarCandidates)
                    ?: embeddedManifest?.let {
                        JarSummaryMatch(it.toCapabilitySummary(), it.module, it.version)
                    }
                    ?: continue
            val effective = applyOverrides(match, origin.jarName, overrides, embeddedManifest) ?: continue
            result[jarName] = effective
        }
        return result
    }

    internal fun narrowByReachedEntrypoints(
        universe: ClasspathUniverse,
        initialSummaries: ResolvedLibrarySummaries,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): ResolvedLibrarySummaries? {
        val snapshot = universe as? SnapshotUniverse ?: return null
        val candidateJars = initialSummaries.allByJar().filterValues { it.embeddedManifest != null }
        val escapedJars = outcome.escapeFindings.mapNotNullTo(HashSet()) { snapshot.classToLibraryJar[it.caller.owner] }
        val updatedByJar = LinkedHashMap<String, EffectiveLibrarySummary>()
        for ((jarName, summary) in candidateJars) {
            narrowSingleJar(jarName, summary, snapshot, outcome, escapedJars)?.let { updatedByJar[jarName] = it }
        }
        return if (updatedByJar.isEmpty()) {
            null
        } else {
            ResolvedLibrarySummaries(
                initialSummaries.allByClass().mapValues { (_, existing) ->
                    updatedByJar[existing.matchedJar] ?: existing
                },
            )
        }
    }

    private fun narrowSingleJar(
        jarName: String,
        summary: EffectiveLibrarySummary,
        snapshot: SnapshotUniverse,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        escapedJars: Set<String>,
    ): EffectiveLibrarySummary? {
        val manifest = summary.embeddedManifest
        val result: EffectiveLibrarySummary?
        if (manifest == null || jarName in escapedJars) {
            result = null
        } else {
            val classToJar = snapshot.classToLibraryJar
            val boundaryCallees = collectBoundaryCallees(jarName, classToJar, outcome)
            val reachedClinits =
                outcome.callGraph.phaseAMethods.filterTo(LinkedHashSet()) {
                    it.name == "<clinit>" && classToJar[it.owner] == jarName
                }
            val hasReachableClasses = outcome.callGraph.reachableClasses.any { classToJar[it] == jarName }
            val exportedSet = manifest.exportedPackages.toSet()
            val hasInternalBoundaryCall =
                exportedSet.isNotEmpty() && boundaryCallees.any { pkgOf(it.owner) !in exportedSet }
            val bailedOut =
                (boundaryCallees.isEmpty() && reachedClinits.isEmpty() && hasReachableClasses) || hasInternalBoundaryCall
            result =
                if (bailedOut) {
                    null
                } else {
                    buildNarrowedSummary(summary, manifest, boundaryCallees, reachedClinits, outcome)
                }
        }
        return result
    }

    private fun buildNarrowedSummary(
        summary: EffectiveLibrarySummary,
        manifest: SbobLibraryManifest,
        boundaryCallees: Set<io.mazewall.sbob.core.MethodSignature>,
        reachedClinits: Set<io.mazewall.sbob.core.MethodSignature>,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): EffectiveLibrarySummary? {
        val effectsBySig = manifest.entrypointEffects.associate { it.method to it.effects.toSet() }
        val narrowedCeiling = computeUnionEffects(boundaryCallees + reachedClinits, effectsBySig, summary.ceilingEffects)
        val phaseBMethods = outcome.callGraph.phaseBMethods
        val phase0Classes = outcome.callGraph.phase0PreInitClasses
        val steadyRoots =
            boundaryCallees.filter { it in phaseBMethods } +
                reachedClinits.filter { it in phaseBMethods && it.owner !in phase0Classes }
        val narrowedSteady =
            computeUnionEffects(steadyRoots, effectsBySig, summary.steadyStateEffects)
                .filterTo(TreeSet()) { it in narrowedCeiling }
        if (narrowedCeiling == summary.ceilingEffects && narrowedSteady == summary.steadyStateEffects) {
            return null
        }
        val updatedDigest =
            manifest
                .toCapabilitySummary()
                .copy(id = summary.id, ceilingEffects = narrowedCeiling, steadyStateEffects = narrowedSteady)
                .auditDigest()
        return summary.copy(
            ceilingEffects = narrowedCeiling,
            steadyStateEffects = narrowedSteady,
            sha256 = updatedDigest,
            embeddedManifest = null,
        )
    }

    private fun collectBoundaryCallees(
        jarName: String,
        classToJar: Map<String, String>,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): Set<io.mazewall.sbob.core.MethodSignature> {
        val callees = LinkedHashSet<io.mazewall.sbob.core.MethodSignature>()
        for (edge in outcome.appToLibraryEdges) {
            if (classToJar[edge.libraryCallee.owner] == jarName) {
                callees.add(edge.libraryCallee)
            }
        }
        for ((caller, targets) in outcome.callGraph.callEdges) {
            if (classToJar[caller.owner] == jarName) {
                continue
            }
            for (target in targets) {
                if (classToJar[target.owner] == jarName) {
                    callees.add(target)
                }
            }
        }
        return callees
    }

    private fun computeUnionEffects(
        methods: Collection<io.mazewall.sbob.core.MethodSignature>,
        effectsBySig: Map<String, Set<JvmEffect>>,
        cap: Set<JvmEffect>,
    ): Set<JvmEffect> {
        val union = TreeSet<JvmEffect>()
        for (method in methods) {
            effectsBySig[method.toString()]?.forEach { fx ->
                if (fx in cap) {
                    union.add(fx)
                }
            }
        }
        return union
    }

    private fun pkgOf(internalClassName: String): String = internalClassName.substringBeforeLast('/', "")

    private fun selectBestMatch(
        origin: LibraryJarOrigin,
        candidates: List<PrioritizedSummary>,
    ): JarSummaryMatch? {
        var bestPriority = -1
        var bestExact = false
        var bestMatch: JarSummaryMatch? = null
        for (candidate in candidates) {
            val matched = matchJarToSummary(origin, candidate.summary) ?: continue
            val exact = !candidate.summary.isGroupWildcard
            val wins =
                candidate.sourcePriority > bestPriority ||
                    (candidate.sourcePriority == bestPriority && exact && !bestExact)
            if (wins) {
                bestPriority = candidate.sourcePriority
                bestExact = exact
                bestMatch = JarSummaryMatch(candidate.summary, matched.first, matched.second)
            }
        }
        return bestMatch
    }

    private fun matchJarToSummary(
        origin: LibraryJarOrigin,
        summary: LibraryCapabilitySummary,
    ): Pair<String, String?>? {
        val matched =
            if (origin.mavenCoords.isNotEmpty()) {
                matchViaMavenCoords(origin, summary)
            } else {
                matchViaGradleJarOrigin(origin, summary)
            } ?: return null
        return matched.takeIf { (_, ver) -> summary.matchesVersion(ver) }
    }

    internal fun primaryMavenCoords(origin: LibraryJarOrigin): List<String> {
        val primary =
            origin.mavenCoords.keys
                .filter { coord -> extractVersionByArtifactPrefix(origin.jarName, coord.substringAfter(':')) != null }
                .sorted()
        return primary.ifEmpty { origin.mavenCoords.keys.sorted() }
    }

    private fun matchViaMavenCoords(
        origin: LibraryJarOrigin,
        summary: LibraryCapabilitySummary,
    ): Pair<String, String?>? {
        val groupPrefix = summary.module.substringBefore(':') + ":"
        val effectiveCoordKeys = primaryMavenCoords(origin)
        val preferredKey =
            effectiveCoordKeys.firstOrNull { coord ->
                if (summary.isGroupWildcard) coord.startsWith(groupPrefix) else coord == summary.module
            } ?: return null
        return preferredKey to origin.mavenCoords[preferredKey]?.sorted()?.firstOrNull()
    }

    private fun matchViaGradleJarOrigin(
        origin: LibraryJarOrigin,
        summary: LibraryCapabilitySummary,
    ): Pair<String, String?>? {
        val groupId = summary.module.substringBefore(':')
        val version =
            if (summary.isGroupWildcard) {
                extractTrailingVersion(origin.jarName)
            } else {
                extractVersionByArtifactPrefix(origin.jarName, summary.module.substringAfter(':'))
            } ?: return null
        return if (corroboratedBySingleJar(origin, groupId, summary.packagePrefixes)) {
            summary.module to version
        } else {
            null
        }
    }

    private fun corroboratedBySingleJar(
        origin: LibraryJarOrigin,
        groupId: String,
        packagePrefixes: List<String>,
    ): Boolean {
        val fullPrefix = groupId.replace('.', '/') + "/"
        val matchesExplicit =
            packagePrefixes.any { prefix -> origin.classNames.any { it.startsWith(prefix) } } ||
                origin.manifestModuleNames.any { it == groupId || it.startsWith("$groupId.") } ||
                origin.classNames.any { it.startsWith(fullPrefix) }
        if (packagePrefixes.isNotEmpty()) {
            return matchesExplicit
        }
        val segments = groupId.split('.')
        val twoSegPrefix = if (segments.size >= MIN_TWO_SEGMENT_GROUP_PARTS) "${segments[0]}/${segments[1]}/" else null
        return matchesExplicit || (twoSegPrefix != null && origin.classNames.any { it.startsWith(twoSegPrefix) })
    }

    private fun applyOverrides(
        match: JarSummaryMatch,
        jarName: String,
        overrides: List<LibraryCapabilityOverride>,
        embeddedManifest: SbobLibraryManifest?,
    ): EffectiveLibrarySummary? {
        val summary = match.summary
        val groupWildcard = match.matchedModule.substringBefore(':') + ":*"
        val applicable =
            overrides.filter { override ->
                override.module == match.matchedModule ||
                    override.module == summary.module ||
                    override.module == groupWildcard
            }
        if (applicable.any { it.disableSummary }) {
            return null
        }
        val ceiling = summary.ceilingEffects.toMutableSet()
        val steady = summary.effectiveSteadyStateEffects.toMutableSet()
        for (override in applicable) {
            ceiling.addAll(override.allowEffects)
            ceiling.addAll(override.allowStartupOnlyEffects)
            steady.addAll(override.allowEffects)
        }
        val unchanged = ceiling == summary.ceilingEffects && steady == summary.effectiveSteadyStateEffects
        val effectiveSummary =
            if (unchanged) {
                summary
            } else {
                summary.copy(ceilingEffects = ceiling, steadyStateEffects = steady)
            }
        val soundEmbedded =
            if (unchanged && summary.id.startsWith("embedded-library:") && embeddedManifest?.reflectiveEscapes?.isEmpty() == true) {
                embeddedManifest
            } else {
                null
            }
        return EffectiveLibrarySummary(
            id = effectiveSummary.id,
            module = effectiveSummary.module,
            matchedJar = jarName,
            matchedVersion = match.matchedVersion,
            ceilingEffects = ceiling,
            steadyStateEffects = steady,
            sha256 = effectiveSummary.auditDigest(),
            embeddedManifest = soundEmbedded,
        )
    }

    private fun parseSummaryDocument(
        raw: String,
        sourceLabel: String,
        defaultModule: String?,
    ): List<LibraryCapabilitySummary> {
        val root =
            try {
                json.parseToJsonElement(raw)
            } catch (ex: SerializationException) {
                failInvalidJson(sourceLabel, ex)
            } catch (ex: IllegalArgumentException) {
                failInvalidJson(sourceLabel, ex)
            }
        return when (root) {
            is JsonArray -> root.map { elem -> parseSummaryObject(elem, sourceLabel, defaultModule) }
            is JsonObject -> listOf(parseSummaryObject(root, sourceLabel, defaultModule))
            is JsonPrimitive -> throw invalidConfig("Expected JSON object or array in capability summary '$sourceLabel'")
        }
    }

    private fun failInvalidJson(
        sourceLabel: String,
        ex: Exception,
    ): Nothing = throw invalidConfig("Invalid JSON in capability summary '$sourceLabel': ${ex.message.orEmpty()}", ex)

    private fun parseSummaryObject(
        element: JsonElement,
        sourceLabel: String,
        defaultModule: String?,
    ): LibraryCapabilitySummary {
        val obj = element as? JsonObject ?: throw invalidConfig("Expected JSON object entry in '$sourceLabel'")
        val module =
            obj.stringField("module")
                ?: defaultModule
                ?: throw invalidConfig("Missing 'module' in capability summary '$sourceLabel'")
        val id = obj.stringField("id") ?: "repo:$module"
        val ceiling = obj.effectSetField("ceilingEffects", sourceLabel).orEmpty()
        val steady =
            if (obj.containsKey("steadyStateEffects")) {
                obj.effectSetField("steadyStateEffects", sourceLabel)
            } else {
                null
            }
        return LibraryCapabilitySummary(
            id = id,
            module = module,
            versionPattern = obj.stringField("versionPattern"),
            packagePrefixes = obj.stringListField("packagePrefixes"),
            ceilingEffects = ceiling,
            steadyStateEffects = steady,
            rationale = obj.stringField("rationale").orEmpty(),
        )
    }

    private fun extractVersionByArtifactPrefix(
        jarName: String,
        artifactId: String,
    ): String? {
        val prefix = "$artifactId-"
        if (!jarName.startsWith(prefix) || !jarName.endsWith(".jar")) {
            return null
        }
        val ver = jarName.removePrefix(prefix).removeSuffix(".jar")
        return ver.takeIf { it.isNotEmpty() && it[0] in '0'..'9' }
    }

    private fun extractTrailingVersion(jarName: String): String? {
        val base = jarName.removeSuffix(".jar")
        if (base == jarName) {
            return null
        }
        val parts = base.split('-')
        for (i in 1 until parts.size) {
            if (parts[i].isNotEmpty() && parts[i][0] in '0'..'9') {
                return parts.subList(i, parts.size).joinToString("-")
            }
        }
        return null
    }

    private fun JsonObject.stringField(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty)

    private fun JsonObject.stringListField(key: String): List<String> =
        (this[key] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf(String::isNotEmpty) }
            .orEmpty()

    private fun JsonObject.effectSetField(
        key: String,
        sourceLabel: String,
    ): Set<JvmEffect>? {
        val arr = this[key] as? JsonArray ?: return null
        return arr
            .map { elem ->
                val raw =
                    (elem as? JsonPrimitive)?.contentOrNull?.trim()
                        ?: throw invalidConfig("Non-string effect in '$key' of '$sourceLabel'")
                JvmEffect.entries.firstOrNull { it.name == raw }
                    ?: throw invalidConfig("Unsupported JvmEffect '$raw' in '$sourceLabel'")
            }.toSet()
    }

    private fun invalidConfig(
        message: String,
        cause: Throwable? = null,
    ): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
