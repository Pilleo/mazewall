package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.LibraryJarOrigin
import dev.mazewall.sbob.core.MethodSignature
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.LibraryCapabilityOverride
import dev.mazewall.sbob.schema.LibraryCapabilityPolicy
import dev.mazewall.sbob.schema.LibraryCapabilitySummary
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.SbobLibraryManifest
import dev.mazewall.sbob.schema.SbobSealManifest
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
// @ref: docs/decisions/ADR-007-library-capability-summaries-over-bytecode-heuristics.md

/**
 * Loads built-in, offline-repository (`capability-summary.json`), embedded (`sbob-library.yaml`),
 * and user-configured [LibraryCapabilitySummary] definitions, matches them per library JAR origin,
 * verifies embedded digests, fails closed on malformed JSON or contradictory self-attestation,
 * applies widening/disable overrides, and caps library-attributed effects.
 */
internal object LibraryCapabilityResolver {
    const val BUILTIN_CATALOG_RESOURCE: String = "/dev/mazewall/sbob/core/library-capability-catalog.json"

    private const val SOURCE_PRIORITY_EMBEDDED_LIBRARY = 1
    private const val SOURCE_PRIORITY_BUILTIN = 2
    private const val SOURCE_PRIORITY_REPO = 3
    private const val SOURCE_PRIORITY_CUSTOM = 4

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
        val isEmbeddedSelfAttested: Boolean = false,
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
            verifySelfAttestedEffects(summary, internalClassName, rawEffects, allowed)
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
            verifySelfAttestedEffects(summary, internalClassName, rawEffects, allowed)
            return rawEffects.filterTo(LinkedHashSet()) { it in allowed }
        }

        private fun verifySelfAttestedEffects(
            summary: EffectiveLibrarySummary,
            internalClassName: String,
            rawEffects: Set<JvmEffect>,
            allowed: Set<JvmEffect>,
        ) {
            if (!summary.isEmbeddedSelfAttested) return
            val contradictions = rawEffects.filter { it !in allowed }.sortedBy { it.ordinal }
            if (contradictions.isNotEmpty()) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "Embedded self-attested manifest '${summary.id}' in '${summary.matchedJar}' contradicts reached bytecode effects " +
                        "$contradictions on '$internalClassName'",
                )
            }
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
        val sourcePriority: Int,
    )

    fun loadBuiltinCatalog(): List<LibraryCapabilitySummary> {
        val stream =
            LibraryCapabilityResolver::class.java.getResourceAsStream(BUILTIN_CATALOG_RESOURCE)
                ?: failConfig("Missing built-in library capability catalog resource $BUILTIN_CATALOG_RESOURCE")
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
        val candidates =
            buildList {
                if (policy.useBuiltinCatalog) {
                    loadBuiltinCatalog().forEach { add(PrioritizedSummary(it, SOURCE_PRIORITY_BUILTIN)) }
                }
                for (doc in repoDocs) {
                    parseSummaryDocument(doc.content, doc.sourceLabel, doc.defaultModule)
                        .forEach { add(PrioritizedSummary(it, SOURCE_PRIORITY_REPO)) }
                }
                policy.customSummaries.forEach { add(PrioritizedSummary(it, SOURCE_PRIORITY_CUSTOM)) }
            }
        val hasEmbedded = snapshot.libraryOriginsByJar.values.any { it.embeddedLibraryManifestYaml != null }
        val effectiveByJar =
            if ((candidates.isEmpty() && !hasEmbedded) || snapshot.libraryOriginsByJar.isEmpty()) {
                emptyMap()
            } else {
                resolveEffectiveByJar(snapshot.libraryOriginsByJar, candidates, policy.overrides)
            }
        if (effectiveByJar.isEmpty()) return ResolvedLibrarySummaries.EMPTY
        val byClass = LinkedHashMap<String, EffectiveLibrarySummary>()
        for ((internalClass, jarName) in snapshot.classToLibraryJar) {
            if (internalClass !in snapshot.appClassNames) {
                effectiveByJar[jarName]?.let { byClass[internalClass] = it }
            }
        }
        return ResolvedLibrarySummaries(byClass)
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
                    val parsed = SbobLibraryManifest.fromYaml(yaml)
                    val actualDigest = origin.canonicalContentSha256
                    if (actualDigest == null || parsed.canonicalContentSha256 != actualDigest) {
                        throw SbobFailureException(
                            ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                            "Embedded ${SbobSealManifest.PATH_LIBRARY_YAML} canonicalContentSha256 mismatch for '${origin.jarName}': " +
                                "manifest=${parsed.canonicalContentSha256}, actual=${actualDigest ?: "missing"}",
                        )
                    }
                    parsed
                }
            val jarCandidates =
                if (embeddedManifest != null) {
                    candidates + PrioritizedSummary(embeddedManifest.toCapabilitySummary(), SOURCE_PRIORITY_EMBEDDED_LIBRARY)
                } else {
                    candidates
                }
            val match = selectBestMatch(origin, jarCandidates) ?: continue
            applyOverrides(match, origin.jarName, overrides, embeddedManifest)?.let { result[jarName] = it }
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
        if (candidateJars.isEmpty()) return null
        val escapedJars = outcome.escapeFindings.mapNotNullTo(HashSet()) { snapshot.classToLibraryJar[it.caller.owner] }
        val serviceProviders =
            snapshot
                .listResources("META-INF/services/")
                .flatMapTo(HashSet()) { path ->
                    snapshot.readAllResources(path).flatMap { raw ->
                        String(raw, StandardCharsets.UTF_8)
                            .lineSequence()
                            .map { it.substringBefore('#').trim() }
                            .filter(String::isNotEmpty)
                            .map { it.replace('.', '/') }
                    }
                }
        val updatedByJar = LinkedHashMap<String, EffectiveLibrarySummary>()
        for ((jarName, summary) in candidateJars) {
            narrowSingleJar(jarName, summary, snapshot, outcome, escapedJars, serviceProviders)?.let { updatedByJar[jarName] = it }
        }
        return if (updatedByJar.isEmpty()) {
            null
        } else {
            ResolvedLibrarySummaries(
                initialSummaries.allByClass().mapValues { (_, existing) -> updatedByJar[existing.matchedJar] ?: existing },
            )
        }
    }

    private fun narrowSingleJar(
        jarName: String,
        summary: EffectiveLibrarySummary,
        snapshot: SnapshotUniverse,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        escapedJars: Set<String>,
        serviceProviders: Set<String>,
    ): EffectiveLibrarySummary? {
        val manifest = summary.embeddedManifest ?: return null
        val exportedSet = manifest.exportedPackages.toSet()
        if (jarName in escapedJars || exportedSet.isEmpty()) return null
        val classToJar = snapshot.classToLibraryJar
        val boundaryCallees = collectBoundaryCallees(jarName, classToJar, outcome)
        val reachedClinits =
            outcome.callGraph.phaseAMethods.filterTo(LinkedHashSet()) {
                it.name == "<clinit>" && classToJar[it.owner] == jarName
            }
        val reachedJarClasses = outcome.callGraph.reachableClasses.filterTo(HashSet()) { classToJar[it] == jarName }
        val effectsBySig = manifest.entrypointEffects.associate { it.method to it.effects.toSet() }
        val entryRoots = boundaryCallees + reachedClinits
        val hasSpiOrInternalBoundary =
            reachedJarClasses.any { it in serviceProviders } ||
                boundaryCallees.any { it.owner.substringBeforeLast('/', "") !in exportedSet }
        val bailedOut =
            (entryRoots.isEmpty() && reachedJarClasses.isNotEmpty()) ||
                hasSpiOrInternalBoundary ||
                entryRoots.any { it.toString() !in effectsBySig } ||
                hasUnaccountedReachedJarMethod(jarName, classToJar, entryRoots, outcome)
        return if (bailedOut) {
            null
        } else {
            buildNarrowedSummary(summary, manifest, effectsBySig, boundaryCallees, reachedClinits, outcome)
        }
    }

    private fun hasUnaccountedReachedJarMethod(
        jarName: String,
        classToJar: Map<String, String>,
        entryRoots: Set<MethodSignature>,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): Boolean {
        val reachedFromEntries = HashSet<MethodSignature>(entryRoots)
        val queue = ArrayDeque<MethodSignature>(entryRoots)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            for (callee in outcome.callGraph.callEdges[current].orEmpty()) {
                if (classToJar[callee.owner] == jarName && reachedFromEntries.add(callee)) {
                    queue.addLast(callee)
                }
            }
        }
        return outcome.callGraph.phaseAMethods.any { method ->
            classToJar[method.owner] == jarName && method !in reachedFromEntries
        }
    }

    private fun buildNarrowedSummary(
        summary: EffectiveLibrarySummary,
        manifest: SbobLibraryManifest,
        effectsBySig: Map<String, Set<JvmEffect>>,
        boundaryCallees: Set<MethodSignature>,
        reachedClinits: Set<MethodSignature>,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
    ): EffectiveLibrarySummary? {
        val narrowedCeiling =
            (boundaryCallees + reachedClinits).flatMapTo(TreeSet()) { method ->
                effectsBySig[method.toString()].orEmpty().filter { it in summary.ceilingEffects }
            }
        val phaseBMethods = outcome.callGraph.phaseBMethods
        val phase0Classes = outcome.callGraph.phase0PreInitClasses
        val steadyRoots =
            boundaryCallees.filter { it in phaseBMethods } +
                reachedClinits.filter { it in phaseBMethods && it.owner !in phase0Classes }
        val narrowedSteady =
            steadyRoots.flatMapTo(TreeSet()) { method ->
                effectsBySig[method.toString()].orEmpty().filter { it in summary.steadyStateEffects && it in narrowedCeiling }
            }
        if (narrowedCeiling == summary.ceilingEffects && narrowedSteady == summary.steadyStateEffects) return null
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
    ): Set<MethodSignature> {
        val callees = LinkedHashSet<MethodSignature>()
        for (edge in outcome.appToLibraryEdges) {
            if (classToJar[edge.libraryCallee.owner] == jarName) callees.add(edge.libraryCallee)
        }
        for ((caller, targets) in outcome.callGraph.callEdges) {
            if (classToJar[caller.owner] == jarName) continue
            for (target in targets) {
                if (classToJar[target.owner] == jarName) callees.add(target)
            }
        }
        return callees
    }

    private fun selectBestMatch(
        origin: LibraryJarOrigin,
        candidates: List<PrioritizedSummary>,
    ): JarSummaryMatch? {
        var bestRank: Triple<Int, Int, Int>? = null
        val winners = mutableListOf<JarSummaryMatch>()
        for (candidate in candidates) {
            val matched = matchJarToSummary(origin, candidate.summary) ?: continue
            val rank =
                Triple(
                    candidate.sourcePriority,
                    if (candidate.summary.isGroupWildcard) 0 else 1,
                    if (!candidate.summary.versionPattern.isNullOrBlank()) 1 else 0,
                )
            val prev = bestRank
            val cmp = if (prev == null) 1 else compareValuesBy(rank, prev, { it.first }, { it.second }, { it.third })
            if (cmp > 0) {
                bestRank = rank
                winners.clear()
                winners.add(JarSummaryMatch(candidate.summary, matched.first, matched.second, candidate.sourcePriority))
            } else if (cmp == 0) {
                winners.add(JarSummaryMatch(candidate.summary, matched.first, matched.second, candidate.sourcePriority))
            }
        }
        val first = winners.firstOrNull() ?: return null
        val conflict =
            winners.firstOrNull { candidate ->
                first.summary.ceilingEffects != candidate.summary.ceilingEffects ||
                    first.summary.effectiveSteadyStateEffects != candidate.summary.effectiveSteadyStateEffects
            }
        if (conflict != null) {
            failConfig(
                "Conflicting capability summaries '${first.summary.id}' and '${conflict.summary.id}' " +
                    "match '${origin.jarName}' at equal priority",
            )
        }
        return first
    }

    private fun matchJarToSummary(
        origin: LibraryJarOrigin,
        summary: LibraryCapabilitySummary,
    ): Pair<String, String?>? {
        val groupId = summary.module.substringBefore(':')
        val matched =
            if (origin.mavenCoords.isNotEmpty()) {
                val groupPrefix = "$groupId:"
                val preferredKey =
                    primaryMavenCoords(origin).firstOrNull { coord ->
                        if (summary.isGroupWildcard) coord.startsWith(groupPrefix) else coord == summary.module
                    }
                preferredKey?.let { it to origin.mavenCoords[it]?.sorted()?.firstOrNull() }
            } else {
                matchPomlessSummary(summary, groupId, origin)
            }
        return matched?.takeIf { (_, ver) -> summary.matchesVersion(ver) }
    }

    private fun matchPomlessSummary(
        summary: LibraryCapabilitySummary,
        groupId: String,
        origin: LibraryJarOrigin,
    ): Pair<String, String>? {
        val version =
            if (summary.isGroupWildcard) {
                extractTrailingVersion(origin.jarName)
            } else {
                extractVersionByArtifactPrefix(origin.jarName, summary.module.substringAfter(':'))
            }
        val fullPrefix = groupId.replace('.', '/') + "/"
        val nonModuleClasses = origin.classNames.filterNot { it == "module-info" || it.endsWith("/module-info") }
        val allInScope =
            nonModuleClasses.isNotEmpty() &&
                nonModuleClasses.all { cls -> cls.startsWith(fullPrefix) || summary.packagePrefixes.any(cls::startsWith) }
        return if (version != null && allInScope) summary.module to version else null
    }

    internal fun primaryMavenCoords(origin: LibraryJarOrigin): List<String> {
        val primary =
            origin.mavenCoords.keys
                .filter { coord -> extractVersionByArtifactPrefix(origin.jarName, coord.substringAfter(':')) != null }
                .sorted()
        return when {
            primary.isNotEmpty() -> primary
            origin.mavenCoords.size == 1 -> origin.mavenCoords.keys.sorted()
            else -> emptyList()
        }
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
                override.module == match.matchedModule || override.module == summary.module || override.module == groupWildcard
            }
        if (applicable.any { it.disableSummary }) return null
        val ceiling = summary.ceilingEffects.toMutableSet()
        val steady = summary.effectiveSteadyStateEffects.toMutableSet()
        for (override in applicable) {
            ceiling.addAll(override.allowEffects)
            ceiling.addAll(override.allowStartupOnlyEffects)
            steady.addAll(override.allowEffects)
        }
        val unchanged = ceiling == summary.ceilingEffects && steady == summary.effectiveSteadyStateEffects
        val effectiveSummary = if (unchanged) summary else summary.copy(ceilingEffects = ceiling, steadyStateEffects = steady)
        val isEmbedded = match.sourcePriority == SOURCE_PRIORITY_EMBEDDED_LIBRARY
        val soundEmbedded =
            if (unchanged && isEmbedded && embeddedManifest?.reflectiveEscapes?.isEmpty() == true) embeddedManifest else null
        return EffectiveLibrarySummary(
            id = effectiveSummary.id,
            module = effectiveSummary.module,
            matchedJar = jarName,
            matchedVersion = match.matchedVersion,
            ceilingEffects = ceiling,
            steadyStateEffects = steady,
            sha256 = effectiveSummary.auditDigest(),
            embeddedManifest = soundEmbedded,
            isEmbeddedSelfAttested = isEmbedded,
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
                failConfig("Invalid JSON in capability summary '$sourceLabel': ${ex.message.orEmpty()}", ex)
            } catch (ex: IllegalArgumentException) {
                failConfig("Invalid JSON in capability summary '$sourceLabel': ${ex.message.orEmpty()}", ex)
            }
        return when (root) {
            is JsonArray -> root.map { elem -> parseSummaryObject(elem, sourceLabel, defaultModule) }
            is JsonObject -> listOf(parseSummaryObject(root, sourceLabel, defaultModule))
            is JsonPrimitive -> failConfig("Expected JSON object or array in capability summary '$sourceLabel'")
        }
    }

    private fun parseSummaryObject(
        element: JsonElement,
        sourceLabel: String,
        defaultModule: String?,
    ): LibraryCapabilitySummary {
        val obj = element as? JsonObject ?: failConfig("Expected JSON object entry in '$sourceLabel'")
        val module =
            obj.optionalStrictString("module", sourceLabel)
                ?: defaultModule
                ?: failConfig("Missing 'module' in capability summary '$sourceLabel'")
        val id = obj.optionalStrictString("id", sourceLabel) ?: "repo:$module"
        if (!obj.containsKey("ceilingEffects")) {
            failConfig("Missing required 'ceilingEffects' array in capability summary '$sourceLabel'")
        }
        val ceiling = obj.requireEffectSet("ceilingEffects", sourceLabel)
        val steady = if (obj.containsKey("steadyStateEffects")) obj.requireEffectSet("steadyStateEffects", sourceLabel) else null
        return LibraryCapabilitySummary(
            id = id,
            module = module,
            versionPattern = obj.optionalStrictString("versionPattern", sourceLabel),
            packagePrefixes = obj.optionalStrictStringList("packagePrefixes", sourceLabel),
            ceilingEffects = ceiling,
            steadyStateEffects = steady,
            rationale = obj.optionalStrictString("rationale", sourceLabel).orEmpty(),
        )
    }

    private fun extractVersionByArtifactPrefix(
        jarName: String,
        artifactId: String,
    ): String? {
        val prefix = "$artifactId-"
        if (!jarName.startsWith(prefix) || !jarName.endsWith(".jar")) return null
        val ver = jarName.removePrefix(prefix).removeSuffix(".jar")
        return ver.takeIf { it.isNotEmpty() && it[0] in '0'..'9' }
    }

    private fun extractTrailingVersion(jarName: String): String? {
        val base = jarName.removeSuffix(".jar")
        if (base == jarName) return null
        val parts = base.split('-')
        for (i in 1 until parts.size) {
            if (parts[i].isNotEmpty() && parts[i][0] in '0'..'9') {
                return parts.subList(i, parts.size).joinToString("-")
            }
        }
        return null
    }

    private fun JsonObject.optionalStrictString(
        key: String,
        sourceLabel: String,
    ): String? {
        val elem = this[key] ?: return null
        val prim = elem as? JsonPrimitive ?: failConfig("Field '$key' must be a string in '$sourceLabel'")
        if (!prim.isString) failConfig("Field '$key' must be a JSON string primitive in '$sourceLabel'")
        return prim.contentOrNull?.trim()?.takeIf(String::isNotEmpty)
    }

    private fun JsonObject.optionalStrictStringList(
        key: String,
        sourceLabel: String,
    ): List<String> {
        val elem = this[key] ?: return emptyList()
        val arr = elem as? JsonArray ?: failConfig("Field '$key' must be a JSON array in '$sourceLabel'")
        return arr.map { item ->
            val prim = item as? JsonPrimitive ?: failConfig("Non-string entry in '$key' of '$sourceLabel'")
            if (!prim.isString) failConfig("Non-string entry in '$key' of '$sourceLabel'")
            prim.contentOrNull?.trim()?.takeIf(String::isNotEmpty)
                ?: failConfig("Blank entry in '$key' of '$sourceLabel'")
        }
    }

    private fun JsonObject.requireEffectSet(
        key: String,
        sourceLabel: String,
    ): Set<JvmEffect> {
        val arr = this[key] as? JsonArray ?: failConfig("Field '$key' must be a JSON array in '$sourceLabel'")
        return arr
            .map { elem ->
                val prim = elem as? JsonPrimitive ?: failConfig("Non-string effect in '$key' of '$sourceLabel'")
                if (!prim.isString) failConfig("Non-string effect in '$key' of '$sourceLabel'")
                val raw = prim.contentOrNull?.trim().orEmpty()
                JvmEffect.entries.firstOrNull { it.name == raw }
                    ?: failConfig("Unsupported JvmEffect '$raw' in '$sourceLabel'")
            }.toSet()
    }

    private fun failConfig(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message, cause = cause)
}
