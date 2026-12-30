package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.core.UniverseIdentity
import io.mazewall.sbob.core.UniverseIndex
import io.mazewall.sbob.core.XrayArtifactReport
import io.mazewall.sbob.core.XrayGuaranteeGap
import io.mazewall.sbob.core.XrayGuaranteeGapCode
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayReachability
import io.mazewall.sbob.core.XrayWitness
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import java.lang.classfile.ClassFile
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Optional whole-scan static RTA pass overlaying app-reachability classifications and app-rooted
 * call-chain locations onto per-artifact [XrayArtifactReport] findings without dropping dormant items.
 */
internal object XrayAppReachabilityPass {
    private const val MAX_CALL_CHAIN_FRAMES = 32
    private const val ZERO_SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
    private val forbiddenPrefixChars = setOf('\\', ':', '*', '?', ';', '(', ')', '[', ']')

    internal data class PassResult(
        val artifacts: List<XrayArtifactReport>,
        val normalizedAppPrefixes: List<String>,
        val gap: XrayGuaranteeGap?,
    )

    private data class MergedScanUniverse(
        val universe: SnapshotUniverse,
        val classToUnitId: Map<String, String>,
    )

    fun apply(
        reports: List<XrayArtifactReport>,
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        pinnedTarget: Int?,
        options: DependencyXrayOptions,
        jdkIndex: JdkRuntimeIndex,
        sinkCatalog: SinkCatalogTable,
    ): PassResult {
        val normalizedEntry = options.entryClass?.let(::normalizeEntryClass)
        val normalizedPrefixes = normalizePackagePrefixes(options.appPackagePrefixes)
        val explicitMode = normalizedEntry != null || normalizedPrefixes.isNotEmpty()
        val autoAppUnits =
            if (explicitMode) {
                emptyList()
            } else {
                val candidates = units.filter { it.isAutoAppRootCandidate }
                val hasLibrary = units.any { io.mazewall.sbob.core.XrayArtifactRole.LIBRARY in it.roles }
                if (candidates.isNotEmpty() && hasLibrary) candidates else emptyList()
            }
        if (!explicitMode && autoAppUnits.isEmpty()) {
            return PassResult(reports, emptyList(), gap = null)
        }
        val merged = mergeUnits(units, pinnedTarget)
        val hierarchy = HierarchyIndex(merged.universe, jdkIndex, sinkCatalog)
        val (roots, effectivePrefixes) =
            if (explicitMode) {
                collectRoots(normalizedEntry, normalizedPrefixes, merged.universe, hierarchy) to normalizedPrefixes
            } else {
                collectAutoRoots(autoAppUnits, merged, hierarchy)
            }
        val initialInstantiated = collectInitialInstantiated(roots, hierarchy)
        val outcome =
            RtaCallGraphEngine.analyzeSinglePassRaw(
                universe = merged.universe,
                jdkIndex = jdkIndex,
                sinkCatalog = sinkCatalog,
                roots = roots,
                initialInstantiated = initialInstantiated,
                hierarchy = hierarchy,
            )
        val reachedEffectsByUnit = collectReachedEffectsByUnit(outcome, merged.classToUnitId)
        val annotated =
            reports.map { report ->
                annotateArtifact(report, outcome, hierarchy, reachedEffectsByUnit[report.id].orEmpty())
            }
        val sliceNote =
            if (pinnedTarget != null) {
                "MR-JAR target pinned to JDK $pinnedTarget"
            } else {
                "unpinned MR-JARs use the highest applicable version slice per artifact"
            }
        val leadNote =
            if (explicitMode) {
                "App-reachability RTA"
            } else {
                "Auto-detected app-reachability RTA from ${autoAppUnits.joinToString(", ") { it.id }}"
            }
        val gap =
            XrayGuaranteeGap(
                code = XrayGuaranteeGapCode.APP_REACHABILITY_APPROXIMATE,
                severity = XrayGuaranteeGapSeverity.LIMITATION,
                subject = "<scan>",
                why =
                    "$leadNote seeded ${roots.size} root method(s) across ${units.size} artifact(s) " +
                        "($sliceNote; duplicate classes use first-wins shadowing in scan order).",
                whatCannotBeGuaranteed =
                    "PRESENT_IN_JAR_ONLY classifications rely on static Rapid Type Analysis and may miss reflection, " +
                        "dependency injection, ServiceLoader, framework proxy, or native-to-Java entrypoints, " +
                        "and may differ from runtime classpath order for colliding classes or other MR-JAR versions.",
            )
        return PassResult(annotated, effectivePrefixes, gap)
    }

    private fun collectAutoRoots(
        autoAppUnits: List<XrayArtifactLoader.LoadedArtifactUnit>,
        merged: MergedScanUniverse,
        hierarchy: HierarchyIndex,
    ): Pair<Set<MethodSignature>, List<String>> {
        val autoUnitIds = autoAppUnits.map { it.id }.toSet()
        val roots = sortedSetOf<MethodSignature>()
        val rawPackages = TreeSet<String>()
        for (cls in merged.universe.allClassNames) {
            if (merged.classToUnitId[cls] in autoUnitIds) {
                addNonAbstractMethods(cls, hierarchy, roots)
                if ('/' in cls) rawPackages.add(cls.substringBeforeLast('/') + "/")
            }
        }
        for (unit in autoAppUnits) {
            addAutoStartClassRoot(unit, autoUnitIds, merged, hierarchy, rawPackages, roots)
        }
        return roots to collapsePackagePrefixes(rawPackages)
    }

    private fun addAutoStartClassRoot(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        autoUnitIds: Set<String>,
        merged: MergedScanUniverse,
        hierarchy: HierarchyIndex,
        rawPackages: MutableSet<String>,
        roots: MutableSet<MethodSignature>,
    ) {
        val rawStart = unit.startClass ?: return
        val startClass =
            try {
                normalizeEntryClass(rawStart)
            } catch (_: SbobFailureException) {
                return
            }
        if ('/' in startClass) rawPackages.add(startClass.substringBeforeLast('/') + "/")
        if (merged.classToUnitId[startClass] !in autoUnitIds) {
            val mainSig = MethodSignature(startClass, "main", "([Ljava/lang/String;)V")
            if (isConcreteMethod(hierarchy, mainSig)) {
                roots.add(mainSig)
            }
        }
    }

    private fun collapsePackagePrefixes(raw: Set<String>): List<String> {
        val collapsed = mutableListOf<String>()
        for (prefix in raw) {
            if (collapsed.none { prefix.startsWith(it) }) {
                collapsed.add(prefix)
            }
        }
        return collapsed
    }

    internal fun normalizePackagePrefixes(rawPrefixes: List<String>): List<String> {
        val normalized = TreeSet<String>()
        for (raw in rawPrefixes) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) {
                failConfig("appPackagePrefixes must not contain blank entries")
            }
            validateIdentifierSafety(trimmed, "appPackagePrefixes")
            val slashed = trimmed.replace('.', '/')
            if (slashed.startsWith('/')) {
                failConfig("appPackagePrefixes entry '$raw' must not start with '/' or '.'")
            }
            val withoutTrailing = slashed.trimEnd('/')
            if (withoutTrailing.isEmpty()) {
                failConfig("appPackagePrefixes entry '$raw' must not resolve to empty prefix")
            }
            validatePathSegments(withoutTrailing, raw, "appPackagePrefixes")
            normalized.add("$withoutTrailing/")
        }
        return normalized.toList()
    }

    internal fun normalizeEntryClass(rawEntry: String): String {
        val trimmed = rawEntry.trim()
        if (trimmed.isEmpty()) {
            failConfig("entryClass must not be blank")
        }
        validateIdentifierSafety(trimmed, "entryClass")
        val slashed = trimmed.replace('.', '/')
        if (slashed.startsWith('/') || slashed.endsWith('/')) {
            failConfig("entryClass '$rawEntry' must not start or end with '/' or '.'")
        }
        validatePathSegments(slashed, rawEntry, "entryClass")
        return slashed
    }

    private fun validateIdentifierSafety(
        value: String,
        optionName: String,
    ) {
        if (value.any(MarkdownSanitizer::isControlOrBidiChar)) {
            failConfig("$optionName must not contain control or BiDi characters")
        }
        if (value.any(Char::isWhitespace)) {
            failConfig("$optionName must not contain whitespace: '$value'")
        }
        if (value.any { it in forbiddenPrefixChars }) {
            failConfig("$optionName contains unsupported character: '$value'")
        }
    }

    private fun validatePathSegments(
        slashed: String,
        raw: String,
        optionName: String,
    ) {
        for (segment in slashed.split('/')) {
            if (segment.isEmpty() || segment == "." || segment == "..") {
                failConfig("$optionName entry '$raw' contains invalid path segment")
            }
        }
    }

    private fun mergeUnits(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        pinnedTarget: Int?,
    ): MergedScanUniverse {
        val classBytes = LinkedHashMap<String, ByteArray>()
        val classToUnitId = LinkedHashMap<String, String>()
        val allClasses = TreeSet<String>()
        for (unit in units) {
            val sliced = selectMergedSlice(unit, pinnedTarget)
            for (cls in sliced.allClassNames) {
                val bytes = sliced.findClassBytes(cls) ?: continue
                if (classBytes.putIfAbsent(cls, bytes) == null) {
                    classToUnitId[cls] = unit.id
                    allClasses.add(cls)
                }
            }
        }
        val identity =
            UniverseIdentity(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                packagingLayout = PackagingLayout.CLASSPATH_DIR,
                jarName = "<xray-app-reachability>",
                mainAttributes = emptyMap(),
                canonicalContentSha256 = ZERO_SHA256,
                unsealedArchiveSha256 = ZERO_SHA256,
                isSignedOuterJar = false,
            )
        val index =
            UniverseIndex(
                appClassNames = allClasses,
                libraryClassNames = emptySet(),
                loaderClassNames = emptySet(),
                classBytesByName = classBytes,
                resourcesByPath = emptyMap(),
                nativeLibraryEntries = emptyList(),
            )
        return MergedScanUniverse(SnapshotUniverse(identity, index), classToUnitId)
    }

    private fun selectMergedSlice(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        pinnedTarget: Int?,
    ): SnapshotUniverse {
        val targetFeature =
            when {
                !unit.isMultiRelease || unit.applicableMrVersions.isEmpty() -> null
                pinnedTarget != null -> pinnedTarget
                else -> unit.applicableMrVersions.maxOrNull()
            }
        return if (targetFeature != null) unit.universe.withMultiReleaseTarget(targetFeature) else unit.universe
    }

    private fun collectRoots(
        normalizedEntry: String?,
        normalizedPrefixes: List<String>,
        merged: SnapshotUniverse,
        hierarchy: HierarchyIndex,
    ): Set<MethodSignature> {
        val roots = sortedSetOf<MethodSignature>()
        if (normalizedEntry != null) {
            if (hierarchy.modelOf(normalizedEntry) == null) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_INPUT,
                    "Entry class '$normalizedEntry' not found in scanned artifacts",
                )
            }
            val mainSig = MethodSignature(normalizedEntry, "main", "([Ljava/lang/String;)V")
            if (isConcreteMethod(hierarchy, mainSig)) {
                roots.add(mainSig)
            } else {
                addNonAbstractMethods(normalizedEntry, hierarchy, roots)
            }
            return roots
        }
        val appClasses =
            merged.allClassNames.filter { cls ->
                normalizedPrefixes.any { prefix -> cls.startsWith(prefix) }
            }
        for (cls in appClasses) {
            val mainSig = MethodSignature(cls, "main", "([Ljava/lang/String;)V")
            if (isConcreteMethod(hierarchy, mainSig)) {
                roots.add(mainSig)
            }
        }
        if (roots.isEmpty()) {
            for (cls in appClasses) {
                addNonAbstractMethods(cls, hierarchy, roots)
            }
        }
        return roots
    }

    private fun addNonAbstractMethods(
        cls: String,
        hierarchy: HierarchyIndex,
        roots: MutableSet<MethodSignature>,
    ) {
        for (sig in hierarchy.methodSignaturesForClass(cls)) {
            if (isConcreteMethod(hierarchy, sig)) {
                roots.add(sig)
            }
        }
    }

    private fun isConcreteMethod(
        hierarchy: HierarchyIndex,
        sig: MethodSignature,
    ): Boolean {
        val model = hierarchy.findMethod(sig) ?: return false
        return (model.flags().flagsMask() and ClassFile.ACC_ABSTRACT) == 0
    }

    private fun collectInitialInstantiated(
        roots: Set<MethodSignature>,
        hierarchy: HierarchyIndex,
    ): Set<String> {
        val instantiated = TreeSet<String>()
        for (root in roots) {
            val methodFlags = hierarchy.findMethod(root)?.flags()?.flagsMask()
            val classFlags = hierarchy.modelOf(root.owner)?.flags()?.flagsMask()
            val isConcreteInstanceOwner =
                methodFlags != null &&
                    (methodFlags and ClassFile.ACC_STATIC) == 0 &&
                    classFlags != null &&
                    (classFlags and (ClassFile.ACC_ABSTRACT or ClassFile.ACC_INTERFACE)) == 0
            if (isConcreteInstanceOwner) {
                instantiated.add(root.owner)
            }
        }
        return instantiated
    }

    private fun collectReachedEffectsByUnit(
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        classToUnitId: Map<String, String>,
    ): Map<String, Set<JvmEffect>> {
        val byUnit = HashMap<String, MutableSet<JvmEffect>>()
        for (site in outcome.phaseASinkSites) {
            val unitId = classToUnitId[site.caller.owner] ?: continue
            byUnit.computeIfAbsent(unitId) { sortedSetOf() }.addAll(site.effectiveEffects)
        }
        for ((method, fx) in outcome.phaseBMethodEffects) {
            val unitId = classToUnitId[method.owner] ?: continue
            byUnit.computeIfAbsent(unitId) { sortedSetOf() }.addAll(fx)
        }
        return byUnit
    }

    private fun annotateArtifact(
        report: XrayArtifactReport,
        outcome: RtaCallGraphEngine.AnalysisOutcome,
        hierarchy: HierarchyIndex,
        reachedEffects: Set<JvmEffect>,
    ): XrayArtifactReport {
        val appReachableEffects = report.effects.filterTo(sortedSetOf()) { it in reachedEffects }
        val reachedMethods = outcome.callGraph.phaseAMethods
        val annotatedWitnesses =
            report.witnesses.map { witness ->
                annotateWitness(witness, reachedMethods, outcome.callGraph, hierarchy)
            }
        return report.copy(
            witnesses = annotatedWitnesses,
            appReachableEffects = appReachableEffects,
        )
    }

    private fun annotateWitness(
        witness: XrayWitness,
        reachedMethods: Set<MethodSignature>,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        hierarchy: HierarchyIndex,
    ): XrayWitness {
        val callerSig = MethodSignature.parseOrNull(witness.caller)
        return when {
            callerSig == null -> witness
            callerSig !in reachedMethods -> witness.copy(reachability = XrayReachability.PRESENT_IN_JAR_ONLY)
            else -> annotateReachableWitness(witness, callerSig, callGraph, hierarchy)
        }
    }

    private fun annotateReachableWitness(
        witness: XrayWitness,
        callerSig: MethodSignature,
        callGraph: RtaCallGraphEngine.RtaCallGraphView,
        hierarchy: HierarchyIndex,
    ): XrayWitness {
        val fullChain = callGraph.witnessPath(callerSig)
        if (fullChain.isEmpty()) {
            return witness.copy(reachability = XrayReachability.APP_REACHABLE)
        }
        val fullLocations = callGraph.witnessHopLocations(callerSig, hierarchy)
        // Keep the tail closest to the sink so the deepest app-package crossing frame is preserved.
        val cappedChain = if (fullChain.size > MAX_CALL_CHAIN_FRAMES) fullChain.takeLast(MAX_CALL_CHAIN_FRAMES) else fullChain
        val rawLocs = if (fullLocations.size > MAX_CALL_CHAIN_FRAMES) fullLocations.takeLast(MAX_CALL_CHAIN_FRAMES) else fullLocations
        val cappedLocs = rawLocs.toMutableList()
        if (cappedLocs.size == cappedChain.size && cappedLocs.isNotEmpty()) {
            cappedLocs[cappedLocs.lastIndex] = buildLeafLocation(witness, callerSig, hierarchy)
        }
        return witness.copy(
            callChain = cappedChain,
            reachability = XrayReachability.APP_REACHABLE,
            callChainLocations = cappedLocs,
        )
    }

    private fun buildLeafLocation(
        witness: XrayWitness,
        callerSig: MethodSignature,
        hierarchy: HierarchyIndex,
    ): String? {
        val sourceFile =
            witness.sourceFile?.takeIf(XrayReportRenderer::isSafeSourceFileName)
                ?: hierarchy.sourceFileOf(callerSig.owner)
                ?: return null
        val line = witness.lineNumber?.takeIf { it > 0 }
        return if (line != null) "$sourceFile:$line" else sourceFile
    }

    private fun failConfig(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
}
