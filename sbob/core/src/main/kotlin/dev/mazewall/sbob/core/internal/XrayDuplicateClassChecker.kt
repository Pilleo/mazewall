package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.schema.Sha256
import java.util.IdentityHashMap
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Detects cross-artifact duplicate classes with divergent bytecode SHA-256 digests across
 * effective Java feature targets so Maven-hijack/shadowing collisions surface as warnings.
 */
internal object XrayDuplicateClassChecker {
    private const val BASE_JAVA_FEATURE = 8
    private const val SHA_SHORT_LEN = 8
    private const val MIN_UNITS_FOR_COLLISION = 2

    data class DivergenceResult(
        val gap: XrayGuaranteeGap?,
        val collidingUnitIds: Set<String>,
    )

    fun check(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        pinnedTarget: Int?,
    ): DivergenceResult {
        if (units.size < MIN_UNITS_FOR_COLLISION) {
            return DivergenceResult(gap = null, collidingUnitIds = emptySet())
        }
        val targets = selectTargets(units, pinnedTarget)
        val digestCache = IdentityHashMap<ByteArray, String>()
        val sliceByUnit = Array(units.size) { idx -> resolveSlice(units[idx], targets.first()) }
        val seenDivergentClasses = HashSet<String>()
        val samplesByClass = TreeMap<String, String>()
        val collidingIds = TreeSet<String>()
        val firstTarget = targets.first()
        for (target in targets) {
            if (target != firstTarget) {
                advanceSlicesForTarget(units, sliceByUnit, target)
            }
            inspectTarget(units, sliceByUnit, digestCache, seenDivergentClasses, samplesByClass, collidingIds)
        }
        if (seenDivergentClasses.isEmpty()) {
            return DivergenceResult(gap = null, collidingUnitIds = emptySet())
        }
        val hasShadedUnit = units.any { it.id in collidingIds && it.embeddedCoordinates.size > 1 }
        val shadingNote =
            if (hasShadedUnit) {
                " One or more colliding artifacts contain multiple embedded Maven coordinates (possible unrelocated shading)."
            } else {
                ""
            }
        val gap =
            XrayGuaranteeGap(
                code = XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
                severity = XrayGuaranteeGapSeverity.WARNING,
                subject = "<scan>",
                why = "${seenDivergentClasses.size} class(es) appear in multiple artifacts with divergent bytecode SHA-256 digests.$shadingNote",
                whatCannotBeGuaranteed =
                    "JVM classpath loading order determines which divergent class definition executes; " +
                        "shadowed bytecode capabilities may differ from runtime behavior.",
                sampleWitnesses = samplesByClass.values.toList(),
            )
        return DivergenceResult(gap = gap, collidingUnitIds = collidingIds)
    }

    private fun advanceSlicesForTarget(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        sliceByUnit: Array<SnapshotUniverse>,
        target: Int,
    ) {
        for (idx in units.indices) {
            val unit = units[idx]
            if (unit.isMultiRelease && target in unit.applicableMrVersions) {
                sliceByUnit[idx] = unit.universe.withMultiReleaseTarget(target)
            }
        }
    }

    private fun selectTargets(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        pinnedTarget: Int?,
    ): List<Int> {
        if (pinnedTarget != null) {
            return listOf(pinnedTarget)
        }
        val targets = TreeSet<Int>()
        targets.add(BASE_JAVA_FEATURE)
        units.forEach { targets.addAll(it.applicableMrVersions) }
        return targets.toList()
    }

    private fun findDuplicateClassNames(slices: Array<SnapshotUniverse>): Set<String> {
        val seenOnce = HashSet<String>()
        val duplicateCandidates = HashSet<String>()
        for (slice in slices) {
            for (cls in slice.allClassNames) {
                if (!seenOnce.add(cls)) {
                    duplicateCandidates.add(cls)
                }
            }
        }
        return duplicateCandidates
    }

    private fun inspectTarget(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        slices: Array<SnapshotUniverse>,
        digestCache: IdentityHashMap<ByteArray, String>,
        seenDivergentClasses: MutableSet<String>,
        samplesByClass: TreeMap<String, String>,
        collidingIds: MutableSet<String>,
    ) {
        val duplicateCandidates = findDuplicateClassNames(slices)
        if (duplicateCandidates.isEmpty()) {
            return
        }
        val firstBytesByClass = HashMap<String, ByteArray>(duplicateCandidates.size)
        val divergentClasses = TreeSet<String>()
        for (slice in slices) {
            val sliceClasses = slice.allClassNames
            for (cls in duplicateCandidates) {
                if (cls !in sliceClasses || cls in divergentClasses) continue
                val bytes = slice.findClassBytes(cls) ?: continue
                val first = firstBytesByClass.putIfAbsent(cls, bytes)
                if (first != null && !first.contentEquals(bytes)) {
                    divergentClasses.add(cls)
                }
            }
        }
        if (divergentClasses.isEmpty()) {
            return
        }
        recordDivergentClasses(units, slices, divergentClasses, digestCache, seenDivergentClasses, samplesByClass, collidingIds)
    }

    private fun recordDivergentClasses(
        units: List<XrayArtifactLoader.LoadedArtifactUnit>,
        slices: Array<SnapshotUniverse>,
        divergentClasses: Set<String>,
        digestCache: IdentityHashMap<ByteArray, String>,
        seenDivergentClasses: MutableSet<String>,
        samplesByClass: TreeMap<String, String>,
        collidingIds: MutableSet<String>,
    ) {
        val ownersByClass = TreeMap<String, MutableList<Pair<String, ByteArray>>>()
        for (idx in units.indices) {
            val unitId = units[idx].id
            val slice = slices[idx]
            for (cls in divergentClasses) {
                val bytes = slice.findClassBytes(cls) ?: continue
                ownersByClass.computeIfAbsent(cls) { mutableListOf() }.add(unitId to bytes)
            }
        }
        for ((cls, owners) in ownersByClass) {
            owners.forEach { (unitId, _) -> collidingIds.add(unitId) }
            seenDivergentClasses.add(cls)
            val shouldSample =
                cls !in samplesByClass &&
                    (samplesByClass.size < XrayArtifactLoader.MAX_SAMPLE_WITNESSES || cls < samplesByClass.lastKey())
            if (shouldSample) {
                val sorted =
                    owners
                        .map { (unitId, bytes) -> unitId to digestCache.getOrPut(bytes) { Sha256.hex(bytes) } }
                        .sortedBy { it.first }
                val first = sorted.first()
                val second = sorted.first { it.second != first.second }
                samplesByClass[cls] =
                    "$cls: ${first.first}(${first.second.take(SHA_SHORT_LEN)}) != ${second.first}(${second.second.take(SHA_SHORT_LEN)})"
                if (samplesByClass.size > XrayArtifactLoader.MAX_SAMPLE_WITNESSES) {
                    samplesByClass.pollLastEntry()
                }
            }
        }
    }

    private fun resolveSlice(
        unit: XrayArtifactLoader.LoadedArtifactUnit,
        target: Int,
    ): SnapshotUniverse =
        if (unit.isMultiRelease && unit.applicableMrVersions.isNotEmpty()) {
            unit.universe.withMultiReleaseTarget(target)
        } else {
            unit.universe
        }
}
