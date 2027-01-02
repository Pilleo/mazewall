@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.StackFrameDetail
import dev.mazewall.profiler.api.TraceEvent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.file.Path
import java.util.Locale

private val diffJson = Json {
    prettyPrint = true
    encodeDefaults = true
}

internal enum class CorridorDiffKind {
    UNCHANGED,
    ADDED,
    REMOVED,
    SCOPE_NARROWED,
    SCOPE_WIDENED,
    SCOPE_SHIFTED,
    ENTRY_CHANGED,
    UNMEDIATED_DRIFT,
}

@Serializable
internal data class CorridorDiffItemDto(
    val kind: String,
    val route: String? = null,
    val frames: List<String> = emptyList(),
    val baselineAccess: String? = null,
    val candidateAccess: String? = null,
    val baselinePrefixes: List<String> = emptyList(),
    val candidatePrefixes: List<String> = emptyList(),
    val detail: String,
)

@Serializable
internal data class CorridorDiffReportDto(
    val mode: String,
    val gateTriggered: Boolean,
    val items: List<CorridorDiffItemDto>,
)

internal data class CorridorDiffItem(
    val kind: CorridorDiffKind,
    val route: LiveCorridorRoute? = null,
    val frames: List<LiveCorridorFrame> = emptyList(),
    val baselineAccess: LiveCorridorAccess? = null,
    val candidateAccess: LiveCorridorAccess? = null,
    val baselinePrefixes: List<String> = emptyList(),
    val candidatePrefixes: List<String> = emptyList(),
    val detail: String,
) {
    fun toDto(): CorridorDiffItemDto =
        CorridorDiffItemDto(
            kind = kind.name,
            route = route?.name,
            frames = frames.map(::formatFrame),
            baselineAccess = baselineAccess?.name,
            candidateAccess = candidateAccess?.name,
            baselinePrefixes = baselinePrefixes,
            candidatePrefixes = candidatePrefixes,
            detail = detail,
        )
}

internal data class CorridorDiffGates(
    val failOnExpansion: Boolean = false,
    val failOnAdditions: Boolean = false,
    val failOnWriteAdditions: Boolean = false,
    val failOnUnmediatedDrift: Boolean = false,
)

internal data class CorridorDiffReport(
    val mode: String,
    val items: List<CorridorDiffItem>,
    val gates: CorridorDiffGates,
) {
    val gateTriggered: Boolean
        get() = evaluateGates(items, gates)

    fun toJson(): String =
        diffJson.encodeToString(
            CorridorDiffReportDto(
                mode = mode,
                gateTriggered = gateTriggered,
                items = items.map(CorridorDiffItem::toDto),
            ),
        )

    fun formatText(): String =
        buildString {
            val status = if (gateTriggered) "FAILED" else "OK"
            appendLine("=== CORRIDOR DIFF ($mode): $status ===")
            val counts = items.groupingBy { it.kind }.eachCount()
            val summary = CorridorDiffKind.entries.mapNotNull { k -> counts[k]?.let { "${k.name}=$it" } }.joinToString(" ")
            appendLine("summary: ${summary.ifEmpty { "none" }}")
            for (item in items) {
                val routeTag = item.route?.let { "route=${it.name} " }.orEmpty()
                appendLine("  - ${item.kind} ${routeTag}${item.detail}")
            }
        }
}

private data class CorridorKey(
    val route: LiveCorridorRoute,
    val frames: List<LiveCorridorFrame>,
)

/**
 * Capability-lattice directional diff between two [LiveCorridorPlan]s or between
 * a baseline [LiveCorridorPlan] and an observed staging [ProfileDocument].
 */
internal object CorridorDiffAnalyzer {
    private const val MAX_OBSERVED_FRAMES = 16
    private const val O_APPEND = 0x400L
    private const val O_TRUNC = 0x200L
    private val OPEN_SYSCALL_NAMES = setOf("OPEN", "OPENAT")

    fun diffPlans(
        baseline: LiveCorridorPlan,
        candidate: LiveCorridorPlan,
        gates: CorridorDiffGates = CorridorDiffGates(),
    ): CorridorDiffReport {
        val items = ArrayList<CorridorDiffItem>()
        if (baseline.entry != candidate.entry) {
            items.add(
                CorridorDiffItem(
                    kind = CorridorDiffKind.ENTRY_CHANGED,
                    detail = "entry ${formatFrame(baseline.entry)} -> ${formatFrame(candidate.entry)}",
                ),
            )
        }
        val baseMap = baseline.corridors.associateBy { CorridorKey(it.route, it.frames) }
        val candMap = candidate.corridors.associateBy { CorridorKey(it.route, it.frames) }
        val allKeys =
            (baseMap.keys + candMap.keys).sortedWith(
                compareBy<CorridorKey> { it.route.name }
                    .thenBy { key -> key.frames.joinToString("->") { formatFrame(it) } },
            )
        for (key in allKeys) {
            val baseEntry = baseMap[key]
            val candEntry = candMap[key]
            items.add(
                when {
                    baseEntry == null && candEntry != null ->
                        CorridorDiffItem(
                            kind = CorridorDiffKind.ADDED,
                            route = key.route,
                            frames = key.frames,
                            candidateAccess = candEntry.access,
                            candidatePrefixes = candEntry.pathPrefixes,
                            detail = "added access=${candEntry.access} prefixes=${formatPrefixes(candEntry.pathPrefixes)}",
                        )
                    baseEntry != null && candEntry == null ->
                        CorridorDiffItem(
                            kind = CorridorDiffKind.REMOVED,
                            route = key.route,
                            frames = key.frames,
                            baselineAccess = baseEntry.access,
                            baselinePrefixes = baseEntry.pathPrefixes,
                            detail = "removed access=${baseEntry.access} prefixes=${formatPrefixes(baseEntry.pathPrefixes)}",
                        )
                    baseEntry != null && candEntry != null -> classifyMatched(key, baseEntry, candEntry)
                    else -> error("unreachable")
                },
            )
        }
        return CorridorDiffReport(mode = "plan-vs-plan", items = items, gates = gates)
    }

    fun diffPlanVsProfile(
        baseline: LiveCorridorPlan,
        document: ProfileDocument,
        pinnedJars: List<PinnedJarSpec>,
        readRoot: Path?,
        writeRoot: Path?,
        gates: CorridorDiffGates = CorridorDiffGates(),
    ): CorridorDiffReport {
        val items = ArrayList<CorridorDiffItem>()
        val unmediated = linkedSetOf<String>()
        val baseByKey = baseline.corridors.associateBy { CorridorKey(it.route, it.frames) }
        val normRead = readRoot?.toAbsolutePath()?.normalize()
        val normWrite = writeRoot?.toAbsolutePath()?.normalize()

        LiveCorridorClassIndex(pinnedJars).use { index ->
            for ((event, traces) in document.behavior.stackProfile) {
                processProfileEvent(event, traces, baseByKey, baseline.entry, normRead, normWrite, index, items, unmediated)
            }
        }
        for (syscall in unmediated.sorted()) {
            items.add(
                CorridorDiffItem(
                    kind = CorridorDiffKind.UNMEDIATED_DRIFT,
                    detail = "observed unmediated syscall $syscall",
                ),
            )
        }
        return CorridorDiffReport(mode = "plan-vs-profile", items = items, gates = gates)
    }

    private fun processProfileEvent(
        event: TraceEvent,
        traces: List<Array<StackTraceElement>>,
        baseByKey: Map<CorridorKey, LiveCorridorEntry>,
        entry: LiveCorridorFrame,
        normRead: Path?,
        normWrite: Path?,
        index: LiveCorridorClassIndex,
        items: MutableList<CorridorDiffItem>,
        unmediated: MutableSet<String>,
    ) {
        val syscall = event.syscallName.uppercase(Locale.ROOT)
        if (syscall !in OPEN_SYSCALL_NAMES) {
            unmediated.add(syscall)
            return
        }
        val openEvent = event as? TraceEvent.Open ?: return
        val observedPath = openEvent.paths.firstOrNull { it.isNotBlank() } ?: return
        val observedAccess = classifyObservedOpenAccess(openEvent.flags)
        val relPath = relativizeForAccess(observedPath, observedAccess, normRead, normWrite)
        for (trace in traces) {
            val details = event.stackFrameDetails?.takeIf { it.size == trace.size }
            evaluateObservedTrace(baseByKey, entry, trace, details, observedAccess, observedPath, relPath, index)
                ?.let(items::add)
        }
    }

    private fun evaluateObservedTrace(
        baseByKey: Map<CorridorKey, LiveCorridorEntry>,
        entry: LiveCorridorFrame,
        trace: Array<StackTraceElement>,
        details: List<StackFrameDetail>?,
        observedAccess: LiveCorridorAccess,
        rawPath: String,
        relPath: String?,
        index: LiveCorridorClassIndex,
    ): CorridorDiffItem? {
        val route = trace.firstOrNull()?.let { matchBoundaryRoute(it, details?.get(0)?.descriptor) } ?: return null
        val matchingEntry =
            baseByKey.entries
                .firstOrNull { (key, _) ->
                    key.route == route && traceMatchesFrames(trace, details, key.frames, index)
                }?.value
        return when {
            matchingEntry == null -> {
                val reachesEntry =
                    trace.any { it.className == entry.owner && it.methodName == entry.name }
                if (!reachesEntry) return null
                CorridorDiffItem(
                    kind = CorridorDiffKind.ADDED,
                    route = route,
                    frames =
                        trace
                            .take(MAX_OBSERVED_FRAMES)
                            .mapIndexed { idx, frame ->
                                LiveCorridorFrame(
                                    owner = frame.className,
                                    name = frame.methodName,
                                    descriptor = details?.getOrNull(idx)?.descriptor ?: "(unknown)V",
                                )
                            },
                    candidateAccess = observedAccess,
                    candidatePrefixes = listOf(relPath ?: rawPath),
                    detail = "observed new corridor access=$observedAccess path=${relPath ?: rawPath}",
                )
            }
            relPath == null ->
                CorridorDiffItem(
                    kind = CorridorDiffKind.SCOPE_WIDENED,
                    route = matchingEntry.route,
                    frames = matchingEntry.frames,
                    baselineAccess = matchingEntry.access,
                    candidateAccess = observedAccess,
                    baselinePrefixes = matchingEntry.pathPrefixes,
                    candidatePrefixes = listOf(rawPath),
                    detail = "observed open outside configured root: access=$observedAccess path=$rawPath",
                )
            accessRank(matchingEntry.access) < accessRank(observedAccess) ||
                !prefixListAllows(matchingEntry.pathPrefixes, relPath) ->
                CorridorDiffItem(
                    kind = CorridorDiffKind.SCOPE_WIDENED,
                    route = matchingEntry.route,
                    frames = matchingEntry.frames,
                    baselineAccess = matchingEntry.access,
                    candidateAccess = observedAccess,
                    baselinePrefixes = matchingEntry.pathPrefixes,
                    candidatePrefixes = listOf(relPath),
                    detail =
                        "observed access=$observedAccess path=$relPath exceeds baseline " +
                            "access=${matchingEntry.access} prefixes=${formatPrefixes(matchingEntry.pathPrefixes)}",
                )
            else ->
                CorridorDiffItem(
                    kind = CorridorDiffKind.UNCHANGED,
                    route = matchingEntry.route,
                    frames = matchingEntry.frames,
                    baselineAccess = matchingEntry.access,
                    candidateAccess = observedAccess,
                    baselinePrefixes = matchingEntry.pathPrefixes,
                    candidatePrefixes = listOf(relPath),
                    detail = "covered by baseline access=${matchingEntry.access} path=$relPath",
                )
        }
    }

    private fun traceMatchesFrames(
        trace: Array<StackTraceElement>,
        details: List<StackFrameDetail>?,
        frames: List<LiveCorridorFrame>,
        index: LiveCorridorClassIndex,
    ): Boolean =
        trace.size >= frames.size &&
            frames.indices.all { i ->
                frameMatchesAt(trace[i], details?.getOrNull(i)?.descriptor, frames[i], i > 0, index)
            }

    private fun frameMatchesAt(
        observed: StackTraceElement,
        rawDescriptor: String?,
        expected: LiveCorridorFrame,
        verifyInIndex: Boolean,
        index: LiveCorridorClassIndex,
    ): Boolean {
        val observedDesc = rawDescriptor?.takeIf { it.isNotBlank() }
        val nameMatches = observed.className == expected.owner && observed.methodName == expected.name
        val descriptorMatches = observedDesc == null || observedDesc == expected.descriptor
        val indexMatches =
            observedDesc != null ||
                !verifyInIndex ||
                (index.lookup(expected.owner) as? ClassLookup.Found)
                    ?.info
                    ?.methods
                    ?.any { it.name == expected.name && it.descriptor == expected.descriptor } == true
        return nameMatches && descriptorMatches && indexMatches
    }

    private fun matchBoundaryRoute(
        frame: StackTraceElement,
        descriptor: String?,
    ): LiveCorridorRoute? =
        LiveCorridorRoute.entries.firstOrNull { route ->
            val boundary = route.boundaryFrame()
            frame.className == boundary.owner &&
                frame.methodName == boundary.name &&
                (descriptor == null || descriptor == boundary.descriptor)
        }

    private fun classifyObservedOpenAccess(flags: Long): LiveCorridorAccess =
        when {
            !LinuxOpenFlags.isWrite(flags) -> LiveCorridorAccess.READ
            (flags and O_APPEND) != 0L && (flags and O_TRUNC) == 0L -> LiveCorridorAccess.APPEND_ONLY
            else -> LiveCorridorAccess.WRITE
        }

    private fun relativizeForAccess(
        rawPath: String,
        access: LiveCorridorAccess,
        readRoot: Path?,
        writeRoot: Path?,
    ): String? {
        val normalized =
            try {
                Path.of(rawPath).toAbsolutePath().normalize()
            } catch (_: java.nio.file.InvalidPathException) {
                return null
            }
        val root =
            when (access) {
                LiveCorridorAccess.READ -> readRoot ?: writeRoot
                LiveCorridorAccess.WRITE,
                LiveCorridorAccess.APPEND_ONLY,
                -> writeRoot ?: readRoot
            } ?: return normalized.toString().removePrefix("/")
        return if (normalized.startsWith(root) && normalized != root) {
            root.relativize(normalized).toString().replace('\\', '/')
        } else {
            null
        }
    }

    private fun classifyMatched(
        key: CorridorKey,
        baseEntry: LiveCorridorEntry,
        candEntry: LiveCorridorEntry,
    ): CorridorDiffItem {
        val oldSubsumesNewAccess = accessRank(baseEntry.access) >= accessRank(candEntry.access)
        val newSubsumesOldAccess = accessRank(candEntry.access) >= accessRank(baseEntry.access)
        val oldSubsumesNewPrefix = prefixSetSubsumes(baseEntry.pathPrefixes, candEntry.pathPrefixes)
        val newSubsumesOldPrefix = prefixSetSubsumes(candEntry.pathPrefixes, baseEntry.pathPrefixes)
        val oldSubsumesNew = oldSubsumesNewAccess && oldSubsumesNewPrefix
        val newSubsumesOld = newSubsumesOldAccess && newSubsumesOldPrefix
        val kind =
            when {
                oldSubsumesNew && newSubsumesOld -> CorridorDiffKind.UNCHANGED
                oldSubsumesNew -> CorridorDiffKind.SCOPE_NARROWED
                newSubsumesOld -> CorridorDiffKind.SCOPE_WIDENED
                else -> CorridorDiffKind.SCOPE_SHIFTED
            }
        return CorridorDiffItem(
            kind = kind,
            route = key.route,
            frames = key.frames,
            baselineAccess = baseEntry.access,
            candidateAccess = candEntry.access,
            baselinePrefixes = baseEntry.pathPrefixes,
            candidatePrefixes = candEntry.pathPrefixes,
            detail =
                "access ${baseEntry.access}->${candEntry.access} " +
                    "prefixes ${formatPrefixes(baseEntry.pathPrefixes)}->${formatPrefixes(candEntry.pathPrefixes)}",
        )
    }

    internal fun accessRank(access: LiveCorridorAccess): Int =
        when (access) {
            LiveCorridorAccess.READ -> 0
            LiveCorridorAccess.APPEND_ONLY -> 1
            LiveCorridorAccess.WRITE -> 2
        }

    internal fun prefixSubsumes(
        pOld: String,
        pNew: String,
    ): Boolean = pOld == pNew || (pOld.endsWith('/') && pNew.startsWith(pOld))

    internal fun prefixSetSubsumes(
        oldPrefixes: List<String>,
        newPrefixes: List<String>,
    ): Boolean =
        when {
            oldPrefixes.isEmpty() -> true
            newPrefixes.isEmpty() -> false
            else -> newPrefixes.all { pNew -> oldPrefixes.any { pOld -> prefixSubsumes(pOld, pNew) } }
        }

    private fun prefixListAllows(
        prefixes: List<String>,
        relativePath: String,
    ): Boolean = prefixes.isEmpty() || prefixes.any { prefixSubsumes(it, relativePath) }

    private fun formatPrefixes(prefixes: List<String>): String = if (prefixes.isEmpty()) "<full-root>" else prefixes.joinToString(",")
}

private fun evaluateGates(
    items: List<CorridorDiffItem>,
    gates: CorridorDiffGates,
): Boolean {
    val expansionHit =
        (gates.failOnExpansion || gates.failOnAdditions) &&
            items.any {
                it.kind == CorridorDiffKind.ADDED ||
                    it.kind == CorridorDiffKind.SCOPE_WIDENED ||
                    it.kind == CorridorDiffKind.SCOPE_SHIFTED ||
                    it.kind == CorridorDiffKind.ENTRY_CHANGED
            }
    val writeHit =
        gates.failOnWriteAdditions &&
            items.any { item ->
                val cand = item.candidateAccess ?: return@any false
                val isWriteCapable = cand == LiveCorridorAccess.WRITE || cand == LiveCorridorAccess.APPEND_ONLY
                isWriteCapable &&
                    (
                        item.kind == CorridorDiffKind.ADDED ||
                            item.kind == CorridorDiffKind.SCOPE_WIDENED ||
                            item.kind == CorridorDiffKind.SCOPE_SHIFTED
                    )
            }
    val unmediatedHit = gates.failOnUnmediatedDrift && items.any { it.kind == CorridorDiffKind.UNMEDIATED_DRIFT }
    return expansionHit || writeHit || unmediatedHit
}
