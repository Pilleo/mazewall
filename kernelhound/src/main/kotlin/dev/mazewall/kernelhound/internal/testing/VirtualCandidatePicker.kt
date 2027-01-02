package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

internal class VirtualCandidate<E>(
    val carrierName: String?,
    val entry: E,
)

internal class MatchedThread<E>(
    val entry: E,
    val preCapturedStack: List<StackTraceElement>? = null,
)

internal class SelectedCandidate<E>(
    val candidate: VirtualCandidate<E>,
    val preCapturedStack: List<StackTraceElement>?,
    val sampledScore: Int? = null,
    val ambiguousTie: Boolean = false,
)

internal object VirtualCandidatePicker {
    internal const val CANDIDATE_PROBE_TIMEOUT_MS = 15L

    fun <E> claimUnmappedCarrierMatch(
        tid: Int,
        osName: String?,
        candidates: List<VirtualCandidate<E>>,
        captureStack: Boolean,
        carriers: ActiveTaskRegistry.CarrierDirectory,
        threadOf: (E) -> Thread?,
        stackSampler: (Thread?, Long) -> List<StackTraceElement>,
    ): MatchedThread<E>? {
        val matching = candidates.filter { matchesUnmappedCarrier(it, tid, osName, carriers) }
        if (matching.isEmpty()) return null
        val selected = selectUnmappedCandidate(matching, osName, carriers, threadOf, stackSampler)
        maybeRecordCarrier(tid, osName, matching.size, selected, carriers)
        return MatchedThread(selected.candidate.entry, if (captureStack) selected.preCapturedStack else null)
    }

    fun <E> matchesUnmappedCarrier(
        candidate: VirtualCandidate<E>,
        tid: Int,
        osName: String?,
        carriers: ActiveTaskRegistry.CarrierDirectory,
    ): Boolean {
        val carrier = candidate.carrierName ?: return false
        val prefixOk = osName == null || carrier.startsWith(osName) || osName.startsWith(carrier)
        val mappedTid = carriers.tidFor(carrier)
        return prefixOk && (mappedTid == null || mappedTid == tid)
    }

    fun <E> selectMostActiveCandidate(
        candidates: List<VirtualCandidate<E>>,
        threadOf: (E) -> Thread?,
        stackSampler: (Thread?, Long) -> List<StackTraceElement> = LiveStackCorrelator::captureStackTrace,
    ): SelectedCandidate<E> {
        var best: SelectedCandidate<E>? = null
        var bestScore = -1
        var tiedCount = 0
        for (candidate in candidates) {
            val stack = stackSampler(threadOf(candidate.entry), CANDIDATE_PROBE_TIMEOUT_MS)
            val score = ActiveTaskRegistry.VirtualStackScoring.stackActivityScore(stack)
            if (score > bestScore) {
                bestScore = score
                best = SelectedCandidate(candidate, stack, score, ambiguousTie = false)
                tiedCount = 1
            } else if (score == bestScore) {
                tiedCount++
            }
        }
        return when {
            best == null -> SelectedCandidate(candidates.first(), emptyList(), null, ambiguousTie = candidates.size > 1)
            tiedCount > 1 -> SelectedCandidate(best.candidate, best.preCapturedStack, best.sampledScore, ambiguousTie = true)
            else -> best
        }
    }

    private fun <E> selectUnmappedCandidate(
        matching: List<VirtualCandidate<E>>,
        osName: String?,
        carriers: ActiveTaskRegistry.CarrierDirectory,
        threadOf: (E) -> Thread?,
        stackSampler: (Thread?, Long) -> List<StackTraceElement>,
    ): SelectedCandidate<E> {
        if (matching.size > 1) return selectMostActiveCandidate(matching, threadOf, stackSampler)
        val single = matching.first()
        val carrier = single.carrierName
        if (carrier == null || !isTruncatedPrefix(carrier, osName) || carriers.tidFor(carrier) != null) {
            return SelectedCandidate(single, null, null)
        }
        val stack = stackSampler(threadOf(single.entry), CANDIDATE_PROBE_TIMEOUT_MS)
        return SelectedCandidate(single, stack, ActiveTaskRegistry.VirtualStackScoring.stackActivityScore(stack))
    }

    private fun <E> maybeRecordCarrier(
        tid: Int,
        osName: String?,
        matchCount: Int,
        selected: SelectedCandidate<E>,
        carriers: ActiveTaskRegistry.CarrierDirectory,
    ) {
        val carrier = selected.candidate.carrierName ?: return
        if (osName == null) return
        if (osName == carrier) {
            if (!selected.ambiguousTie) {
                carriers.record(tid, carrier)
            }
        } else if (
            matchCount == 1 &&
            selected.sampledScore == ActiveTaskRegistry.VirtualStackScoring.SCORE_NATIVE_SYSCALL &&
            isTruncatedPrefix(carrier, osName)
        ) {
            val _ = carriers.recordIfUnmapped(tid, carrier)
        }
    }

    private fun isTruncatedPrefix(
        carrierName: String,
        osName: String?,
    ): Boolean =
        osName != null &&
            osName.length == LiveStackCorrelator.LINUX_COMM_MAX_LEN &&
            carrierName.length > osName.length &&
            carrierName.startsWith(osName)
}

internal fun <S> hasLiveAncestor(
    scopes: Map<Long, S>,
    startParentId: Long,
    isClosed: (S) -> Boolean,
    parentOf: (S) -> Long,
): Boolean {
    var cur = startParentId
    while (cur != 0L) {
        val ancestor = scopes[cur] ?: return false
        if (!isClosed(ancestor)) return true
        val next = parentOf(ancestor)
        cur = if (next == cur) 0L else next
    }
    return false
}
