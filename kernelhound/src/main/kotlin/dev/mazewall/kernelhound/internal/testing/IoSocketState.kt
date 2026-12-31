package dev.mazewall.kernelhound.internal.testing

// @ref: docs/architecture/proposal-testing-profiler.md

internal enum class IoPhase {
    IDLE,
    WRITE_PHASE,
    READ_PHASE,
}

internal class PendingDbCommit(
    val fdKey: Long,
    val logicalThreadId: Long,
    val threadName: String,
    val isWriteLike: Boolean,
    val isReadLike: Boolean,
    val trackedInFlight: Boolean,
) {
    fun mergeRoles(
        write: Boolean,
        read: Boolean,
    ): PendingDbCommit =
        PendingDbCommit(
            fdKey = fdKey,
            logicalThreadId = logicalThreadId,
            threadName = threadName,
            isWriteLike = isWriteLike || write,
            isReadLike = isReadLike || read,
            trackedInFlight = trackedInFlight,
        )
}

internal class IoSocketState {
    private val lock = Any()
    private var phase: IoPhase = IoPhase.IDLE
    private var roundtrips: Int = 0
    private var ownerLogicalThreadId: Long = -1L
    private var ownerThreadName: String = ""
    private var inFlightCount: Int = 0

    fun enterInFlightAndCheckSharing(
        logicalThreadId: Long,
        threadName: String,
        concurrentInFlight: Int,
        checkSharing: Boolean,
        trackInFlight: Boolean,
        isOwnerTaskActive: (Long) -> Boolean,
    ): String? =
        synchronized(lock) {
            if (trackInFlight) inFlightCount++
            val observedInFlight = maxOf(concurrentInFlight, inFlightCount)
            sharingDetailLocked(logicalThreadId, threadName, observedInFlight, checkSharing, isOwnerTaskActive)
        }

    fun commitAccess(
        logicalThreadId: Long,
        threadName: String,
        isWriteLike: Boolean,
        isReadLike: Boolean,
        isOwnerTaskActive: (Long) -> Boolean,
    ) {
        synchronized(lock) {
            updateOwnershipAndPhaseLocked(logicalThreadId, threadName, isWriteLike, isReadLike, isOwnerTaskActive)
        }
    }

    fun recordAccess(
        logicalThreadId: Long,
        threadName: String,
        isWriteLike: Boolean,
        isReadLike: Boolean,
        concurrentInFlight: Int,
        checkSharing: Boolean,
        trackInFlight: Boolean,
        isOwnerTaskActive: (Long) -> Boolean,
    ): String? =
        synchronized(lock) {
            if (trackInFlight) inFlightCount++
            val observedInFlight = maxOf(concurrentInFlight, inFlightCount)
            val sharingDetail = sharingDetailLocked(logicalThreadId, threadName, observedInFlight, checkSharing, isOwnerTaskActive)
            updateOwnershipAndPhaseLocked(logicalThreadId, threadName, isWriteLike, isReadLike, isOwnerTaskActive)
            sharingDetail
        }

    fun decrementInFlight() {
        synchronized(lock) {
            if (inFlightCount > 0) inFlightCount--
        }
    }

    fun snapshotRoundtrips(): Int = synchronized(lock) { roundtrips }

    private fun sharingDetailLocked(
        logicalThreadId: Long,
        threadName: String,
        observedInFlight: Int,
        checkSharing: Boolean,
        isOwnerTaskActive: (Long) -> Boolean,
    ): String? {
        val ownerMismatch = ownerLogicalThreadId != -1L && logicalThreadId != -1L && ownerLogicalThreadId != logicalThreadId
        val canRotateSequentially =
            ownerMismatch &&
                observedInFlight <= 1 &&
                phase == IoPhase.READ_PHASE &&
                !isOwnerTaskActive(ownerLogicalThreadId)
        return when {
            !checkSharing -> null
            observedInFlight > 1 -> formatInFlightDetail(logicalThreadId, threadName, observedInFlight)
            ownerMismatch && !canRotateSequentially ->
                "DB socket shared across logical threads ${formatOwner(ownerLogicalThreadId, ownerThreadName)} " +
                    "and ${formatOwner(logicalThreadId, threadName)}"
            else -> null
        }
    }

    private fun formatInFlightDetail(
        logicalThreadId: Long,
        threadName: String,
        observedInFlight: Int,
    ): String {
        val currentDesc = formatOwner(logicalThreadId, threadName)
        return if (ownerLogicalThreadId != -1L && ownerLogicalThreadId != logicalThreadId) {
            "Concurrent in-flight syscalls ($observedInFlight) detected on shared DB socket across threads " +
                "${formatOwner(ownerLogicalThreadId, ownerThreadName)} and $currentDesc"
        } else {
            "Concurrent in-flight syscalls ($observedInFlight) detected on shared DB socket (thread $currentDesc)"
        }
    }

    private fun formatOwner(
        logicalThreadId: Long,
        threadName: String,
    ): String = if (threadName.isNotEmpty()) "'$threadName' (id=$logicalThreadId)" else "id=$logicalThreadId"

    private fun updateOwnershipAndPhaseLocked(
        logicalThreadId: Long,
        threadName: String,
        isWriteLike: Boolean,
        isReadLike: Boolean,
        isOwnerTaskActive: (Long) -> Boolean,
    ) {
        if (logicalThreadId != -1L) {
            val canRotate =
                ownerLogicalThreadId != -1L &&
                    ownerLogicalThreadId != logicalThreadId &&
                    inFlightCount == 0 &&
                    phase == IoPhase.READ_PHASE &&
                    !isOwnerTaskActive(ownerLogicalThreadId)
            if (ownerLogicalThreadId == -1L || canRotate) {
                ownerLogicalThreadId = logicalThreadId
                ownerThreadName = threadName
            }
        }
        if (isWriteLike) {
            phase = IoPhase.WRITE_PHASE
        } else if (isReadLike) {
            if (phase == IoPhase.WRITE_PHASE) roundtrips++
            phase = IoPhase.READ_PHASE
        }
    }
}
