package dev.mazewall.profiler.jvmtiebpf.attribution

import java.nio.file.Path

/** Producer-closure proof supplied by the lifecycle owner, never inferred from a quiet ring. */
internal enum class TierEProducerClosure {
    PROVEN,
    UNPROVEN,
}

/** Definition artifact paired with the session identity that is allowed to admit it. */
internal data class TierEDefinitionArtifact(
    val path: Path,
    val expectedSessionEpoch: SessionEpoch,
)

/** Immutable terminal outcome owned by one [TierECollectorRuntime]. */
internal data class TierECollectorRuntimeResult(
    val profile: TierEProfile,
    val metrics: TierECollectorServiceMetrics,
    val terminalReason: TierETerminalReason,
) {
    fun withUnavailableArtifact(): TierECollectorRuntimeResult =
        copy(
            profile = TierEProfile(
                profile.syscalls,
                profile.integrity.copy(artifactAdmissionFailures = profile.integrity.artifactAdmissionFailures + 1),
                profile.recoveredCoverage,
            ),
            terminalReason = TierETerminalReason.ARTIFACT_UNAVAILABLE,
        )

    fun withReusedProcessIdentity(): TierECollectorRuntimeResult = withUnavailableArtifact().copy(terminalReason = TierETerminalReason.PROCESS_IDENTITY_REUSED)

    fun withTerminalDeliveryFailure(): TierECollectorRuntimeResult =
        copy(
            profile = TierEProfile(
                profile.syscalls,
                profile.integrity.copy(terminalDeliveryFailures = profile.integrity.terminalDeliveryFailures + 1),
                profile.recoveredCoverage,
            ),
        )
}

internal enum class TierETerminalReason {
    COMPLETE,
    PRODUCER_CLOSURE_UNPROVEN,
    ARTIFACT_SESSION_MISMATCH,
    ARTIFACT_UNAVAILABLE,
    PROCESS_IDENTITY_REUSED,
}

/**
 * Production-facing lifecycle owner for a [TierEProfilerSession] and its dedicated collector.
 *
 * The runtime intentionally owns no attribution or dictionary logic. It only serializes start and
 * terminalization, verifies that a caller's definition artifact belongs to this session, and keeps
 * exactly one immutable terminal result.
 */
internal class TierECollectorRuntime(
    private val session: TierEProfilerSession,
    policy: TierECollectorLoopPolicy = TierECollectorLoopPolicy.CONTINUOUS,
    onResolved: (List<ResolvedSyscall>) -> Unit = {},
    stopJoinMillis: Long = DEFAULT_STOP_JOIN_MILLIS,
    receiptClock: TierECollectorClock? = null,
    threadFactory: (Runnable) -> Thread = { runnable ->
        Thread(runnable, "mazewall-tier-e-collector").apply { isDaemon = true }
    },
) : AutoCloseable {
    private val service = TierECollectorService(
        session = session,
        policy = policy,
        onResolved = onResolved,
        stopJoinMillis = stopJoinMillis,
        receiptClock = receiptClock,
        threadFactory = threadFactory,
    )

    private val stateLock = Any()
    private var state = TierECollectorRuntimeState.NEW
    private var terminalRequest: TierETerminalRequest? = null
    private var terminalResult: TierECollectorRuntimeResult? = null
    private var terminalFailure: Throwable? = null

    fun start() {
        synchronized(stateLock) {
            check(state == TierECollectorRuntimeState.NEW) { "Tier E collector runtime can only start once" }
            check(session.isCollectorStartable()) { "Tier E profiler session is not collecting" }
            state = TierECollectorRuntimeState.RUNNING
        }
        var started = false
        try {
            service.start()
            started = true
        } finally {
            if (!started) {
                synchronized(stateLock) { state = TierECollectorRuntimeState.TERMINAL }
            }
        }
    }

    fun finish(
        artifact: TierEDefinitionArtifact,
        producerClosure: TierEProducerClosure,
    ): TierECollectorRuntimeResult {
        val request = TierETerminalRequest(artifact, producerClosure)
        synchronized(stateLock) {
            terminalFailure?.let { throw it }
            terminalResult?.let { existing ->
                check(terminalRequest == request) { "Tier E collector runtime already has a different terminal request" }
                return existing
            }
            check(state == TierECollectorRuntimeState.RUNNING) {
                "Tier E collector runtime must be running before finish"
            }
            state = TierECollectorRuntimeState.TERMINAL
        }

        val artifactMatchesSession = artifact.expectedSessionEpoch == session.currentSessionEpoch()
        val completeLifecycle = producerClosure == TierEProducerClosure.PROVEN && artifactMatchesSession
        val profile = finalizeOnce { service.finish(artifact.path, producerClosed = completeLifecycle) }
        val reason = when {
            !artifactMatchesSession -> TierETerminalReason.ARTIFACT_SESSION_MISMATCH
            producerClosure == TierEProducerClosure.UNPROVEN -> TierETerminalReason.PRODUCER_CLOSURE_UNPROVEN
            else -> TierETerminalReason.COMPLETE
        }
        return TierECollectorRuntimeResult(profile, service.metrics(), reason).also { result ->
            synchronized(stateLock) {
                terminalRequest = request
                terminalResult = result
            }
        }
    }

    /**
     * Completes from terminal contents which an integration already admitted through one trusted
     * descriptor. This avoids reopening a cross-container artifact path after validation.
     */
    fun finish(
        definitions: AgentDefinitionFile.Contents,
        producerClosure: TierEProducerClosure,
    ): TierECollectorRuntimeResult {
        val request = TierETerminalRequest(null, producerClosure, definitions)
        synchronized(stateLock) {
            terminalFailure?.let { throw it }
            terminalResult?.let { existing ->
                check(terminalRequest == request) { "Tier E collector runtime already has a different terminal request" }
                return existing
            }
            check(state == TierECollectorRuntimeState.RUNNING) {
                "Tier E collector runtime must be running before finish"
            }
            state = TierECollectorRuntimeState.TERMINAL
        }
        val artifactMatchesSession = definitions.publication?.sessionEpoch == session.currentSessionEpoch()
        val completeLifecycle = producerClosure == TierEProducerClosure.PROVEN && artifactMatchesSession
        val profile = finalizeOnce { service.finish(definitions, completeLifecycle) }
        val reason = when {
            !artifactMatchesSession -> TierETerminalReason.ARTIFACT_SESSION_MISMATCH
            producerClosure == TierEProducerClosure.UNPROVEN -> TierETerminalReason.PRODUCER_CLOSURE_UNPROVEN
            else -> TierETerminalReason.COMPLETE
        }
        return TierECollectorRuntimeResult(profile, service.metrics(), reason).also { result ->
            synchronized(stateLock) {
                terminalRequest = request
                terminalResult = result
            }
        }
    }

    fun metrics(): TierECollectorServiceMetrics = service.metrics()

    override fun close() {
        try {
            service.close()
        } finally {
            synchronized(stateLock) {
                state = TierECollectorRuntimeState.TERMINAL
            }
        }
    }

    // SUPPRESSION-RATIONALE: Retain the original outcome (including Error) across physical cleanup retries.
    @Suppress("TooGenericExceptionCaught")
    private fun finalizeOnce(action: () -> TierEProfile): TierEProfile =
        try {
            action()
        } catch (cause: Throwable) {
            synchronized(stateLock) {
                terminalFailure = cause
                state = TierECollectorRuntimeState.TERMINAL
            }
            throw cause
        }

    private companion object {
        const val DEFAULT_STOP_JOIN_MILLIS = 1_000L
    }
}

private enum class TierECollectorRuntimeState {
    NEW,
    RUNNING,
    TERMINAL,
}

private data class TierETerminalRequest(
    val artifact: TierEDefinitionArtifact?,
    val producerClosure: TierEProducerClosure,
    // Contents and its nested records already own immutable collections; share the consumed snapshot.
    val definitions: AgentDefinitionFile.Contents? = null,
)
