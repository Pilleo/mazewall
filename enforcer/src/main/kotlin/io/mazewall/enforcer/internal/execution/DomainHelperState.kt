package io.mazewall.enforcer.internal.execution

import io.mazewall.enforcer.internal.supervisor.ConfinedHelperSession

internal enum class ConfinedReleasePart {
    HELPER_PINS,
    OPERATION,
    LANDLOCK,
}

internal sealed interface DirectRetirementPhase {
    val isRetiring: Boolean get() = false
    val isRulesetComplete: Boolean get() = false

    data object Idle : DirectRetirementPhase

    data object ClosingRuleset : DirectRetirementPhase {
        override val isRetiring: Boolean = true
    }

    data object RulesetClosed : DirectRetirementPhase {
        override val isRetiring: Boolean = true
        override val isRulesetComplete: Boolean = true
    }

    data object Released : DirectRetirementPhase {
        override val isRulesetComplete: Boolean = true
    }
}

internal sealed interface DomainReleaseMode {
    data object Standard : DomainReleaseMode

    data class Live(
        val release: LiveRelease,
    ) : DomainReleaseMode

    data class Direct(
        val phase: DirectRetirementPhase = DirectRetirementPhase.Idle,
    ) : DomainReleaseMode
}

internal sealed interface DomainHelperState {
    val captureOrNull: HelperSupportCapture? get() = null
    val planOrNull: PreparedHelperReadPlan? get() = null
    val sessionOrNull: ConfinedHelperSession? get() = null
    val isReleased: Boolean get() = false

    data class Released(
        override val captureOrNull: HelperSupportCapture? = null,
        override val planOrNull: PreparedHelperReadPlan? = null,
        override val sessionOrNull: ConfinedHelperSession? = null,
    ) : DomainHelperState {
        override val isReleased: Boolean = true
    }

    data class Retained(
        override val captureOrNull: HelperSupportCapture? = null,
        override val planOrNull: PreparedHelperReadPlan? = null,
        override val sessionOrNull: ConfinedHelperSession? = null,
        val closedParts: Set<ConfinedReleasePart> = emptySet(),
    ) : DomainHelperState

    data class Releasing(
        val actor: Thread,
        override val captureOrNull: HelperSupportCapture? = null,
        override val planOrNull: PreparedHelperReadPlan? = null,
        override val sessionOrNull: ConfinedHelperSession? = null,
        val closedParts: Set<ConfinedReleasePart> = emptySet(),
    ) : DomainHelperState

    fun hasClosed(part: ConfinedReleasePart): Boolean =
        when (this) {
            is Released -> true
            is Retained -> part in closedParts
            is Releasing -> part in closedParts
        }

    fun markClosed(part: ConfinedReleasePart): DomainHelperState =
        when (this) {
            is Released -> this
            is Retained -> copy(closedParts = closedParts + part)
            is Releasing -> copy(closedParts = closedParts + part)
        }

    fun finishReleasing(released: Boolean): DomainHelperState =
        when (this) {
            is Released -> this
            is Retained -> this
            is Releasing -> {
                if (released) {
                    Released(captureOrNull, planOrNull, sessionOrNull)
                } else {
                    Retained(captureOrNull, planOrNull, sessionOrNull, closedParts)
                }
            }
        }
}

internal fun executeRetireSessionAndPins(
    deadline: io.mazewall.ffi.enforcer.networking.ConfinedDeadline,
    lock: Any,
    getState: () -> DomainHelperState,
    markPinsClosed: () -> Unit,
) {
    val snapshot = synchronized(lock) { getState() }
    if (snapshot is DomainHelperState.Released) return
    snapshot.sessionOrNull?.retire(deadline)
    if (!snapshot.hasClosed(ConfinedReleasePart.HELPER_PINS)) {
        val plan = snapshot.planOrNull
        if (plan == null) snapshot.captureOrNull?.close() else plan.retire()
        synchronized(lock) { markPinsClosed() }
    }
}

internal fun closeHelperPins(
    lock: Any,
    native: io.mazewall.platform.engine.NativeEngine,
    helperTimeoutNanos: Long,
    getState: () -> DomainHelperState,
    setState: (DomainHelperState) -> Unit,
    requireWorkersStopped: () -> Unit,
) {
    synchronized(lock) {
        val current = getState()
        if (current is DomainHelperState.Released || current.hasClosed(ConfinedReleasePart.HELPER_PINS)) return
        requireWorkersStopped()
        val retained = checkNotNull(current as? DomainHelperState.Retained)
        setState(DomainHelperState.Releasing(Thread.currentThread(), retained.captureOrNull, retained.planOrNull, retained.sessionOrNull, retained.closedParts))
    }
    try {
        executeRetireSessionAndPins(
            io.mazewall.ffi.enforcer.networking.ConfinedDeadline
                .mint(native) { helperTimeoutNanos },
            lock,
            getState,
        ) { setState(getState().markClosed(ConfinedReleasePart.HELPER_PINS)) }
    } finally {
        synchronized(lock) {
            val current = getState()
            setState(current.finishReleasing(current.hasClosed(ConfinedReleasePart.HELPER_PINS)))
        }
    }
}

internal fun OwnedDomain.setHelperPlanForTest(plan: PreparedHelperReadPlan?) {
    helperState = when (val current = helperState) {
        is DomainHelperState.Released -> current.copy(planOrNull = plan)
        is DomainHelperState.Retained -> current.copy(planOrNull = plan)
        is DomainHelperState.Releasing -> current.copy(planOrNull = plan)
    }
}

internal fun OwnedDomain.setHelperSessionForTest(session: ConfinedHelperSession?) {
    helperState = when (val current = helperState) {
        is DomainHelperState.Released -> current.copy(sessionOrNull = session)
        is DomainHelperState.Retained -> current.copy(sessionOrNull = session)
        is DomainHelperState.Releasing -> current.copy(sessionOrNull = session)
    }
}
