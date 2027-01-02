package dev.mazewall.enforcer.state

import dev.mazewall.seccomp.SeccompInstallationState

// @ref: docs/architecture/enforcer-bpf.md#installation-ordering — Closed installation state machine and monotonic progression

/**
 * Pure, closed state machine governing Seccomp installation phase transitions and monotonicity.
 *
 * All `when` branches are exhaustive with zero `else ->` fallbacks (ADR-006).
 */
internal object InstallationMachine {
    internal sealed interface Phase {
        data object Uninitialized : Phase

        data object FilterBuilt : Phase

        data object PrivilegesLocked : Phase

        data object FilterApplied : Phase

        data object Verified : Phase

        data class Failed(
            val failedStep: String,
        ) : Phase
    }

    internal sealed interface Event {
        data object BuildFilter : Event

        data object LockPrivileges : Event

        data object ApplyFilter : Event

        data object Verify : Event

        data class Fail(
            val step: String,
        ) : Event
    }

    internal sealed interface Transition {
        data class Allowed(
            val next: Phase,
        ) : Transition

        data class Rejected(
            val from: Phase,
            val event: Event,
            val reason: String,
        ) : Transition
    }

    fun transition(
        current: Phase,
        event: Event,
    ): Transition =
        when (event) {
            is Event.BuildFilter -> onBuildFilter(current, event)
            is Event.LockPrivileges -> onLockPrivileges(current, event)
            is Event.ApplyFilter -> onApplyFilter(current, event)
            is Event.Verify -> onVerify(current, event)
            is Event.Fail -> onFail(current, event)
        }

    private fun onBuildFilter(
        current: Phase,
        event: Event.BuildFilter,
    ): Transition =
        when (current) {
            Phase.Uninitialized, is Phase.Failed, Phase.Verified -> Transition.Allowed(Phase.FilterBuilt)
            Phase.FilterBuilt, Phase.PrivilegesLocked, Phase.FilterApplied ->
                Transition.Rejected(current, event, "Cannot rebuild filter from in-progress phase $current")
        }

    private fun onLockPrivileges(
        current: Phase,
        event: Event.LockPrivileges,
    ): Transition =
        when (current) {
            Phase.FilterBuilt -> Transition.Allowed(Phase.PrivilegesLocked)
            Phase.Uninitialized, Phase.PrivilegesLocked, Phase.FilterApplied, Phase.Verified, is Phase.Failed ->
                Transition.Rejected(current, event, "Cannot lock privileges from phase $current")
        }

    private fun onApplyFilter(
        current: Phase,
        event: Event.ApplyFilter,
    ): Transition =
        when (current) {
            Phase.PrivilegesLocked -> Transition.Allowed(Phase.FilterApplied)
            Phase.Uninitialized, Phase.FilterBuilt, Phase.FilterApplied, Phase.Verified, is Phase.Failed ->
                Transition.Rejected(current, event, "Cannot apply filter from phase $current")
        }

    private fun onVerify(
        current: Phase,
        event: Event.Verify,
    ): Transition =
        when (current) {
            Phase.FilterApplied -> Transition.Allowed(Phase.Verified)
            Phase.Uninitialized, Phase.FilterBuilt, Phase.PrivilegesLocked, Phase.Verified, is Phase.Failed ->
                Transition.Rejected(current, event, "Cannot verify installation from phase $current")
        }

    private fun onFail(
        current: Phase,
        event: Event.Fail,
    ): Transition =
        when (current) {
            Phase.Verified ->
                Transition.Rejected(current, event, "Cannot regress Verified phase to Failed(${event.step})")
            Phase.Uninitialized, Phase.FilterBuilt, Phase.PrivilegesLocked, Phase.FilterApplied, is Phase.Failed ->
                Transition.Allowed(Phase.Failed(event.step))
        }

    fun phaseOf(state: SeccompInstallationState): Phase =
        when (state) {
            is SeccompInstallationState.Uninitialized -> Phase.Uninitialized
            is SeccompInstallationState.FilterBuilt -> Phase.FilterBuilt
            is SeccompInstallationState.PrivilegesLocked -> Phase.PrivilegesLocked
            is SeccompInstallationState.SystemCallApplied -> Phase.FilterApplied
            is SeccompInstallationState.FallbackPrctlApplied -> Phase.FilterApplied
            is SeccompInstallationState.Verified -> Phase.Verified
            is SeccompInstallationState.Failed -> Phase.Failed(state.step)
        }

    fun stepNameForFailure(phase: Phase): String =
        when (phase) {
            Phase.Uninitialized -> "buildFilter"
            Phase.FilterBuilt -> "setNoNewPrivs"
            Phase.PrivilegesLocked -> "installFilter"
            Phase.FilterApplied -> "verifyInstallation"
            Phase.Verified -> "verified"
            is Phase.Failed -> phase.failedStep
        }

    /**
     * Returns `true` when transitioning [from] -> [to] never regresses installation strength.
     *
     * Matches [transition]: [SeccompInstallationState.Failed] may replace any non-verified
     * phase, [SeccompInstallationState.Uninitialized] never overwrites a stronger state, and
     * forward phases require non-decreasing rank.
     */
    fun isMonotonic(
        from: SeccompInstallationState,
        to: SeccompInstallationState,
    ): Boolean =
        when (to) {
            is SeccompInstallationState.Failed -> from !is SeccompInstallationState.Verified
            is SeccompInstallationState.Uninitialized -> from is SeccompInstallationState.Uninitialized
            is SeccompInstallationState.FilterBuilt,
            is SeccompInstallationState.PrivilegesLocked,
            is SeccompInstallationState.SystemCallApplied,
            is SeccompInstallationState.FallbackPrctlApplied,
            is SeccompInstallationState.Verified,
            -> to.rank >= from.rank
        }

    fun selectMonotonic(
        current: SeccompInstallationState,
        incoming: SeccompInstallationState,
    ): SeccompInstallationState = if (isMonotonic(current, incoming)) incoming else current
}
