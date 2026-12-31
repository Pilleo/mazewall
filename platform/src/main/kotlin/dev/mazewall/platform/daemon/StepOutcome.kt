package dev.mazewall.platform.daemon

import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Shared pure transition result pairing a next immutable state [state] with an
 * ordered list of effects [effects] to be executed by the imperative shell.
 */
@MazewallInternal
public data class StepOutcome<out S, out Eff>(
    public val state: S,
    public val effects: List<Eff> = emptyList(),
) {
    public companion object {
        public fun <S, Eff> stay(
            state: S,
            vararg effects: Eff,
        ): StepOutcome<S, Eff> = StepOutcome(state, effects.toList())

        public fun <S, Eff> of(
            state: S,
            vararg effects: Eff,
        ): StepOutcome<S, Eff> = StepOutcome(state, effects.toList())
    }
}
