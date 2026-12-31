package dev.mazewall.enforcer.internal.execution

internal sealed interface GenerationPhase {
    val failure: Throwable?
        get() = null

    data object Preparing : GenerationPhase

    data object Ready : GenerationPhase

    data object Draining : GenerationPhase

    data class Failed(
        override val failure: Throwable,
    ) : GenerationPhase

    data class Closed(
        override val failure: Throwable? = null,
    ) : GenerationPhase
}

internal sealed interface GenerationEvent {
    data object Prepared : GenerationEvent

    data object Drain : GenerationEvent

    data class Failed(
        val cause: Throwable,
    ) : GenerationEvent

    data object Retired : GenerationEvent
}

/** Pure lifecycle decisions; native stages remain owned by the canonical installer. */
internal object GenerationLifecycle {
    fun evaluate(
        phase: GenerationPhase,
        event: GenerationEvent,
    ): GenerationPhase =
        when (event) {
            GenerationEvent.Prepared -> if (phase is GenerationPhase.Preparing) GenerationPhase.Ready else phase
            GenerationEvent.Drain -> if (phase is GenerationPhase.Preparing || phase is GenerationPhase.Ready) GenerationPhase.Draining else phase
            is GenerationEvent.Failed -> onFailed(phase, event.cause)
            GenerationEvent.Retired -> onRetired(phase)
        }

    private fun onFailed(
        phase: GenerationPhase,
        cause: Throwable,
    ): GenerationPhase =
        when (phase) {
            GenerationPhase.Preparing, GenerationPhase.Ready, GenerationPhase.Draining -> GenerationPhase.Failed(cause)
            is GenerationPhase.Failed -> phase
            is GenerationPhase.Closed -> if (phase.failure == null) GenerationPhase.Closed(cause) else phase
        }

    private fun onRetired(phase: GenerationPhase): GenerationPhase =
        when (phase) {
            GenerationPhase.Preparing, GenerationPhase.Ready, GenerationPhase.Draining -> GenerationPhase.Closed(null)
            is GenerationPhase.Failed -> GenerationPhase.Closed(phase.failure)
            is GenerationPhase.Closed -> phase
        }
}
