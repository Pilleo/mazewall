@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.hotspot

import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicReference

private const val STDERR_BYTES = 65536

/** Synchronized domain store: commits only pure machine decisions; performs no process/stream I/O. */
internal class HotSpotSessionInterpreter(
    expectedPid: Int,
    expectedStartTicks: ULong,
    limits: HotSpotReplayLimits,
    timing: HotSpotCollectorTiming,
    expectation: HotSpotCaptureExpectation = HotSpotCaptureExpectation.Strict,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private sealed interface SessionBinding {
        val sessionIdOrNull: String?
        val discarded: Long

        data class Unbound(
            override val discarded: Long = 0L,
        ) : SessionBinding {
            override val sessionIdOrNull: String? = null
        }

        data class Active(
            override val sessionIdOrNull: String,
            val accumulator: HotSpotEvidenceAssembler.Accumulator,
            override val discarded: Long = 0L,
        ) : SessionBinding

        data class Finalized(
            override val sessionIdOrNull: String,
            val evidence: StructuredProfileEvidence,
            override val discarded: Long = 0L,
        ) : SessionBinding

        fun addDiscarded(delta: Long): SessionBinding =
            when (this) {
                is Unbound -> copy(discarded = discarded + delta)
                is Active -> copy(discarded = discarded + delta)
                is Finalized -> copy(discarded = discarded + delta)
            }
    }

    private val machine = HotSpotSessionMachine(timing.startupNanos, timing.sessionNanos, timing.stopNanos)
    private val current = AtomicReference<HotSpotSessionState>(HotSpotSessionState.Created)
    private val protocol = HotSpotProtocol(expectedPid, expectedStartTicks, expectation)
    private val assembler = HotSpotEvidenceAssembler(limits, expectation, expectedPid to expectedStartTicks)
    private val stderr = ByteArrayOutputStream()
    private var binding: SessionBinding = SessionBinding.Unbound()
    val state: HotSpotSessionState get() = current.get()

    @Synchronized
    fun event(event: HotSpotSessionEvent): List<HotSpotSessionEffect> = eventLocked(event)

    private fun eventLocked(event: HotSpotSessionEvent): List<HotSpotSessionEffect> {
        val transition = machine.evaluate(current.get(), event, nanoTime())
        current.set(transition.state)
        return transition.effects
    }

    @Synchronized
    fun record(row: HotSpotWireRecord): List<HotSpotSessionEffect> {
        val activeSession = binding.sessionIdOrNull
        checkHotSpotProtocol(activeSession == null || activeSession == row.sessionId, "collector session changed")
        val control = protocol.controlEvent(row)
        return if (control != null) {
            if (control is HotSpotSessionEvent.Started) {
                val acc = assembler.begin().apply { attachSession(row.sessionId) }
                binding = SessionBinding.Active(row.sessionId, acc, binding.discarded)
            }
            val effects = eventLocked(control)
            if (control is HotSpotSessionEvent.Ready && state is HotSpotSessionState.Ready) effects + eventLocked(HotSpotSessionEvent.BeginWork) else effects
        } else {
            val active = binding as? SessionBinding.Active
            if (active == null) {
                checkHotSpotProtocol(false, "payload preceded session start")
            } else {
                active.accumulator.accept(row)
            }
            emptyList()
        }
    }

    @Synchronized
    fun wireReceipt(receipt: HotSpotWireReceipt): List<HotSpotSessionEffect> {
        val currentBinding = binding
        val accumulator = (currentBinding as? SessionBinding.Active)?.accumulator ?: assembler.begin()
        val proof = accumulator.finish(receipt)
        binding = SessionBinding.Finalized(checkNotNull(currentBinding.sessionIdOrNull), proof, currentBinding.discarded)
        return eventLocked(protocol.summaryEvent(proof))
    }

    @Synchronized
    fun diagnostics(
        bytes: ByteArray,
        count: Int,
    ) {
        val retained = count.coerceAtMost(STDERR_BYTES - stderr.size())
        stderr.write(bytes, 0, retained)
        binding = binding.addDiscarded((count - retained).toLong())
    }

    @Synchronized
    fun snapshot(pendingOwnership: Boolean): HotSpotCollectorSnapshot =
        HotSpotCollectorSnapshot(
        state,
        when (val currentBinding = binding) {
            is SessionBinding.Finalized -> if (state is HotSpotSessionState.Completed) currentBinding.evidence else null
            is SessionBinding.Active -> currentBinding.accumulator.snapshot()
            is SessionBinding.Unbound -> null
        },
        stderr.toString(Charsets.UTF_8),
        binding.discarded,
        pendingOwnership,
    )
}
