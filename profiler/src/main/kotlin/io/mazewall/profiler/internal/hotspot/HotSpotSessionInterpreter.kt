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
    private val accumulator = HotSpotEvidenceAssembler(limits, expectation, expectedPid to expectedStartTicks).begin()
    private val stderr = ByteArrayOutputStream()
    private var binding: SessionBinding = SessionBinding.Unbound()
    val state: HotSpotSessionState get() = current.get()

    @Synchronized
    fun event(event: HotSpotSessionEvent): List<HotSpotSessionEffect> {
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
                binding = SessionBinding.Active(row.sessionId, binding.discarded)
                accumulator.attachSession(row.sessionId)
            }
            val effects = event(control)
            if (control is HotSpotSessionEvent.Ready && state is HotSpotSessionState.Ready) effects + event(HotSpotSessionEvent.BeginWork) else effects
        } else {
            checkHotSpotProtocol(activeSession != null, "payload preceded session start")
            accumulator.accept(row)
            emptyList()
        }
    }

    @Synchronized
    fun wireReceipt(receipt: HotSpotWireReceipt): List<HotSpotSessionEffect> {
        val proof = accumulator.finish(receipt)
        binding = SessionBinding.Finalized(checkNotNull(binding.sessionIdOrNull), proof, binding.discarded)
        return event(protocol.summaryEvent(proof))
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
        if (state is HotSpotSessionState.Completed) {
            (binding as? SessionBinding.Finalized)?.evidence
        } else if (accumulator.hasSession) {
            accumulator.snapshot()
        } else {
            null
        },
        stderr.toString(Charsets.UTF_8),
        binding.discarded,
        pendingOwnership,
    )
}
