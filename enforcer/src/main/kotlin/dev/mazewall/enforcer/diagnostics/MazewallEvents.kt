package dev.mazewall.enforcer.diagnostics

import dev.mazewall.platform.fd.FailureBoundary
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.util.concurrent.CopyOnWriteArrayList
import java.util.logging.Logger

/**
 * Operator-facing diagnostics event SPI (issue-20260823-172005).
 *
 * Emits structured lifecycle/security events at decision points that are otherwise log-only.
 * Listeners must be fast and non-blocking: they run inline on security-critical threads
 * (installation, daemon supervision). Listener exceptions are isolated so an observability
 * failure cannot alter enforcement; errors still propagate because they signal a failed invariant
 * or an unrecoverable runtime condition.
 *
 * Default sink remains java.util.logging; wire this SPI into Micrometer/OTel as needed.
 */
public object MazewallEvents {
    private val logger = Logger.getLogger(MazewallEvents::class.java.name)

    /** Base type for all emitted events. */
    public sealed interface Event {
        public val timestampMillis: Long
    }

    /** [lastLogLines] is the bounded tail from this daemon, prefixed with an omission count when needed. */
    public data class DaemonExited(
        val pid: Long,
        val exitCode: Int,
        val lastLogLines: List<String>,
    ) : Event {
        override val timestampMillis: Long = System.currentTimeMillis()
    }

    /** Structured crash diagnostics emitted once when a portal worker dies or fails retirement. */
    public data class PortalWorkerCrashed(
        val pid: Long,
        val exitCode: Int?,
        val signal: Int?,
        val oomKilled: Boolean,
        val memoryPeakBytes: Long?,
        val reason: String,
        val lastOutputLines: List<String>,
        val truncatedLines: Long,
        val droppedLines: Long,
    ) : Event {
        override val timestampMillis: Long = System.currentTimeMillis()
    }

    public data class FallbackEngaged(
        val behaviorName: String,
        val reason: String,
    ) : Event {
        override val timestampMillis: Long = System.currentTimeMillis()
    }

    public data class LandlockApplied(
        val processWide: Boolean,
        val abiVersion: Int,
    ) : Event {
        override val timestampMillis: Long = System.currentTimeMillis()
    }

    public data class CetOutcome(
        val armed: Boolean,
        val detail: String,
    ) : Event {
        override val timestampMillis: Long = System.currentTimeMillis()
    }

    public data class SelfVerificationResult(
        val passed: Boolean,
        val detail: String,
    ) : Event {
        override val timestampMillis: Long = System.currentTimeMillis()
    }

    /**
     * When true, listener exceptions propagate instead of being isolated. Operator/test seam:
     * leave false in production — observability must never alter enforcement. Errors always
     * propagate.
     */
    @Volatile
    internal var failOnListenerError: Boolean = false

    private val listeners = CopyOnWriteArrayList<DiagnosticEventListener>()

    /** Registers a listener. No-op if already registered. */
    @MazewallInternal
    public fun register(listener: DiagnosticEventListener) {
        listeners.addIfAbsent(listener)
    }

    @MazewallInternal
    public fun unregister(listener: DiagnosticEventListener) {
        listeners.remove(listener)
    }

    public fun registeredCount(): Int = listeners.size

    /**
     * Emits [event] to every listener. Listener exceptions are isolated unless
     * [failOnListenerError] was enabled by the operator (test seam). Errors always propagate.
     */
    @MazewallInternal
    public fun emit(event: Event) {
        for (listener in listeners) {
            FailureBoundary.runCatchingNonFatal(
                action = { listener.onEvent(event) },
                onFailure = { expectedListenerFailure ->
                    if (failOnListenerError) throw expectedListenerFailure
                    logger.log(java.util.logging.Level.WARNING, "MazewallEvents listener threw", expectedListenerFailure)
                },
            )
        }
    }

    /** Test seam. */
    internal fun clear(): Unit = listeners.clear()
}

/** Functional SAM for Kotlin/Java listeners. */
public fun interface DiagnosticEventListener {
    public fun onEvent(event: MazewallEvents.Event)
}
