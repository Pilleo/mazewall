package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.platform.fd.Retireable

internal class CapturedScopingPolicy private constructor(
    val original: StacktraceScopingPolicy,
) {
    private val handlers = java.util.Map.copyOf(original.handlers)
    val dispatch: StacktraceScopingPolicy = object : StacktraceScopingPolicy {
        override val handlers = this@CapturedScopingPolicy.handlers
    }

    fun matches(other: CapturedScopingPolicy): Boolean =
        original === other.original &&
            handlers.keys == other.handlers.keys &&
            handlers.all { (key, handler) -> handler === other.handlers[key] }

    companion object {
        fun capture(original: StacktraceScopingPolicy): CapturedScopingPolicy = CapturedScopingPolicy(original)
    }
}

/** Explicit owner for a permanent filter; task leases never own this lifetime. */
internal class SupervisorInstallationLifetime(
    private val owner: Thread,
    val runtime: SupervisorRuntimeContext,
    val capturedScoping: CapturedScopingPolicy = CapturedScopingPolicy.capture(DefaultStacktraceScopingPolicy),
    private val onRetire: (SupervisorInstallationLifetime) -> Unit = {},
) : Retireable {
    private sealed interface Phase {
        val failureOrNull: Throwable?
        val watcherOrNull: Thread?

        data class Active(
            val listener: AutoCloseable? = null,
            override val watcherOrNull: Thread? = null,
        ) : Phase {
            override val failureOrNull: Throwable? = null
        }

        data class Failed(
            override val failureOrNull: Throwable,
            override val watcherOrNull: Thread? = null,
        ) : Phase

        data class Retired(
            override val failureOrNull: Throwable? = null,
            override val watcherOrNull: Thread? = null,
        ) : Phase
    }

    private var phase: Phase = Phase.Active()
    private val retirement = java.util.concurrent.CountDownLatch(1)

    @Synchronized
    fun healthFailure(): Throwable? = phase.failureOrNull

    @Synchronized
    fun requireReusable() {
        when (val current = phase) {
            is Phase.Active -> Unit
            is Phase.Failed, is Phase.Retired ->
                throw IllegalStateException("Permanent supervisor installation failed or retired; use a new platform thread", current.failureOrNull)
        }
    }

    /** A permanent kernel filter remains recorded, but failed setup never grants another lease. */
    @Synchronized
    fun fail(cause: Throwable) {
        val owned = (phase as? Phase.Active)?.listener
        val primary = phase.failureOrNull ?: cause
        phase = when (val current = phase) {
            is Phase.Active -> Phase.Failed(primary, current.watcherOrNull)
            is Phase.Failed -> current
            is Phase.Retired -> Phase.Retired(primary, current.watcherOrNull)
        }
        val cleanup = dev.mazewall.platform.fd
            .ResourceRetirement()
        cleanup.attempt { runtime.retire() }
        if (owned != null) cleanup.attempt { owned.close() }
        cleanup.finish()
    }

    @Synchronized
    fun attach(resource: AutoCloseable) {
        when (val current = phase) {
            is Phase.Active -> {
                check(current.listener == null) { "validation listener already attached" }
                phase = current.copy(listener = resource)
            }
            is Phase.Failed, is Phase.Retired -> resource.close()
        }
    }

    @Synchronized
    fun start() {
        val current = phase
        check(current is Phase.Active && current.watcherOrNull == null) { "installation lifetime already started or retired" }
        val started = Thread({
            try {
                owner.join()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } finally {
                retire()
            }
        }, "supervisor-owner-${owner.threadId()}").apply {
            isDaemon = true
            start()
        }
        phase = current.copy(watcherOrNull = started)
    }

    @Synchronized
    fun retirementComplete(): Boolean = phase is Phase.Retired && retirement.count == 0L && phase.watcherOrNull?.isAlive != true

    @Synchronized
    override fun retire() {
        val current = phase
        if (current is Phase.Retired) return
        val owned = (current as? Phase.Active)?.listener
        phase = Phase.Retired(current.failureOrNull, current.watcherOrNull)
        val cleanup = dev.mazewall.platform.fd
            .ResourceRetirement()
        try {
            cleanup.attempt { runtime.retire() }
            if (owned != null) cleanup.attempt { owned.close() }
        } finally {
            if (current.watcherOrNull !== Thread.currentThread()) current.watcherOrNull?.interrupt()
            onRetire(this)
            retirement.countDown()
        }
        cleanup.finish()
    }
}
