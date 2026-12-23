package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.DefaultStacktraceScopingPolicy
import io.mazewall.enforcer.api.StacktraceScopingPolicy
import io.mazewall.platform.fd.Retireable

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
) : Retireable {
    private var retired = false
    private var installationFailure: Throwable? = null
    private val retirement = java.util.concurrent.CountDownLatch(1)
    private var listener: AutoCloseable? = null
    private var watcher: Thread? = null

    @Synchronized
    fun healthFailure(): Throwable? = installationFailure

    @Synchronized
    fun requireReusable() {
        val failure = installationFailure
        if (retired || failure != null) {
            throw IllegalStateException("Permanent supervisor installation failed or retired; use a new platform thread", failure)
        }
    }

    /** A permanent kernel filter remains recorded, but failed setup never grants another lease. */
    @Synchronized
    fun fail(cause: Throwable) {
        if (installationFailure == null) installationFailure = cause
        val cleanup = io.mazewall.platform.fd
            .ResourceRetirement()
        cleanup.attempt { runtime.retire() }
        val owned = listener
        listener = null
        if (owned != null) cleanup.attempt { owned.close() }
        cleanup.finish()
    }

    @Synchronized
    fun attach(resource: AutoCloseable) {
        check(listener == null) { "validation listener already attached" }
        if (retired || installationFailure != null) resource.close() else listener = resource
    }

    @Synchronized
    fun start() {
        check(watcher == null && !retired) { "installation lifetime already started or retired" }
        watcher = Thread({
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
    }

    @Synchronized
    fun retirementComplete(): Boolean = retired && retirement.count == 0L && watcher?.isAlive != true

    @Synchronized
    override fun retire() {
        if (retired) return
        retired = true
        val cleanup = io.mazewall.platform.fd
            .ResourceRetirement()
        try {
            cleanup.attempt { runtime.retire() }
            val owned = listener
            listener = null
            if (owned != null) cleanup.attempt { owned.close() }
        } finally {
            listener = null
            if (watcher !== Thread.currentThread()) watcher?.interrupt()
            retirement.countDown()
        }
        cleanup.finish()
    }
}
