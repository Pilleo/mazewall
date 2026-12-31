package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Tid

/**
 * Idempotent task-registration lease. Closing it never retires the permanent
 * filter's runtime or listener; those belong to the installing thread's lifetime.
 */
internal class SupervisorSession internal constructor(
    private val release: () -> Unit,
) : Retireable {
    internal constructor(tid: Tid, runtime: SupervisorRuntimeContext) : this({ runtime.unregister(tid) })

    private val closed = java.util.concurrent.atomic
        .AtomicBoolean(false)

    override fun retire() {
        if (closed.compareAndSet(false, true)) release()
    }
}
