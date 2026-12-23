package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.*
import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.platform.fd.Retireable
import io.mazewall.platform.lifecycle.Tid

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
