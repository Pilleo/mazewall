package io.mazewall.enforcer.api.execution

import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap

internal class PreparedStackScoping(
    private val bootstrap: OwnedStackScopingBootstrap,
) : AutoCloseable {
    internal fun wrapsBootstrapForTest(candidate: OwnedStackScopingBootstrap?): Boolean = bootstrap === candidate

    override fun close(): Unit = bootstrap.close()
}
