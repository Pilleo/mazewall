package dev.mazewall.enforcer.api.execution

import dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap

internal class PreparedStackScoping(
    private val bootstrap: OwnedStackScopingBootstrap,
) : AutoCloseable {
    internal fun wrapsBootstrapForTest(candidate: OwnedStackScopingBootstrap?): Boolean = bootstrap === candidate

    override fun close(): Unit = bootstrap.close()
}
