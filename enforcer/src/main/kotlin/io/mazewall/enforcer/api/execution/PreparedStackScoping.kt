package io.mazewall.enforcer.api.execution

import io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap

public class PreparedStackScoping internal constructor(
    private val bootstrap: OwnedStackScopingBootstrap,
) : AutoCloseable {
    internal fun wrapsBootstrapForTest(candidate: OwnedStackScopingBootstrap?): Boolean = bootstrap === candidate

    public override fun close(): Unit = bootstrap.close()
}
