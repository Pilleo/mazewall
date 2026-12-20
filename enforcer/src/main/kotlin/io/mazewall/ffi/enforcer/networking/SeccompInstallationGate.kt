package io.mazewall.ffi.enforcer.networking

import io.mazewall.platform.engine.LinuxNative.SyscallHandledState.Unhandled
import io.mazewall.platform.engine.LinuxNative.SyscallResult
import io.mazewall.platform.lifecycle.MazewallInternal

/**
 * Serializes an irreversible seccomp installation with its owner's close decision.
 * Only the native install operation belongs inside [commit]; allocation and handshake waits do not.
 */
@MazewallInternal
public fun interface SeccompInstallationGate {
    public fun commit(operation: () -> SyscallResult<Long, Unhandled>): SyscallResult<Long, Unhandled>

    @MazewallInternal
    public companion object {
        /** Existing callers without an enclosing lifecycle commit directly. */
        public val Direct: SeccompInstallationGate = SeccompInstallationGate { operation -> operation() }
    }
}
