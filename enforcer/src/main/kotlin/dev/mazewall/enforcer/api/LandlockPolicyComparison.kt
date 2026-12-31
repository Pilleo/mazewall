package dev.mazewall.enforcer.api

import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.Syscall

internal fun isLandlockPolicySubset(
    prior: PolicyDefinition<*>,
    next: PolicyDefinition<*>,
    isPathSubset: (Set<SandboxedPath>, Set<SandboxedPath>) -> Boolean,
): Boolean {
    val fsSubset =
        if (prior.enforceFilesystemLandlock) {
            next.enforceFilesystemLandlock &&
                isPathSubset(prior.allowedFsReadPaths, next.allowedFsReadPaths) &&
                isPathSubset(prior.allowedFsWritePaths, next.allowedFsWritePaths) &&
                isPathSubset(prior.allowedFsExecutePaths, next.allowedFsExecutePaths)
        } else {
            true
        }
    return fsSubset &&
        effectiveTcpPolicy(next, Syscall.CONNECT, next.tcpConnectPolicy)
            .isSubsetOf(effectiveTcpPolicy(prior, Syscall.CONNECT, prior.tcpConnectPolicy)) &&
        effectiveTcpPolicy(next, Syscall.BIND, next.tcpBindPolicy)
            .isSubsetOf(effectiveTcpPolicy(prior, Syscall.BIND, prior.tcpBindPolicy))
}

private fun effectiveTcpPolicy(
    policy: PolicyDefinition<*>,
    syscall: Syscall,
    portPolicy: TcpPortPolicy,
): TcpPortPolicy = if (policy.isSyscallAllowed(syscall)) portPolicy else TcpPortPolicy.DENY_ALL

internal fun isLandlockPolicyDifferent(
    prior: PolicyDefinition<*>?,
    next: PolicyDefinition<*>,
): Boolean =
    prior == null ||
        prior.enforceFilesystemLandlock != next.enforceFilesystemLandlock ||
        prior.allowedFsReadPaths != next.allowedFsReadPaths ||
        prior.allowedFsWritePaths != next.allowedFsWritePaths ||
        prior.allowedFsExecutePaths != next.allowedFsExecutePaths ||
        prior.tcpConnectPolicy != next.tcpConnectPolicy ||
        prior.tcpBindPolicy != next.tcpBindPolicy ||
        prior.isSyscallAllowed(Syscall.CONNECT) != next.isSyscallAllowed(Syscall.CONNECT) ||
        prior.isSyscallAllowed(Syscall.BIND) != next.isSyscallAllowed(Syscall.BIND)
