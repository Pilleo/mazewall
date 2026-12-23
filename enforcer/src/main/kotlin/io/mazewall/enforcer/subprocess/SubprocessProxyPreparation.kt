@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.enforcer.subprocess

import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.subprocess.Dup2Binding
import io.mazewall.platform.subprocess.MIN_SAFE_CHILD_FD
import io.mazewall.platform.subprocess.configureNonBlockingFd
import io.mazewall.platform.subprocess.connectUnixSocketNoFollow
import io.mazewall.platform.subprocess.normalizeFd

internal typealias OwnedUnixSocketFd = FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>

internal data class PreparedProxy(
    val childProxyFd: OwnedUnixSocketFd,
    val parentProxyFd: OwnedUnixSocketFd?,
    val binding: Dup2Binding,
)

internal fun minUnreservedFdFor(networkPolicy: ProcessNetworkPolicy): Int =
    when (networkPolicy) {
        is ProcessNetworkPolicy.PreConnectedProxy -> ProcessNetworkPolicy.PreConnectedProxy.CHILD_FD + 1
        ProcessNetworkPolicy.DenyAll,
        is ProcessNetworkPolicy.AllowTcpConnect,
        ProcessNetworkPolicy.Unrestricted,
        -> MIN_SAFE_CHILD_FD
    }

internal fun prepareProxy(
    networkPolicy: ProcessNetworkPolicy,
    engine: NativeEngine,
    minUnreservedFd: Int,
): PreparedProxy? =
    when (networkPolicy) {
        ProcessNetworkPolicy.DenyAll,
        is ProcessNetworkPolicy.AllowTcpConnect,
        ProcessNetworkPolicy.Unrestricted,
        -> null
        ProcessNetworkPolicy.PreConnectedProxy.SocketPair -> prepareSocketPair(engine, minUnreservedFd)
        is ProcessNetworkPolicy.PreConnectedProxy.UnixSocket -> prepareExternalUnixSocket(networkPolicy, engine, minUnreservedFd)
    }

private fun prepareSocketPair(
    engine: NativeEngine,
    minUnreservedFd: Int,
): PreparedProxy =
    ResourceRetirement.transaction {
        val (rawChildFd, parentFd) =
            NativeArena.ofConfined().use { arena ->
                val sv = arena.allocate(2L * Int.SIZE_BYTES, Int.SIZE_BYTES.toLong())
                engine.networking
                    .socketpair(
                        NativeConstants.AF_UNIX,
                        NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC,
                        0,
                        sv,
                    ).getFdPairOrThrow("socketpair(AF_UNIX)", FileDescriptorRole.UnixSocket, engine.fileSystem)
            }
        val boundParent = bindFd(parentFd, engine.fileSystem)
        val boundRawChild = bindFd(rawChildFd, engine.fileSystem)
        configureNonBlockingFd(engine, boundParent)
        val normalizedChild = normalizeFd(engine, boundRawChild, FileDescriptorRole.UnixSocket, minUnreservedFd)
        PreparedProxy(
            childProxyFd = normalizedChild,
            parentProxyFd = boundParent,
            binding = Dup2Binding(normalizedChild.value, ProcessNetworkPolicy.PreConnectedProxy.CHILD_FD),
        )
    }

private fun prepareExternalUnixSocket(
    policy: ProcessNetworkPolicy.PreConnectedProxy.UnixSocket,
    engine: NativeEngine,
    minUnreservedFd: Int,
): PreparedProxy =
    ResourceRetirement.transaction {
        val clientFd = bindFd(connectUnixSocketNoFollow(engine, policy.socketPath.toString()), engine.fileSystem)
        val normalizedChild = normalizeFd(engine, clientFd, FileDescriptorRole.UnixSocket, minUnreservedFd)
        PreparedProxy(
            childProxyFd = normalizedChild,
            parentProxyFd = null,
            binding = Dup2Binding(normalizedChild.value, ProcessNetworkPolicy.PreConnectedProxy.CHILD_FD),
        )
    }
