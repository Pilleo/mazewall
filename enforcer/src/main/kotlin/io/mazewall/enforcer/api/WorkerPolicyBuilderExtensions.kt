@file:JvmName("WorkerPolicyExtensions")

package io.mazewall.enforcer.api

import io.mazewall.platform.lifecycle.SandboxedPath
import java.nio.file.Path

public fun WorkerPolicyBuilder.allowFsExecute(vararg paths: String): WorkerPolicyBuilder =
    apply {
        paths.forEach { configuration = configuration.allowFsExecute(it) }
    }

public fun WorkerPolicyBuilder.allowFsExecute(path: SandboxedPath): WorkerPolicyBuilder =
    apply {
        configuration = configuration.allowFsExecute(path)
    }

public fun WorkerPolicyBuilder.allowFsExecute(vararg paths: Path): WorkerPolicyBuilder =
    apply {
        paths.forEach { allowFsExecute(it.toString()) }
    }

public fun WorkerPolicyBuilder.tcpConnectPolicy(policy: TcpPortPolicy): WorkerPolicyBuilder =
    apply {
        configuration = configuration.tcpConnectPolicy(policy)
    }

public fun WorkerPolicyBuilder.allowTcpConnectPorts(vararg ports: Int): WorkerPolicyBuilder =
    apply {
        configuration = configuration.allowTcpConnectPortSet(ports.toSet())
    }

public fun WorkerPolicyBuilder.tcpBindPolicy(policy: TcpPortPolicy): WorkerPolicyBuilder =
    apply {
        configuration = configuration.tcpBindPolicy(policy)
    }

public fun WorkerPolicyBuilder.allowTcpBindPorts(vararg ports: Int): WorkerPolicyBuilder =
    apply {
        configuration = configuration.allowTcpBindPortSet(ports.toSet())
    }

internal fun PolicyBuilder<*>.allowFsExecute(path: String): PolicyBuilder<PolicyScope.ThreadLocalOnly> = allowFsExecute(SandboxedPath.of(path, allowNonExistent = true))

internal fun PolicyBuilder<*>.allowFsExecute(path: SandboxedPath): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { allowedFsExecutePaths.add(path) }

internal fun PolicyBuilder<*>.tcpConnectPolicy(policy: TcpPortPolicy): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { tcpConnectPolicy = policy }

internal fun PolicyBuilder<*>.allowTcpConnectPortSet(ports: Set<Int>): PolicyBuilder<PolicyScope.ThreadLocalOnly> =
    snapshotAsThreadLocal().apply {
        tcpConnectPolicy =
            when (val current = tcpConnectPolicy) {
                TcpPortPolicy.Unrestricted -> TcpPortPolicy.AllowPorts(ports)
                is TcpPortPolicy.AllowPorts -> TcpPortPolicy.AllowPorts(current.ports + ports)
            }
    }

internal fun PolicyBuilder<*>.tcpBindPolicy(policy: TcpPortPolicy): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { tcpBindPolicy = policy }

internal fun PolicyBuilder<*>.allowTcpBindPortSet(ports: Set<Int>): PolicyBuilder<PolicyScope.ThreadLocalOnly> =
    snapshotAsThreadLocal().apply {
        tcpBindPolicy =
            when (val current = tcpBindPolicy) {
                TcpPortPolicy.Unrestricted -> TcpPortPolicy.AllowPorts(ports)
                is TcpPortPolicy.AllowPorts -> TcpPortPolicy.AllowPorts(current.ports + ports)
            }
    }
