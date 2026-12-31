@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.enforcer.api.ProcessSandboxSpec
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.api.BillOfBehavior
import dev.mazewall.profiler.api.NetworkEndpoint
import dev.mazewall.profiler.api.TraceEvent
import dev.mazewall.profiler.api.kotlinStringLiteral
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import java.net.InetAddress
import java.nio.file.Path

internal object SubprocessSpecNetworkAndDsl {
    private val IMDS_ADDRESSES: Set<String> =
        setOf(
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
        )

    fun compileNetworkPolicy(
        behavior: BillOfBehavior,
        basePolicy: ProcessNetworkPolicy,
        allowUnrestrictedNetworkFallback: Boolean,
    ): CompiledNetworkDecision {
        val warnings = LinkedHashSet<String>()
        val tcpPorts = LinkedHashSet<Int>()
        val nonTcpFailures = LinkedHashSet<String>()

        if (basePolicy is ProcessNetworkPolicy.AllowTcpConnect) {
            tcpPorts.addAll(basePolicy.ports)
        }
        evaluateBindEvidence(behavior, nonTcpFailures, warnings)
        if (Syscall.CONNECT in behavior.syscalls && behavior.connects.isEmpty()) {
            nonTcpFailures.add("CONNECT was observed without a parsed destination")
        }
        for (endpoint in behavior.connects) {
            classifyEndpoint(endpoint, tcpPorts, nonTcpFailures, warnings)
        }
        if (basePolicy is ProcessNetworkPolicy.PreConnectedProxy && tcpPorts.isNotEmpty()) {
            nonTcpFailures.add("raw TCP connect ports $tcpPorts are incompatible with $basePolicy")
        }

        if (nonTcpFailures.isNotEmpty()) {
            if (!allowUnrestrictedNetworkFallback && basePolicy != ProcessNetworkPolicy.Unrestricted) {
                error(
                    "Observed network operations cannot be expressed strictly with ProcessNetworkPolicy.AllowTcpConnect: " +
                        "${nonTcpFailures.joinToString("; ")} " +
                        "(pass allowUnrestrictedNetworkFallback = true to permit ProcessNetworkPolicy.Unrestricted)",
                )
            }
            warnings.add(
                "falling back to ProcessNetworkPolicy.Unrestricted for uncompilable network activity: ${nonTcpFailures.joinToString("; ")}",
            )
            return CompiledNetworkDecision.Selected(ProcessNetworkPolicy.Unrestricted, warnings.toList())
        }

        val selectedPolicy =
            when (basePolicy) {
                ProcessNetworkPolicy.Unrestricted -> ProcessNetworkPolicy.Unrestricted
                is ProcessNetworkPolicy.PreConnectedProxy -> {
                    check(tcpPorts.isEmpty()) {
                        "Observed raw TCP connect attempts ($tcpPorts) cannot be combined with $basePolicy"
                    }
                    basePolicy
                }
                ProcessNetworkPolicy.DenyAll,
                is ProcessNetworkPolicy.AllowTcpConnect,
                ->
                    if (tcpPorts.isNotEmpty()) {
                        ProcessNetworkPolicy.AllowTcpConnect(tcpPorts.toSet())
                    } else {
                        ProcessNetworkPolicy.DenyAll
                    }
            }
        return CompiledNetworkDecision.Selected(selectedPolicy, warnings.toList())
    }

    private fun classifyEndpoint(
        endpoint: NetworkEndpoint,
        tcpPorts: MutableSet<Int>,
        nonTcpFailures: MutableSet<String>,
        warnings: MutableSet<String>,
    ) {
        when (val classified = EndpointClassifier.classify(endpoint)) {
            is ClassifiedEndpoint.UnixPath, is ClassifiedEndpoint.UnixAbstract ->
                warnings.add("UNIX domain socket endpoint '${endpoint.host}' observed (abstract UNIX IPC is scoped on Landlock ABI v6+)")
            is ClassifiedEndpoint.Netlink ->
                warnings.add("netlink socket activity observed; AllowTcpConnect blocks AF_NETLINK")
            is ClassifiedEndpoint.Inet ->
                when {
                    classified.explicitProtocol != null -> nonTcpFailures.add("non-TCP endpoint '$endpoint'")
                    classified.port == null -> nonTcpFailures.add("TCP endpoint without port '$endpoint'")
                    else -> {
                        tcpPorts.add(classified.port)
                        inspectIpCharacteristics(classified.host, warnings)
                    }
                }
        }
    }

    private fun inspectIpCharacteristics(
        host: String,
        warnings: MutableSet<String>,
    ) {
        val zoneLess = host.substringBefore('%')
        if (zoneLess in IMDS_ADDRESSES) {
            warnings.add("IMDS/cloud metadata endpoint observed ($host); consider proxy or network egress controls")
        }
        try {
            val addr = InetAddress.ofLiteral(zoneLess)
            if (addr.isLinkLocalAddress && zoneLess !in IMDS_ADDRESSES) {
                warnings.add("link-local endpoint observed ($host)")
            }
        } catch (_: IllegalArgumentException) {
            // Non-literal hostnames carry no link-local classification warning and must not trigger DNS.
        }
    }

    fun renderDsl(spec: ProcessSandboxSpec): String =
        buildString {
            append("MazewallProcess.builder(")
            append(renderPathExpr(Path.of(spec.command.first())))
            for (arg in spec.command.drop(1)) {
                append(", ")
                append(quoteKotlinString(arg))
            }
            appendLine(")")
            append("    .workingDir(").append(renderPathExpr(spec.workingDir)).appendLine(")")
            for (path in spec.readOnlyPaths.sortedBy { it.toString() }) {
                append("    .allowReadOnly(").append(renderPathExpr(path)).appendLine(")")
            }
            for (path in spec.readWritePaths.sortedBy { it.toString() }) {
                append("    .allowReadWrite(").append(renderPathExpr(path)).appendLine(")")
            }
            for (exec in spec.extraExecutables.sortedBy { it.toString() }) {
                append("    .allowExecutable(").append(renderPathExpr(exec)).appendLine(")")
            }
            if (!spec.includeSystemLibraries) {
                appendLine("    .withoutSystemLibraries()")
            }
            append("    .procAccess(ProcAccess.").append(spec.procAccess.name).appendLine(")")
            append("    .networkPolicy(").append(renderNetworkPolicyExpr(spec.networkPolicy)).appendLine(")")
            append("    .degradedPolicy(ProcessDegradedPolicy.").append(spec.degradedPolicy.name).appendLine(")")
            for (key in spec.environment.keys.sorted()) {
                append("    .env(").append(quoteKotlinString(key)).appendLine(", \"<redacted>\")")
            }
            append("    .buildSpec()")
        }

    private fun renderNetworkPolicyExpr(policy: ProcessNetworkPolicy): String =
        when (policy) {
            ProcessNetworkPolicy.DenyAll -> "ProcessNetworkPolicy.DenyAll"
            ProcessNetworkPolicy.PreConnectedProxy.SocketPair -> "ProcessNetworkPolicy.PreConnectedProxy.SocketPair"
            is ProcessNetworkPolicy.PreConnectedProxy.UnixSocket ->
                "ProcessNetworkPolicy.PreConnectedProxy.UnixSocket(${renderPathExpr(policy.socketPath)})"
            ProcessNetworkPolicy.Unrestricted -> "ProcessNetworkPolicy.Unrestricted"
            is ProcessNetworkPolicy.AllowTcpConnect ->
                "ProcessNetworkPolicy.AllowTcpConnect(setOf(${policy.ports.sorted().joinToString(", ")}))"
        }

    private fun renderPathExpr(path: Path): String = "Path.of(${quoteKotlinString(path.toString())})"

    fun quoteKotlinString(raw: String): String = kotlinStringLiteral(raw)

    private fun evaluateBindEvidence(
        behavior: BillOfBehavior,
        nonTcpFailures: MutableSet<String>,
        warnings: MutableSet<String>,
    ) {
        val bindKinds = LinkedHashSet(behavior.sbobEvidence.bindKinds)
        behavior.stackProfile.keys
            .mapNotNullTo(bindKinds, ::classifyStackBindKind)
        if (ObservedBindKind.NETLINK in bindKinds) {
            warnings.add("netlink socket activity observed; AllowTcpConnect blocks AF_NETLINK")
        }
        val hasInet =
            ObservedBindKind.INET_TCP in bindKinds ||
                ObservedBindKind.INET_UDP in bindKinds ||
                ObservedBindKind.INET_OTHER in bindKinds
        when {
            hasInet -> nonTcpFailures.add("AF_INET/AF_INET6 bind() was observed")
            ObservedBindKind.UNRESOLVED in bindKinds -> nonTcpFailures.add("unverified bind() was observed")
            Syscall.BIND in behavior.syscalls && bindKinds.isEmpty() ->
                nonTcpFailures.add("bind() was observed without address-family evidence")
        }
    }

    private fun classifyStackBindKind(event: TraceEvent): ObservedBindKind? {
        if (event !is TraceEvent.Generic || !event.syscallName.equals("BIND", ignoreCase = true)) return null
        return when (val resolution = event.connectResolution) {
            is ConnectResolution.Resolved ->
                when (EndpointClassifier.classify(resolution.endpoint)) {
                    is ClassifiedEndpoint.Netlink -> ObservedBindKind.NETLINK
                    is ClassifiedEndpoint.UnixPath, is ClassifiedEndpoint.UnixAbstract -> ObservedBindKind.UNIX
                    is ClassifiedEndpoint.Inet -> ObservedBindKind.INET_OTHER
                }
            is ConnectResolution.Failed,
            ConnectResolution.NotApplicable,
            -> ObservedBindKind.UNRESOLVED
        }
    }
}
