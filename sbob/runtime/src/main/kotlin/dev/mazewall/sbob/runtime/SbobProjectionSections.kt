@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.ContainerSpec
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Endpoint
import dev.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import dev.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Port
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Subtract
import dev.mazewall.sbob.schema.SbobPatternRenderer
import kotlinx.serialization.json.JsonElement
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-spec-interop.md

internal data class BehavioralSections(
    val sourcePrefix: String,
    val capabilities: List<String>,
    val execs: List<ExecCall>,
    val opens: List<OpenCall>,
    val syscalls: List<String>,
    val endpoints: List<Endpoint>,
    val ingress: List<NetworkNeighbor>,
    val egress: List<NetworkNeighbor>,
    val seccompProfile: JsonElement?,
    val rulePolicies: Map<String, JsonElement>?,
    val subtract: Subtract?,
) {
    companion object {
        fun fromSpec(spec: Spec): BehavioralSections =
            BehavioralSections(
                sourcePrefix = "spec",
                capabilities = spec.capabilities,
                execs = spec.execs,
                opens = spec.opens,
                syscalls = spec.syscalls,
                endpoints = spec.endpoints,
                ingress = spec.ingress,
                egress = spec.egress,
                seccompProfile = spec.seccompProfile,
                rulePolicies = spec.rulePolicies,
                subtract = spec.subtract,
            )

        fun fromContainer(
            groupPrefix: String,
            container: ContainerSpec,
        ): BehavioralSections =
            BehavioralSections(
                sourcePrefix = "$groupPrefix[${container.name}]",
                capabilities = container.capabilities,
                execs = container.execs,
                opens = container.opens,
                syscalls = container.syscalls,
                endpoints = container.endpoints,
                ingress = container.ingress,
                egress = container.egress,
                seccompProfile = container.seccompProfile,
                rulePolicies = container.rulePolicies,
                subtract = container.subtract,
            )
    }
}

internal object SbobProjectionSections {
    private const val MIN_TCP_PORT = 0
    private const val MAX_TCP_PORT = 65_535
    private const val TCP_PROTOCOL = "TCP"

    fun projectSyscalls(
        builder: WorkerPolicyBuilder,
        base: PolicyDefinition<*>,
        sections: BehavioralSections,
        entries: MutableList<SbobFidelityEntry>,
    ): Set<Syscall> {
        val floorSyscalls = Policy.JVM_FLOOR_SYSCALLS
        entries +=
            SbobFidelityEntry(
                category = SbobProjectionCategory.JVM_FLOOR,
                disposition = SbobProjectionDisposition.APPLIED,
                source = "${sections.sourcePrefix}.syscalls",
                detail = "Unioned mandatory JVM floor (${floorSyscalls.size} syscalls).",
            )
        val subtractedNonFloor = resolveSubtractedSyscalls(sections, floorSyscalls, entries)
        if (sections.syscalls.isEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SECTION_ABSENT,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = "${sections.sourcePrefix}.syscalls",
                    detail = "Syscalls list is empty or absent; base seccomp policy and JVM floor preserved.",
                )
        }
        val allowed = resolveAllowedSyscalls(sections, subtractedNonFloor, entries)
        val effectiveAllow = (allowed + floorSyscalls) - subtractedNonFloor
        applySyscallPlan(builder, base, effectiveAllow, subtractedNonFloor)
        return subtractedNonFloor
    }

    private fun resolveSubtractedSyscalls(
        sections: BehavioralSections,
        floorSyscalls: Set<Syscall>,
        entries: MutableList<SbobFidelityEntry>,
    ): Set<Syscall> {
        val out = linkedSetOf<Syscall>()
        val subtracts = sections.subtract?.syscalls.orEmpty()
        for (name in subtracts) {
            if (name == SbobPatternRenderer.PATH_WILDCARD) {
                Syscall.entries.filterTo(out) { it !in floorSyscalls }
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.IGNORED,
                        source = "${sections.sourcePrefix}.subtract.syscalls",
                        detail = "Wildcard syscall subtract cannot remove mandatory JVM floor syscalls.",
                    )
                continue
            }
            val parsed = Syscall.fromLinuxName(name)
            when {
                parsed == null ->
                    entries +=
                        SbobFidelityEntry(
                            category = SbobProjectionCategory.SYSCALL,
                            disposition = SbobProjectionDisposition.NOT_ENFORCED,
                            source = "${sections.sourcePrefix}.subtract.syscalls[$name]",
                            detail = "Unknown or non-lowercase Linux syscall name '$name' skipped.",
                        )
                parsed in floorSyscalls ->
                    entries +=
                        SbobFidelityEntry(
                            category = SbobProjectionCategory.JVM_FLOOR,
                            disposition = SbobProjectionDisposition.IGNORED,
                            source = "${sections.sourcePrefix}.subtract.syscalls[$name]",
                            detail = "Mandatory JVM coordination syscall '$name' kept despite subtract.",
                        )
                else -> out += parsed
            }
        }
        return out
    }

    private fun resolveAllowedSyscalls(
        sections: BehavioralSections,
        subtractedNonFloor: Set<Syscall>,
        entries: MutableList<SbobFidelityEntry>,
    ): Set<Syscall> {
        val allowed = linkedSetOf<Syscall>()
        for (name in sections.syscalls) {
            if (name == SbobPatternRenderer.PATH_WILDCARD) {
                Syscall.entries.filterTo(allowed) { it !in subtractedNonFloor }
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SYSCALL,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${sections.sourcePrefix}.syscalls",
                        detail = "Syscall wildcard '*' admits all known Linux syscalls.",
                    )
                continue
            }
            val parsed = Syscall.fromLinuxName(name)
            if (parsed == null) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SYSCALL,
                        disposition = SbobProjectionDisposition.NOT_ENFORCED,
                        source = "${sections.sourcePrefix}.syscalls[$name]",
                        detail = "Unknown or non-lowercase Linux syscall name '$name' skipped.",
                    )
            } else {
                allowed += parsed
            }
        }
        return allowed
    }

    private fun applySyscallPlan(
        builder: WorkerPolicyBuilder,
        base: PolicyDefinition<*>,
        effectiveAllow: Set<Syscall>,
        subtractedNonFloor: Set<Syscall>,
    ) {
        if (base.defaultAction == SeccompAction.ACT_ALLOW) {
            applyDenylistSyscalls(builder, base, effectiveAllow, subtractedNonFloor)
        } else {
            applyAllowlistSyscalls(builder, base, effectiveAllow, subtractedNonFloor)
        }
    }

    private fun applyDenylistSyscalls(
        builder: WorkerPolicyBuilder,
        base: PolicyDefinition<*>,
        effectiveAllow: Set<Syscall>,
        subtractedNonFloor: Set<Syscall>,
    ) {
        effectiveAllow.filter { base.syscallActions.containsKey(it) }.forEach { builder.unblock(it) }
        subtractedNonFloor.forEach { builder.block(it) }
    }

    private fun applyAllowlistSyscalls(
        builder: WorkerPolicyBuilder,
        base: PolicyDefinition<*>,
        effectiveAllow: Set<Syscall>,
        subtractedNonFloor: Set<Syscall>,
    ) {
        effectiveAllow.forEach { builder.allow(it) }
        subtractedNonFloor.filter { base.syscallActions.containsKey(it) }.forEach { builder.block(it) }
    }

    fun projectOpens(
        builder: WorkerPolicyBuilder,
        base: PolicyDefinition<*>,
        sections: BehavioralSections,
        baseCwd: Path?,
        entries: MutableList<SbobFidelityEntry>,
    ) = SbobOpenExecProjector.projectOpens(builder, base, sections, baseCwd, entries)

    fun projectExecs(
        builder: WorkerPolicyBuilder,
        base: PolicyDefinition<*>,
        sections: BehavioralSections,
        subtractedSyscalls: Set<Syscall>,
        baseCwd: Path?,
        entries: MutableList<SbobFidelityEntry>,
    ) = SbobOpenExecProjector.projectExecs(builder, base, sections, subtractedSyscalls, baseCwd, entries)

    fun projectNetwork(
        builder: WorkerPolicyBuilder,
        sections: BehavioralSections,
        entries: MutableList<SbobFidelityEntry>,
    ): Boolean {
        val connectPorts = collectDirectionPorts(sections.egress, sections.subtract?.egress.orEmpty(), "${sections.sourcePrefix}.egress", "${sections.sourcePrefix}.subtract.egress", entries)
        val bindPorts = collectDirectionPorts(sections.ingress, sections.subtract?.ingress.orEmpty(), "${sections.sourcePrefix}.ingress", "${sections.sourcePrefix}.subtract.ingress", entries)

        if (connectPorts.isNotEmpty()) {
            connectPorts.forEach { builder.allowTcpConnectPorts(it) }
        }
        if (bindPorts.isNotEmpty()) {
            bindPorts.forEach { builder.allowTcpBindPorts(it) }
        }
        val requiresAbi4 = connectPorts.isNotEmpty() || bindPorts.isNotEmpty()
        if (requiresAbi4) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.LANDLOCK_ABI,
                    disposition = SbobProjectionDisposition.APPLIED,
                    source = sections.sourcePrefix,
                    detail = "Landlock ABI 4+ required at install time for projected TCP port restrictions.",
                )
        }
        return requiresAbi4
    }

    private fun collectDirectionPorts(
        neighbors: List<NetworkNeighbor>,
        subtracts: List<NetworkNeighbor>,
        source: String,
        subtractSource: String,
        entries: MutableList<SbobFidelityEntry>,
    ): Set<Int> {
        if (neighbors.isEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SECTION_ABSENT,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = source,
                    detail = "Network direction list is empty or absent; base TCP port policy preserved.",
                )
            return emptySet()
        }
        val ports = linkedSetOf<Int>()
        for (neighbor in neighbors) {
            if (hasPeerQualifiers(neighbor)) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.NETWORK_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "$source[${neighborLabel(neighbor)}]",
                        detail = "DNS names, IPs, CIDRs, selectors, and service refs are not enforced by Landlock net rules; widened to numeric TCP port.",
                    )
            }
            for (port in neighbor.ports) {
                extractTcpPort(port, "$source[${neighborLabel(neighbor)}]", entries)?.let(ports::add)
            }
        }
        val subtractedPorts = collectPureTcpPortSubtracts(subtracts, subtractSource, entries)
        ports.removeAll(subtractedPorts)
        return ports
    }

    private fun collectPureTcpPortSubtracts(
        subtracts: List<NetworkNeighbor>,
        subtractSource: String,
        entries: MutableList<SbobFidelityEntry>,
    ): Set<Int> {
        val removed = linkedSetOf<Int>()
        for (sub in subtracts) {
            if (hasPeerQualifiers(sub)) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "$subtractSource[${neighborLabel(sub)}]",
                        detail = "Peer-qualified network subtract cannot revoke all hosts sharing a TCP port; ignored.",
                    )
                continue
            }
            for (port in sub.ports) {
                if (port.protocol.equals(TCP_PROTOCOL, ignoreCase = true) && port.port in MIN_TCP_PORT..MAX_TCP_PORT) {
                    removed += checkNotNull(port.port)
                }
            }
        }
        return removed
    }

    private fun extractTcpPort(
        port: Port,
        source: String,
        entries: MutableList<SbobFidelityEntry>,
    ): Int? {
        if (!port.protocol.equals(TCP_PROTOCOL, ignoreCase = true)) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.NETWORK_UNENFORCED,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = source,
                    detail = "Non-TCP protocol '${port.protocol}' cannot be enforced as a Landlock TCP port rule.",
                )
            return null
        }
        val portNum = port.port
        if (portNum == null || portNum !in MIN_TCP_PORT..MAX_TCP_PORT) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.NETWORK_UNENFORCED,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = source,
                    detail = "Missing or invalid TCP port (${portNum ?: "absent"}) cannot form a Landlock net rule.",
                )
            return null
        }
        return portNum
    }

    private fun hasPeerQualifiers(neighbor: NetworkNeighbor): Boolean =
        neighbor.dns != null ||
            neighbor.dnsNames.isNotEmpty() ||
            neighbor.ipAddress != null ||
            neighbor.ipAddresses.isNotEmpty() ||
            neighbor.podSelector != null ||
            neighbor.namespaceSelector != null ||
            neighbor.serviceSelector != null ||
            neighbor.serviceRefName != null ||
            neighbor.serviceRefNamespace != null ||
            neighbor.entity != null ||
            neighbor.extensions != null

    private fun neighborLabel(neighbor: NetworkNeighbor): String = neighbor.identifier ?: neighbor.dns ?: neighbor.ipAddress ?: "neighbor"
}
