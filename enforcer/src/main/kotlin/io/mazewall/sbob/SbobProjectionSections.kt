package io.mazewall.sbob

import io.mazewall.enforcer.api.PolicyBuilder
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.SbobFidelityEntry
import io.mazewall.enforcer.api.SbobProjectionCategory
import io.mazewall.enforcer.api.SbobProjectionDisposition
import io.mazewall.enforcer.api.allowFsExecute
import io.mazewall.enforcer.api.allowTcpBindPortSet
import io.mazewall.enforcer.api.allowTcpConnectPortSet
import io.mazewall.enforcer.engine.JvmFloorPresets
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.sbob.schema.RuntimeProfileDocument.ContainerSpec
import io.mazewall.sbob.schema.RuntimeProfileDocument.Endpoint
import io.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import io.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import io.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import io.mazewall.sbob.schema.RuntimeProfileDocument.Port
import io.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import io.mazewall.sbob.schema.RuntimeProfileDocument.Subtract
import io.mazewall.sbob.schema.SbobPatternRenderer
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
    private const val ROOT_PATH = "/"

    fun projectSyscalls(
        builder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        base: PolicyDefinition<*>,
        sections: BehavioralSections,
        entries: MutableList<SbobFidelityEntry>,
    ): Pair<PolicyBuilder<PolicyScope.ThreadLocalOnly>, Set<Syscall>> {
        val floorSyscalls = JvmFloorPresets.fullJvmFloor().toSet()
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
        return builder to subtractedNonFloor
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
        builder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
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
        builder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        base: PolicyDefinition<*>,
        effectiveAllow: Set<Syscall>,
        subtractedNonFloor: Set<Syscall>,
    ) {
        effectiveAllow.filter { base.syscallActions.containsKey(it) }.forEach { builder.unblock(it) }
        subtractedNonFloor.forEach { builder.block(it) }
    }

    private fun applyAllowlistSyscalls(
        builder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        base: PolicyDefinition<*>,
        effectiveAllow: Set<Syscall>,
        subtractedNonFloor: Set<Syscall>,
    ) {
        effectiveAllow.forEach { builder.allow(it) }
        subtractedNonFloor.filter { base.syscallActions.containsKey(it) }.forEach { builder.block(it) }
    }

    private class ModePathSets(
        val reads: Set<String>,
        val writes: Set<String>,
    )

    private class OpenProjectionState(
        val sourcePrefix: String,
        val base: ModePathSets,
        val subtracted: ModePathSets,
        val baseCwd: Path?,
        val entries: MutableList<SbobFidelityEntry>,
    ) {
        val readCandidates: MutableSet<String> = linkedSetOf()
        val writeCandidates: MutableSet<String> = linkedSetOf()
        val widenedParents: MutableSet<String> = linkedSetOf()
    }

    private class ExecProjectionState(
        val sourcePrefix: String,
        val baseExecs: Set<String>,
        val subtractedExecs: Set<String>,
        val baseCwd: Path?,
        val entries: MutableList<SbobFidelityEntry>,
    ) {
        val execCandidates: MutableSet<String> = linkedSetOf()
        val widenedParents: MutableSet<String> = linkedSetOf()
    }

    fun projectOpens(
        initialBuilder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        base: PolicyDefinition<*>,
        sections: BehavioralSections,
        baseCwd: Path?,
        entries: MutableList<SbobFidelityEntry>,
    ): PolicyBuilder<PolicyScope.ThreadLocalOnly> {
        if (sections.opens.isEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SECTION_ABSENT,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = "${sections.sourcePrefix}.opens",
                    detail = "Opens list is empty or absent; base read/write rules preserved.",
                )
        }
        val baseModes = ModePathSets(base.allowedFsReadPaths.map { it.value }.toSet(), base.allowedFsWritePaths.map { it.value }.toSet())
        val subtractedModes = collectSubtractedOpens(sections, baseCwd, entries)
        val state = OpenProjectionState(sections.sourcePrefix, baseModes, subtractedModes, baseCwd, entries)

        for (open in sections.opens) {
            recordOpenConstraints(open, sections.sourcePrefix, entries)
            val grantsRead = "O_RDONLY" in open.flags || "O_RDWR" in open.flags
            val grantsWrite = "O_WRONLY" in open.flags || "O_RDWR" in open.flags || "O_CREAT" in open.flags
            if (!grantsRead && !grantsWrite) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.OPEN_PATH,
                        disposition = SbobProjectionDisposition.NOT_ENFORCED,
                        source = "${sections.sourcePrefix}.opens[${open.path}]",
                        detail = "Open entry carries no Landlock read/write flags (${open.flags}); skipped.",
                    )
                continue
            }
            classifyAndStageOpen(open.path, grantsRead, grantsWrite, state)
        }

        reportHoleSubtracts(subtractedModes.reads + subtractedModes.writes, state.widenedParents, "${sections.sourcePrefix}.subtract.opens", entries)

        var builder = initialBuilder
        val prunedReads = PathNormalizer.normalizeAndPrune(state.readCandidates + baseModes.reads, baseCwd)
        val prunedWrites = PathNormalizer.normalizeAndPrune(state.writeCandidates + baseModes.writes, baseCwd)
        for (path in prunedReads) {
            builder = builder.allowFsRead(SandboxedPath.of(path, allowNonExistent = true))
        }
        for (path in prunedWrites) {
            builder = builder.allowFsWrite(SandboxedPath.of(path, allowNonExistent = true))
        }
        return builder
    }

    private fun recordOpenConstraints(
        open: OpenCall,
        sourcePrefix: String,
        entries: MutableList<SbobFidelityEntry>,
    ) {
        if (open.processes.isNotEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.OPEN_CONSTRAINT,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = "$sourcePrefix.opens[${open.path}]",
                    detail = "Process qualifier (${open.processes.joinToString()}) is not enforced by Landlock; widened process-wide.",
                )
        }
    }

    private fun collectSubtractedOpens(
        sections: BehavioralSections,
        baseCwd: Path?,
        entries: MutableList<SbobFidelityEntry>,
    ): ModePathSets {
        val reads = linkedSetOf<String>()
        val writes = linkedSetOf<String>()
        for (sub in sections.subtract?.opens.orEmpty()) {
            if (sub.processes.isNotEmpty()) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${sections.sourcePrefix}.subtract.opens[${sub.path}]",
                        detail = "Process-scoped open subtract cannot be enforced by Landlock; ignored.",
                    )
                continue
            }
            val classification = SbobPathPattern.classify(sub.path)
            if (classification !is SbobPathClassification.Literal) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${sections.sourcePrefix}.subtract.opens[${sub.path}]",
                        detail = "Non-literal open subtract pattern cannot be expressed in Landlock; ignored.",
                    )
                continue
            }
            val normalized = PathNormalizer.normalizeAndPrune(setOf(classification.rawPath), baseCwd).single()
            val allModes = sub.flags.isEmpty()
            if (allModes || "O_RDONLY" in sub.flags || "O_RDWR" in sub.flags) {
                reads += normalized
            }
            if (allModes || "O_WRONLY" in sub.flags || "O_RDWR" in sub.flags || "O_CREAT" in sub.flags) {
                writes += normalized
            }
        }
        return ModePathSets(reads, writes)
    }

    private fun classifyAndStageOpen(
        openPath: String,
        grantsRead: Boolean,
        grantsWrite: Boolean,
        state: OpenProjectionState,
    ) {
        when (val classification = SbobPathPattern.classify(openPath)) {
            is SbobPathClassification.DeadPattern ->
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.OPEN_PATH,
                        disposition = SbobProjectionDisposition.NOT_ENFORCED,
                        source = "${state.sourcePrefix}.opens[$openPath]",
                        detail = classification.reason,
                    )
            is SbobPathClassification.Literal -> {
                val resolved = PathNormalizer.normalizeAndPrune(setOf(classification.rawPath), state.baseCwd).single()
                stageLiteralOpen(openPath, resolved, grantsRead, grantsWrite, state)
            }
            is SbobPathClassification.WidenedParent -> {
                val resolvedParent = PathNormalizer.normalizeAndPrune(setOf(classification.parentPath), state.baseCwd).single()
                state.widenedParents += resolvedParent
                if (grantsRead) state.readCandidates += resolvedParent
                if (grantsWrite) state.writeCandidates += resolvedParent
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.OPEN_PATH,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${state.sourcePrefix}.opens[$openPath]",
                        detail = classification.reason,
                    )
            }
            is SbobPathClassification.UnrestrictedRoot -> {
                state.widenedParents += ROOT_PATH
                if (grantsRead && ROOT_PATH !in state.base.reads) state.readCandidates += ROOT_PATH
                if (grantsWrite && ROOT_PATH !in state.base.writes) state.writeCandidates += ROOT_PATH
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.OPEN_PATH,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${state.sourcePrefix}.opens[$openPath]",
                        detail = classification.reason,
                    )
            }
        }
    }

    private fun stageLiteralOpen(
        openPath: String,
        resolved: String,
        grantsRead: Boolean,
        grantsWrite: Boolean,
        state: OpenProjectionState,
    ) {
        if (grantsRead) {
            if (resolved in state.subtracted.reads) {
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.OPEN_PATH,
                        disposition = SbobProjectionDisposition.IGNORED,
                        source = "${state.sourcePrefix}.opens[$openPath]",
                        detail = "Literal read grant '$resolved' denied by subtract.opens.",
                    )
            } else {
                state.readCandidates += resolved
            }
        }
        if (grantsWrite) {
            if (resolved in state.subtracted.writes) {
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.OPEN_PATH,
                        disposition = SbobProjectionDisposition.IGNORED,
                        source = "${state.sourcePrefix}.opens[$openPath]",
                        detail = "Literal write grant '$resolved' denied by subtract.opens.",
                    )
            } else {
                state.writeCandidates += resolved
            }
        }
    }

    fun projectExecs(
        initialBuilder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        base: PolicyDefinition<*>,
        sections: BehavioralSections,
        subtractedSyscalls: Set<Syscall>,
        baseCwd: Path?,
        entries: MutableList<SbobFidelityEntry>,
    ): PolicyBuilder<PolicyScope.ThreadLocalOnly> {
        if (sections.execs.isEmpty()) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.SECTION_ABSENT,
                    disposition = SbobProjectionDisposition.NOT_ENFORCED,
                    source = "${sections.sourcePrefix}.execs",
                    detail = "Execs list is empty or absent; base execute policy preserved.",
                )
        }
        val baseExecs = base.allowedFsExecutePaths.map { it.value }.toSet()
        val subtractedExecs = collectSubtractedExecs(sections, baseCwd, entries)
        val state = ExecProjectionState(sections.sourcePrefix, baseExecs, subtractedExecs, baseCwd, entries)

        for (exec in sections.execs) {
            recordExecConstraints(exec, sections.sourcePrefix, entries)
            classifyAndStageExec(exec.path, state)
        }

        reportHoleSubtracts(subtractedExecs, state.widenedParents, "${sections.sourcePrefix}.subtract.execs", entries)

        var builder = initialBuilder
        if (state.execCandidates.isNotEmpty()) {
            val pruned = PathNormalizer.normalizeAndPrune(state.execCandidates + baseExecs, baseCwd)
            for (path in pruned) {
                builder = builder.allowFsExecute(SandboxedPath.of(path, allowNonExistent = true))
            }
            allowExecSyscallsIfNotSubtracted(builder, base, subtractedSyscalls)
        }
        return builder
    }

    private fun recordExecConstraints(
        exec: ExecCall,
        sourcePrefix: String,
        entries: MutableList<SbobFidelityEntry>,
    ) {
        if (exec.args != null || exec.argsRegex != null || exec.envs.isNotEmpty() || exec.argsRequired == true) {
            entries +=
                SbobFidelityEntry(
                    category = SbobProjectionCategory.EXEC_CONSTRAINT,
                    disposition = SbobProjectionDisposition.WIDENED,
                    source = "$sourcePrefix.execs[${exec.path}]",
                    detail = "Argument/environment constraints are not enforced by kernel policy; widened to path execute grant.",
                )
        }
    }

    private fun collectSubtractedExecs(
        sections: BehavioralSections,
        baseCwd: Path?,
        entries: MutableList<SbobFidelityEntry>,
    ): Set<String> {
        val out = linkedSetOf<String>()
        for (sub in sections.subtract?.execs.orEmpty()) {
            val isUnconstrainedArgs = sub.args == null || sub.args == listOf(SbobPatternRenderer.ARGV_WILDCARD)
            val isPathWide = isUnconstrainedArgs && sub.argsRegex == null && sub.argsRequired != true && sub.envs.isEmpty()
            if (!isPathWide) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${sections.sourcePrefix}.subtract.execs[${sub.path}]",
                        detail = "Argument- or env-scoped exec subtract cannot be enforced by Landlock; ignored.",
                    )
                continue
            }
            val classification = SbobPathPattern.classify(sub.path)
            if (classification !is SbobPathClassification.Literal) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${sections.sourcePrefix}.subtract.execs[${sub.path}]",
                        detail = "Non-literal exec subtract pattern cannot be expressed in Landlock; ignored.",
                    )
                continue
            }
            out += PathNormalizer.normalizeAndPrune(setOf(classification.rawPath), baseCwd).single()
        }
        return out
    }

    private fun classifyAndStageExec(
        execPath: String,
        state: ExecProjectionState,
    ) {
        when (val classification = SbobPathPattern.classify(execPath)) {
            is SbobPathClassification.DeadPattern ->
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.EXEC_PATH,
                        disposition = SbobProjectionDisposition.NOT_ENFORCED,
                        source = "${state.sourcePrefix}.execs[$execPath]",
                        detail = classification.reason,
                    )
            is SbobPathClassification.Literal -> {
                val resolved = PathNormalizer.normalizeAndPrune(setOf(classification.rawPath), state.baseCwd).single()
                if (resolved in state.subtractedExecs) {
                    state.entries +=
                        SbobFidelityEntry(
                            category = SbobProjectionCategory.EXEC_PATH,
                            disposition = SbobProjectionDisposition.IGNORED,
                            source = "${state.sourcePrefix}.execs[$execPath]",
                            detail = "Literal execute grant '$resolved' denied by path-wide subtract.execs.",
                        )
                } else {
                    state.execCandidates += resolved
                }
            }
            is SbobPathClassification.WidenedParent -> {
                val resolvedParent = PathNormalizer.normalizeAndPrune(setOf(classification.parentPath), state.baseCwd).single()
                state.widenedParents += resolvedParent
                state.execCandidates += resolvedParent
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.EXEC_PATH,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${state.sourcePrefix}.execs[$execPath]",
                        detail = classification.reason,
                    )
            }
            is SbobPathClassification.UnrestrictedRoot -> {
                state.widenedParents += ROOT_PATH
                if (ROOT_PATH !in state.baseExecs) state.execCandidates += ROOT_PATH
                state.entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.EXEC_PATH,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "${state.sourcePrefix}.execs[$execPath]",
                        detail = classification.reason,
                    )
            }
        }
    }

    private fun allowExecSyscallsIfNotSubtracted(
        builder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        base: PolicyDefinition<*>,
        subtractedSyscalls: Set<Syscall>,
    ) {
        val execSyscalls = listOf(Syscall.EXECVE, Syscall.EXECVEAT)
        for (syscall in execSyscalls) {
            if (syscall in subtractedSyscalls) continue
            if (base.defaultAction == SeccompAction.ACT_ALLOW) {
                if (base.syscallActions.containsKey(syscall)) {
                    builder.unblock(syscall)
                }
            } else {
                builder.allow(syscall)
            }
        }
    }

    private fun reportHoleSubtracts(
        subtractedLiterals: Set<String>,
        widenedParents: Set<String>,
        source: String,
        entries: MutableList<SbobFidelityEntry>,
    ) {
        if (widenedParents.isEmpty() || subtractedLiterals.isEmpty()) return
        for (subtracted in subtractedLiterals) {
            val subPath = Path.of(subtracted)
            val coveredBy = widenedParents.firstOrNull { parent -> subPath.startsWith(Path.of(parent)) }
            if (coveredBy != null) {
                entries +=
                    SbobFidelityEntry(
                        category = SbobProjectionCategory.SUBTRACT_UNENFORCED,
                        disposition = SbobProjectionDisposition.WIDENED,
                        source = "$source[$subtracted]",
                        detail = "Cannot punch Landlock hole '$subtracted' inside widened parent grant '$coveredBy'; parent grant kept.",
                    )
            }
        }
    }

    fun projectNetwork(
        initialBuilder: PolicyBuilder<PolicyScope.ThreadLocalOnly>,
        sections: BehavioralSections,
        entries: MutableList<SbobFidelityEntry>,
    ): Pair<PolicyBuilder<PolicyScope.ThreadLocalOnly>, Boolean> {
        val connectPorts = collectDirectionPorts(sections.egress, sections.subtract?.egress.orEmpty(), "${sections.sourcePrefix}.egress", "${sections.sourcePrefix}.subtract.egress", entries)
        val bindPorts = collectDirectionPorts(sections.ingress, sections.subtract?.ingress.orEmpty(), "${sections.sourcePrefix}.ingress", "${sections.sourcePrefix}.subtract.ingress", entries)

        var builder = initialBuilder
        if (connectPorts.isNotEmpty()) {
            builder = builder.allowTcpConnectPortSet(connectPorts)
        }
        if (bindPorts.isNotEmpty()) {
            builder = builder.allowTcpBindPortSet(bindPorts)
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
        return builder to requiresAbi4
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
