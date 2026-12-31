package dev.mazewall.seccomp

import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall

// @ref: docs/architecture/enforcer-bpf.md#bpf-construction — chunked cBPF compilation, 8-bit jump limit, JVM floor disjointness

/**
 * A single per-syscall custom BPF inspection fragment emitted via [BpfBuilder.Active.expect].
 */
@MazewallInternal
public class BpfCustomRule(
    public val syscalls: List<Syscall> = emptyList(),
    public val syscallNumbers: List<Int> = emptyList(),
    public val label: String,
    public val emitter: BpfBuilder.Active.() -> BpfBuilder.Terminated,
) {
    internal fun resolveNumbers(arch: Arch): List<Int> =
        (syscalls.map { it.numberFor(arch) } + syscallNumbers)
            .filter { it >= 0 }
            .distinct()
            .sorted()
}

/**
 * A group of syscalls mapped uniformly to [action], emitted in bounded jump chunks (`<= chunkSize`).
 */
@MazewallInternal
public data class BpfActionGroup(
    public val action: SeccompAction,
    public val syscalls: List<Syscall> = emptyList(),
    public val extraNumbers: List<Int> = emptyList(),
    public val labelPrefix: String = "group",
) {
    internal fun resolveNumbers(arch: Arch): List<Int> =
        (syscalls.map { it.numberFor(arch) } + extraNumbers)
            .filter { it >= 0 }
            .distinct()
            .sorted()
}

/**
 * Declarative seccomp-BPF rule specification compiled by [BpfRuleCompiler].
 */
@MazewallInternal
public data class BpfRuleSet(
    public val arch: Arch,
    public val defaultAction: SeccompAction = SeccompAction.ACT_ALLOW,
    public val customRules: List<BpfCustomRule> = emptyList(),
    public val actionGroups: List<BpfActionGroup> = emptyList(),
    public val enforceJvmFloorDisjointness: Boolean = true,
    public val chunkSize: Int = BpfRuleCompiler.DEFAULT_CHUNK_SIZE,
    public val criticalOverlapMessagePrefix: String = "Seccomp denylist overlapped JVM critical syscalls",
)

/**
 * Unified, chunked classic-BPF compiler for all Mazewall seccomp composers.
 *
 * Enforces:
 * - architecture and x32 ABI guards via [BpfBuilder.Uninitialized.checkArch] / [BpfBuilder.ArchVerified.loadSyscallNr],
 * - duplicate-NR conflict detection across custom rules and action groups,
 * - JVM-floor disjointness for non-ALLOW action groups (when [BpfRuleSet.enforceJvmFloorDisjointness] is true),
 * - bounded linear jump chunks (`<= 100` syscalls per block) preventing 8-bit `jt`/`jf` overflow,
 * - static verification via [BpfStaticVerifier.verify].
 */
@MazewallInternal
public object BpfRuleCompiler {
    public const val DEFAULT_CHUNK_SIZE: Int = 100
    public const val MAX_CHUNK_SIZE: Int = 100

    public fun compile(ruleSet: BpfRuleSet): BpfProgram<BpfStatus.Verified> {
        require(ruleSet.chunkSize in 1..MAX_CHUNK_SIZE) {
            "BPF jump chunk size must be in 1..$MAX_CHUNK_SIZE, got ${ruleSet.chunkSize}"
        }
        val arch = ruleSet.arch
        val jvmCritical = if (ruleSet.enforceJvmFloorDisjointness) BpfFilter.getJvmCriticalNrs(arch) else emptySet()
        val claimedCustom = linkedMapOf<Int, String>()
        val resolvedCustom = resolveCustomRules(ruleSet.customRules, arch, claimedCustom)
        val resolvedGroups = resolveActionGroups(ruleSet, arch, claimedCustom, jvmCritical)

        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        for ((rule, nrs) in resolvedCustom) {
            for (nr in nrs) {
                builder.expect(nr, rule.emitter)
            }
        }

        // Merge duplicate NRs that share the same action across separate groups before emitting.
        val emitted = mutableSetOf<Int>()
        for ((group, rawNrs) in resolvedGroups) {
            if (group.action == ruleSet.defaultAction) continue
            val nrs = rawNrs.filter { emitted.add(it) }.sorted()
            if (nrs.isEmpty()) continue
            emitChunkedGroup(builder, nrs, group.action, group.labelPrefix, ruleSet.chunkSize)
        }

        return BpfStaticVerifier.verify(builder.ret(ruleSet.defaultAction).build())
    }

    private fun resolveCustomRules(
        rules: List<BpfCustomRule>,
        arch: Arch,
        claimedCustom: MutableMap<Int, String>,
    ): List<Pair<BpfCustomRule, List<Int>>> =
        rules.map { rule ->
            val nrs = rule.resolveNumbers(arch)
            for (nr in nrs) {
                val existing = claimedCustom.put(nr, rule.label)
                require(existing == null) {
                    "Duplicate custom BPF rule for syscall nr=$nr on ${arch.name}: '${existing.orEmpty()}' and '${rule.label}'"
                }
            }
            rule to nrs
        }

    private fun resolveActionGroups(
        ruleSet: BpfRuleSet,
        arch: Arch,
        claimedCustom: Map<Int, String>,
        jvmCritical: Set<Int>,
    ): List<Pair<BpfActionGroup, List<Int>>> {
        val actionByNr = linkedMapOf<Int, SeccompAction>()
        return ruleSet.actionGroups.map { group ->
            val nrs = group.resolveNumbers(arch)
            for (nr in nrs) {
                val customOwner = claimedCustom[nr]
                require(customOwner == null) {
                    "Syscall nr=$nr on ${arch.name} conflicts between custom rule '${customOwner.orEmpty()}' and action group '${group.labelPrefix}' (${group.action})"
                }
                val existingAction = actionByNr.put(nr, group.action)
                require(existingAction == null || existingAction == group.action) {
                    "Conflicting actions for syscall nr=$nr on ${arch.name}: ${existingAction ?: group.action} vs ${group.action} (group '${group.labelPrefix}')"
                }
            }
            if (ruleSet.enforceJvmFloorDisjointness && group.action != SeccompAction.ACT_ALLOW) {
                val overlap = nrs.filter { it in jvmCritical }
                require(overlap.isEmpty()) { "${ruleSet.criticalOverlapMessagePrefix}: $overlap" }
            }
            group to nrs
        }
    }

    internal fun emitChunkedGroup(
        builder: BpfBuilder.Active,
        nrs: List<Int>,
        action: SeccompAction,
        labelPrefix: String,
        chunkSize: Int = DEFAULT_CHUNK_SIZE,
    ) {
        if (nrs.isEmpty()) return
        builder.loadAbsolute(BpfFilter.SECCOMP_DATA_NR_OFFSET)
        for ((chunkIdx, chunk) in nrs.chunked(chunkSize).withIndex()) {
            val matchLabel = builder.nextLabel("${labelPrefix}_c${chunkIdx}_ret")
            val skipLabel = builder.nextLabel("${labelPrefix}_c${chunkIdx}_skip")
            for (nr in chunk) {
                builder.jumpIfEqual(nr, jt = matchLabel)
            }
            builder.jumpUnconditional(skipLabel)
            builder.mark(matchLabel)
            builder.ret(action)
            builder.mark(skipLabel)
        }
    }
}
