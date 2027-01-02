package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.platform.lifecycle.SandboxedPath
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import java.util.TreeMap

/**
 * A declarative security policy definition.
 *
 * This class represents the immutable data model of security rules (syscalls, paths, flags)
 * as part of the decoupled Policy architecture. It adheres to the Single Responsibility Principle (SRP)
 * by focusing exclusively on rule representation and algebraic composition, delegating
 * construction to [ProcessPolicyBuilder] or [WorkerPolicyBuilder] and compilation artifacts to [CompiledSandbox].
 */
public class PolicyDefinition<out S : PolicyScope> internal constructor(
    public val defaultAction: SeccompAction = SeccompAction.ACT_ALLOW,
    syscallActions: Map<Syscall, SeccompAction> = emptyMap(),
    public val allowMmapExec: Boolean = true,
    public val allowNonThreadClone: Boolean = false,
    /**
     * Whether unsafe prctl options are allowed.
     *
     * WARNING: This option is extremely dangerous and inherently vulnerable to concurrent memory mutation
     * attacks (TOCTOU) by sibling threads. See [WorkerPolicyBuilder.allowUnsafePrctl] for more details.
     */
    public val allowUnsafePrctl: Boolean = false,
    public val lockIntelCet: Boolean = false,
    allowedFsReadPaths: Set<SandboxedPath> = emptySet(),
    allowedFsWritePaths: Set<SandboxedPath> = emptySet(),
    internal val enforceFilesystemLandlock: Boolean = false,
    customViolationPhrases: List<String> = emptyList(),
    customViolationRegexes: List<Regex> = emptyList(),
    allowedFsExecutePaths: Set<SandboxedPath> = emptySet(),
    public val tcpConnectPolicy: TcpPortPolicy = TcpPortPolicy.Unrestricted,
    public val tcpBindPolicy: TcpPortPolicy = TcpPortPolicy.Unrestricted,
    internal val allowIoUringWithKernelRestriction: Boolean = false,
    public val allowedSocketDomains: SocketDomainPolicy = SocketDomainPolicy.Unrestricted,
    private val processScopeClaimed: Boolean = false,
) {
    public constructor(
        defaultAction: SeccompAction = SeccompAction.ACT_ALLOW,
        syscallActions: Map<Syscall, SeccompAction> = emptyMap(),
        allowMmapExec: Boolean = true,
        allowNonThreadClone: Boolean = false,
        allowUnsafePrctl: Boolean = false,
        lockIntelCet: Boolean = false,
        allowedFsReadPaths: Set<SandboxedPath> = emptySet(),
        allowedFsWritePaths: Set<SandboxedPath> = emptySet(),
        enforceLandlock: Boolean = false,
        customViolationPhrases: List<String> = emptyList(),
        customViolationRegexes: List<Regex> = emptyList(),
    ) : this(
        defaultAction = defaultAction,
        syscallActions = syscallActions,
        allowMmapExec = allowMmapExec,
        allowNonThreadClone = allowNonThreadClone,
        allowUnsafePrctl = allowUnsafePrctl,
        lockIntelCet = lockIntelCet,
        allowedFsReadPaths = allowedFsReadPaths,
        allowedFsWritePaths = allowedFsWritePaths,
        enforceFilesystemLandlock = enforceLandlock,
        customViolationPhrases = customViolationPhrases,
        customViolationRegexes = customViolationRegexes,
        allowedFsExecutePaths = emptySet(),
        tcpConnectPolicy = TcpPortPolicy.Unrestricted,
        tcpBindPolicy = TcpPortPolicy.Unrestricted,
        allowIoUringWithKernelRestriction = false,
        allowedSocketDomains = SocketDomainPolicy.Unrestricted,
        processScopeClaimed = false,
    )

    public val syscallActions: Map<Syscall, SeccompAction> = java.util.Map.copyOf(syscallActions)
    public val allowedFsReadPaths: Set<SandboxedPath> = java.util.Set.copyOf(allowedFsReadPaths)
    public val allowedFsWritePaths: Set<SandboxedPath> = java.util.Set.copyOf(allowedFsWritePaths)
    public val allowedFsExecutePaths: Set<SandboxedPath> = java.util.Set.copyOf(allowedFsExecutePaths)
    public val customViolationPhrases: List<String> = java.util.List.copyOf(customViolationPhrases)
    public val customViolationRegexes: List<Regex> = java.util.List.copyOf(customViolationRegexes)

    internal val requiresLandlockNet: Boolean
        get() = tcpConnectPolicy !is TcpPortPolicy.Unrestricted || tcpBindPolicy !is TcpPortPolicy.Unrestricted

    internal val enforceLandlock: Boolean
        get() = enforceFilesystemLandlock || requiresLandlockNet

    public operator fun component1(): SeccompAction = defaultAction

    public operator fun component2(): Map<Syscall, SeccompAction> = syscallActions

    public operator fun component3(): Boolean = allowMmapExec

    public operator fun component4(): Boolean = allowNonThreadClone

    public operator fun component5(): Boolean = allowUnsafePrctl

    public operator fun component6(): Boolean = lockIntelCet

    public operator fun component7(): Set<SandboxedPath> = allowedFsReadPaths

    public operator fun component8(): Set<SandboxedPath> = allowedFsWritePaths

    public operator fun component9(): Boolean = enforceFilesystemLandlock

    public operator fun component10(): List<String> = customViolationPhrases

    public operator fun component11(): List<Regex> = customViolationRegexes

    public fun copy(
        defaultAction: SeccompAction = this.defaultAction,
        syscallActions: Map<Syscall, SeccompAction> = this.syscallActions,
        allowMmapExec: Boolean = this.allowMmapExec,
        allowNonThreadClone: Boolean = this.allowNonThreadClone,
        allowUnsafePrctl: Boolean = this.allowUnsafePrctl,
        lockIntelCet: Boolean = this.lockIntelCet,
        allowedFsReadPaths: Set<SandboxedPath> = this.allowedFsReadPaths,
        allowedFsWritePaths: Set<SandboxedPath> = this.allowedFsWritePaths,
        enforceLandlock: Boolean = this.enforceFilesystemLandlock,
        customViolationPhrases: List<String> = this.customViolationPhrases,
        customViolationRegexes: List<Regex> = this.customViolationRegexes,
    ): PolicyDefinition<S> =
        copyExtended(
            defaultAction = defaultAction,
            syscallActions = syscallActions,
            allowMmapExec = allowMmapExec,
            allowNonThreadClone = allowNonThreadClone,
            allowUnsafePrctl = allowUnsafePrctl,
            lockIntelCet = lockIntelCet,
            allowedFsReadPaths = allowedFsReadPaths,
            allowedFsWritePaths = allowedFsWritePaths,
            enforceFilesystemLandlock = enforceLandlock,
            customViolationPhrases = customViolationPhrases,
            customViolationRegexes = customViolationRegexes,
        )

    public fun copy(
        defaultAction: SeccompAction = this.defaultAction,
        syscallActions: Map<Syscall, SeccompAction> = this.syscallActions,
        allowMmapExec: Boolean = this.allowMmapExec,
        allowNonThreadClone: Boolean = this.allowNonThreadClone,
        allowUnsafePrctl: Boolean = this.allowUnsafePrctl,
        lockIntelCet: Boolean = this.lockIntelCet,
        allowedFsReadPaths: Set<SandboxedPath> = this.allowedFsReadPaths,
        allowedFsWritePaths: Set<SandboxedPath> = this.allowedFsWritePaths,
        enforceLandlock: Boolean = this.enforceFilesystemLandlock,
        customViolationPhrases: List<String> = this.customViolationPhrases,
        customViolationRegexes: List<Regex> = this.customViolationRegexes,
        allowedFsExecutePaths: Set<SandboxedPath> = this.allowedFsExecutePaths,
        tcpConnectPolicy: TcpPortPolicy = this.tcpConnectPolicy,
        tcpBindPolicy: TcpPortPolicy = this.tcpBindPolicy,
        allowedSocketDomains: SocketDomainPolicy = this.allowedSocketDomains,
    ): PolicyDefinition<S> =
        copyExtended(
            defaultAction = defaultAction,
            syscallActions = syscallActions,
            allowMmapExec = allowMmapExec,
            allowNonThreadClone = allowNonThreadClone,
            allowUnsafePrctl = allowUnsafePrctl,
            lockIntelCet = lockIntelCet,
            allowedFsReadPaths = allowedFsReadPaths,
            allowedFsWritePaths = allowedFsWritePaths,
            enforceFilesystemLandlock = enforceLandlock,
            customViolationPhrases = customViolationPhrases,
            customViolationRegexes = customViolationRegexes,
            allowedFsExecutePaths = allowedFsExecutePaths,
            tcpConnectPolicy = tcpConnectPolicy,
            tcpBindPolicy = tcpBindPolicy,
            allowedSocketDomains = allowedSocketDomains,
        )

    internal fun copyExtended(
        defaultAction: SeccompAction = this.defaultAction,
        syscallActions: Map<Syscall, SeccompAction> = this.syscallActions,
        allowMmapExec: Boolean = this.allowMmapExec,
        allowNonThreadClone: Boolean = this.allowNonThreadClone,
        allowUnsafePrctl: Boolean = this.allowUnsafePrctl,
        lockIntelCet: Boolean = this.lockIntelCet,
        allowedFsReadPaths: Set<SandboxedPath> = this.allowedFsReadPaths,
        allowedFsWritePaths: Set<SandboxedPath> = this.allowedFsWritePaths,
        enforceFilesystemLandlock: Boolean = this.enforceFilesystemLandlock,
        customViolationPhrases: List<String> = this.customViolationPhrases,
        customViolationRegexes: List<Regex> = this.customViolationRegexes,
        allowedFsExecutePaths: Set<SandboxedPath> = this.allowedFsExecutePaths,
        tcpConnectPolicy: TcpPortPolicy = this.tcpConnectPolicy,
        tcpBindPolicy: TcpPortPolicy = this.tcpBindPolicy,
        allowIoUringWithKernelRestriction: Boolean = this.allowIoUringWithKernelRestriction,
        allowedSocketDomains: SocketDomainPolicy = this.allowedSocketDomains,
        processScopeClaimed: Boolean = this.processScopeClaimed,
    ): PolicyDefinition<S> {
        val copied =
            PolicyDefinition<S>(
                defaultAction = defaultAction,
                syscallActions = syscallActions,
                allowMmapExec = allowMmapExec,
                allowNonThreadClone = allowNonThreadClone,
                allowUnsafePrctl = allowUnsafePrctl,
                lockIntelCet = lockIntelCet,
                allowedFsReadPaths = allowedFsReadPaths,
                allowedFsWritePaths = allowedFsWritePaths,
                enforceFilesystemLandlock = enforceFilesystemLandlock,
                customViolationPhrases = customViolationPhrases,
                customViolationRegexes = customViolationRegexes,
                allowedFsExecutePaths = allowedFsExecutePaths,
                tcpConnectPolicy = tcpConnectPolicy,
                tcpBindPolicy = tcpBindPolicy,
                allowIoUringWithKernelRestriction = allowIoUringWithKernelRestriction,
                allowedSocketDomains = allowedSocketDomains,
                processScopeClaimed = processScopeClaimed,
            )
        if (processScopeClaimed) copied.requireNoWorkerFilesystemIntent()
        return copied
    }

    internal fun withProcessScopeClaim(): PolicyDefinition<S> {
        requireNoWorkerFilesystemIntent()
        return if (processScopeClaimed) this else copyExtended(processScopeClaimed = true)
    }

    internal fun isProcessClaimed(): Boolean = processScopeClaimed

    override fun equals(other: Any?): Boolean = this === other || (other is PolicyDefinition<*> && hasSameScalarRules(other) && hasSameCollections(other))

    private fun hasSameScalarRules(other: PolicyDefinition<*>): Boolean =
        defaultAction == other.defaultAction &&
            allowMmapExec == other.allowMmapExec &&
            allowNonThreadClone == other.allowNonThreadClone &&
            allowUnsafePrctl == other.allowUnsafePrctl &&
            lockIntelCet == other.lockIntelCet &&
            enforceFilesystemLandlock == other.enforceFilesystemLandlock &&
            tcpConnectPolicy == other.tcpConnectPolicy &&
            tcpBindPolicy == other.tcpBindPolicy &&
            allowIoUringWithKernelRestriction == other.allowIoUringWithKernelRestriction

    private fun hasSameCollections(other: PolicyDefinition<*>): Boolean =
        syscallActions == other.syscallActions &&
            allowedFsReadPaths == other.allowedFsReadPaths &&
            allowedFsWritePaths == other.allowedFsWritePaths &&
            allowedFsExecutePaths == other.allowedFsExecutePaths &&
            allowedSocketDomains == other.allowedSocketDomains &&
            customViolationPhrases == other.customViolationPhrases &&
            regexKeys(customViolationRegexes) == regexKeys(other.customViolationRegexes)

    private fun regexKeys(regexes: List<Regex>): List<Pair<String, Set<RegexOption>>> = regexes.map { it.pattern to it.options }

    override fun hashCode(): Int =
        java.util.Objects.hash(
            defaultAction,
            syscallActions,
            allowMmapExec,
            allowNonThreadClone,
            allowUnsafePrctl,
            lockIntelCet,
            allowedFsReadPaths,
            allowedFsWritePaths,
            allowedFsExecutePaths,
            enforceFilesystemLandlock,
            tcpConnectPolicy,
            tcpBindPolicy,
            allowIoUringWithKernelRestriction,
            allowedSocketDomains,
            customViolationPhrases,
            regexKeys(customViolationRegexes),
        )

    override fun toString(): String =
        "PolicyDefinition(defaultAction=$defaultAction, syscallActions=$syscallActions, " +
            "allowMmapExec=$allowMmapExec, allowNonThreadClone=$allowNonThreadClone, " +
            "allowUnsafePrctl=$allowUnsafePrctl, lockIntelCet=$lockIntelCet, " +
            "allowedFsReadPaths=$allowedFsReadPaths, allowedFsWritePaths=$allowedFsWritePaths, " +
            "allowedFsExecutePaths=$allowedFsExecutePaths, " +
            "enforceFilesystemLandlock=$enforceFilesystemLandlock, " +
            "tcpConnectPolicy=$tcpConnectPolicy, tcpBindPolicy=$tcpBindPolicy, " +
            "allowIoUringWithKernelRestriction=$allowIoUringWithKernelRestriction, " +
            "allowedSocketDomains=$allowedSocketDomains, " +
            "customViolationPhrases=$customViolationPhrases, " +
            "customViolationRegexes=$customViolationRegexes)"

    public val hasSupervisedSyscalls: Boolean get() =
        syscallActions.values.any { it == SeccompAction.ACT_NOTIFY } ||
            defaultAction == SeccompAction.ACT_NOTIFY

    public val argumentRules: PolicyArgumentRules get() = PolicyArgumentRules.of(this)

    /** Returns true if the given [syscall] is unconditionally allowed by this policy. */
    public fun isSyscallAllowed(syscall: Syscall): Boolean {
        val action = syscallActions[syscall] ?: defaultAction
        return action == SeccompAction.ACT_ALLOW
    }

    /** Returns the concrete syscall numbers and their associated actions for the given [arch]. */
    public fun syscallActionNumbers(arch: Arch): Map<Int, SeccompAction> {
        val result = TreeMap<Int, SeccompAction>()
        for ((syscall, action) in syscallActions) {
            val nr = syscall.numberFor(arch)
            if (nr >= 0) {
                val current = result[nr]
                if (current == null) {
                    result[nr] = action
                } else {
                    result[nr] = current.stricter(action)
                }
            }
        }
        return result
    }

    public companion object {
        /**
         * Composes multiple policies into a single one.
         * Prefer [intersection] when the intent is "strictest wins".
         */
        @JvmStatic
        public fun <S : PolicyScope> combine(vararg policies: PolicyDefinition<out S>): PolicyDefinition<S> = combineAllClaimingScope(policies.asList())

        internal fun <S : PolicyScope> combineAllClaimingScope(policies: List<PolicyDefinition<S>>): PolicyDefinition<S> {
            val combined: PolicyDefinition<S> = combineDefinitions(policies)
            return if (policies.all { it.isProcessClaimed() }) combined.withProcessScopeClaim() else combined
        }

        internal fun combineAsThreadLocal(vararg policies: PolicyDefinition<*>): PolicyDefinition<PolicyScope.ThreadLocalOnly> = combineDefinitions(policies.asList())

        internal fun <S : PolicyScope> combineAll(policies: List<PolicyDefinition<S>>): PolicyDefinition<S> = combineDefinitions(policies)

        private fun <S : PolicyScope> combineDefinitions(policies: List<PolicyDefinition<*>>): PolicyDefinition<S> {
            require(policies.isNotEmpty()) { "At least one policy is required" }

            val combinedDefaultAction =
                policies.map { it.defaultAction }.reduce { a, b -> a.stricter(b) }

            val combinedSyscalls = mutableMapOf<Syscall, SeccompAction>()
            val allSyscalls = policies.flatMapTo(mutableSetOf()) { it.syscallActions.keys }
            for (syscall in allSyscalls) {
                val effective =
                    policies
                        .map { it.syscallActions[syscall] ?: it.defaultAction }
                        .reduce { a, b -> a.stricter(b) }
                combinedSyscalls[syscall] = effective
            }

            val mmapExec = policies.all { it.allowMmapExec }
            val cloneNonThread = policies.all { it.allowNonThreadClone }
            val unsafePrctl = policies.all { it.allowUnsafePrctl }
            val lockCet = policies.any { it.lockIntelCet }

            val fsLandlockPolicies = policies.filter { it.enforceFilesystemLandlock }
            val fsReads = intersectLandlockPaths(fsLandlockPolicies) { it.allowedFsReadPaths }
            val fsWrites = intersectLandlockPaths(fsLandlockPolicies) { it.allowedFsWritePaths }
            val fsExecs = intersectLandlockPaths(fsLandlockPolicies) { it.allowedFsExecutePaths }
            val enforceFilesystemLandlock = fsLandlockPolicies.isNotEmpty()
            val combinedTcpConnect = policies.map { it.tcpConnectPolicy }.reduce(TcpPortPolicy::intersect)
            val combinedTcpBind = policies.map { it.tcpBindPolicy }.reduce(TcpPortPolicy::intersect)
            val combinedSocketDomains =
                policies
                    .map { it.allowedSocketDomains }
                    .reduce(SocketDomainPolicy::intersect)

            val combinedPhrases = policies.flatMap { it.customViolationPhrases }.distinct()
            val combinedRegexes = policies.flatMap { it.customViolationRegexes }.distinctBy { it.pattern to it.options }

            val allowIoUringRestricted = policies.all { it.allowIoUringWithKernelRestriction }

            applyLandlockOpenAndIoUringRules(
                enforceFilesystemLandlock = enforceFilesystemLandlock,
                hasRestrictedTcpPolicy = combinedTcpConnect !is TcpPortPolicy.Unrestricted || combinedTcpBind !is TcpPortPolicy.Unrestricted,
                combinedDefaultAction = combinedDefaultAction,
                combinedSyscalls = combinedSyscalls,
                allowIoUringWithKernelRestriction = allowIoUringRestricted,
            )

            return PolicyDefinition<S>(
                defaultAction = combinedDefaultAction,
                syscallActions = combinedSyscalls,
                allowMmapExec = mmapExec,
                allowNonThreadClone = cloneNonThread,
                allowUnsafePrctl = unsafePrctl,
                lockIntelCet = lockCet,
                allowedFsReadPaths = fsReads,
                allowedFsWritePaths = fsWrites,
                enforceFilesystemLandlock = enforceFilesystemLandlock,
                customViolationPhrases = combinedPhrases,
                customViolationRegexes = combinedRegexes,
                allowedFsExecutePaths = fsExecs,
                tcpConnectPolicy = combinedTcpConnect,
                tcpBindPolicy = combinedTcpBind,
                allowIoUringWithKernelRestriction = allowIoUringRestricted,
                allowedSocketDomains = combinedSocketDomains,
            ).frozenCopy()
        }

        private inline fun intersectLandlockPaths(
            policies: List<PolicyDefinition<*>>,
            selector: (PolicyDefinition<*>) -> Set<SandboxedPath>,
        ): Set<SandboxedPath> =
            if (policies.isEmpty()) {
                emptySet()
            } else {
                policies.map(selector).reduce { acc, set -> intersectPaths(acc, set) }
            }

        private fun applyLandlockOpenAndIoUringRules(
            enforceFilesystemLandlock: Boolean,
            hasRestrictedTcpPolicy: Boolean,
            combinedDefaultAction: SeccompAction,
            combinedSyscalls: MutableMap<Syscall, SeccompAction>,
            allowIoUringWithKernelRestriction: Boolean,
        ) {
            if (enforceFilesystemLandlock) {
                for (sys in dev.mazewall.platform.syscall.SyscallGroups.FS_OPEN) {
                    val current = combinedSyscalls[sys] ?: combinedDefaultAction
                    if (current.restrictivenessRank() <= SeccompAction.ACT_ALLOW.restrictivenessRank()) {
                        combinedSyscalls[sys] = SeccompAction.ACT_ALLOW
                    }
                }
            }
            applyIoUringRules(
                enforceFilesystemLandlock = enforceFilesystemLandlock,
                hasRestrictedTcpPolicy = hasRestrictedTcpPolicy,
                defaultAction = combinedDefaultAction,
                syscalls = combinedSyscalls,
                allowIoUringWithKernelRestriction = allowIoUringWithKernelRestriction,
            )
        }

        internal fun applyIoUringRules(
            enforceFilesystemLandlock: Boolean,
            hasRestrictedTcpPolicy: Boolean,
            defaultAction: SeccompAction,
            syscalls: MutableMap<Syscall, SeccompAction>,
            allowIoUringWithKernelRestriction: Boolean = false,
        ) {
            val restrictsAnything =
                defaultAction != SeccompAction.ACT_ALLOW ||
                    enforceFilesystemLandlock ||
                    hasRestrictedTcpPolicy ||
                    syscalls.values.any { it != SeccompAction.ACT_ALLOW }
            if (restrictsAnything && !allowIoUringWithKernelRestriction) {
                for (ioUringSys in dev.mazewall.platform.syscall.SyscallGroups.IO_URING) {
                    val current = syscalls[ioUringSys] ?: defaultAction
                    if (current == SeccompAction.ACT_ALLOW) {
                        syscalls[ioUringSys] = SeccompAction.ACT_ERRNO()
                    }
                }
            }
        }

        /** Same as [combine]; name states that the result is never more permissive. */
        @JvmStatic
        public fun <S : PolicyScope> intersection(vararg policies: PolicyDefinition<out S>): PolicyDefinition<S> = combine(*policies)

        private fun intersectPaths(
            set1: Set<SandboxedPath>,
            set2: Set<SandboxedPath>,
        ): Set<SandboxedPath> {
            if (set1.isEmpty() || set2.isEmpty()) return emptySet()

            val result = mutableSetOf<SandboxedPath>()
            for (p1 in set1) {
                for (p2 in set2) {
                    if (isParent(p2.value, p1.value)) {
                        result.add(p1)
                    } else if (isParent(p1.value, p2.value)) {
                        result.add(p2)
                    }
                }
            }
            return result
        }

        private fun isParent(
            parent: String,
            child: String,
        ): Boolean {
            if (parent == child) return true
            val parentWithSlash = if (parent.endsWith("/")) parent else "$parent/"
            return child.startsWith(parentWithSlash)
        }
    }
}

/**
 * Returns a defensively snapshotted copy of all collection properties (O(1) no-op for already-frozen
 * Java unmodifiable collections, while re-snapshotting if an internal collection field was replaced).
 */
internal fun PolicyDefinition<*>.hasWorkerFilesystemIntent(): Boolean =
    enforceLandlock ||
        allowedFsReadPaths.isNotEmpty() ||
        allowedFsWritePaths.isNotEmpty() ||
        allowedFsExecutePaths.isNotEmpty() ||
        requiresLandlockNet

internal fun PolicyDefinition<*>.requireNoWorkerFilesystemIntent() {
    require(!hasWorkerFilesystemIntent()) { "Process policies cannot contain worker filesystem intent" }
}

/** Process installation must call this before Landlock or any other effect. */
internal fun acceptedProcessDefinition(definitions: List<PolicyDefinition<PolicyScope.ProcessWideSafe>>): PolicyDefinition<PolicyScope.ProcessWideSafe> =
    PolicyDefinition.combineAll(definitions).withProcessScopeClaim()

internal fun <S : PolicyScope> PolicyDefinition<S>.frozenCopy(): PolicyDefinition<S> =
    copyExtended(
        syscallActions = java.util.Map.copyOf(syscallActions),
        allowedFsReadPaths = java.util.Set.copyOf(allowedFsReadPaths),
        allowedFsWritePaths = java.util.Set.copyOf(allowedFsWritePaths),
        allowedFsExecutePaths = java.util.Set.copyOf(allowedFsExecutePaths),
        customViolationPhrases = java.util.List.copyOf(customViolationPhrases),
        customViolationRegexes = java.util.List.copyOf(customViolationRegexes),
    )

internal fun SocketDomainPolicy.intersect(other: SocketDomainPolicy): SocketDomainPolicy =
    when (this) {
        SocketDomainPolicy.Unrestricted -> other
        is SocketDomainPolicy.AllowDomains ->
            when (other) {
                SocketDomainPolicy.Unrestricted -> this
                is SocketDomainPolicy.AllowDomains -> SocketDomainPolicy.AllowDomains(domains.intersect(other.domains))
            }
    }

/**
 * Compiles the high-level policy into kernel-ready BPF instructions for the given [arch].
 */
internal fun <S : PolicyScope> PolicyDefinition<S>.compile(
    arch: Arch,
    warnOnUnsafePrctl: Boolean = true,
): CompiledSandbox<S> {
    val filters = BpfFilter.build(arch, this, warnOnUnsafePrctl = warnOnUnsafePrctl)
    return CompiledSandbox(this, filters)
}
