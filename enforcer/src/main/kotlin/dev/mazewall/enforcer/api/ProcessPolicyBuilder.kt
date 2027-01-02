package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.engine.JvmFloorPresets
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall

/**
 * Mutable, fixed process-scope construction with immutable results.
 * Scope denotes applicability; required installation must also validate runtime compatibility.
 * Filesystem grants belong to [WorkerPolicyBuilder].
 */
public class ProcessPolicyBuilder private constructor(
    private val configuration: PolicyBuilder<PolicyScope.ProcessWideSafe>,
) {
    @IgnorableReturnValue
    public fun defaultAction(action: SeccompAction): ProcessPolicyBuilder = apply { configuration.defaultAction(action) }

    @IgnorableReturnValue
    public fun addAction(
        action: SeccompAction,
        vararg syscalls: Syscall,
    ): ProcessPolicyBuilder = apply { configuration.addAction(action, *syscalls) }

    @IgnorableReturnValue
    public fun allow(vararg syscalls: Syscall): ProcessPolicyBuilder = apply { configuration.allow(*syscalls) }

    @IgnorableReturnValue
    public fun block(vararg syscalls: Syscall): ProcessPolicyBuilder = apply { configuration.block(*syscalls) }

    /** Removes a configured action, never an installed restriction. */
    @IgnorableReturnValue
    public fun unblock(vararg syscalls: Syscall): ProcessPolicyBuilder = apply { configuration.unblock(*syscalls) }

    /** Selects/merges a template; use policy intersection for restrictive composition. */
    @IgnorableReturnValue
    public fun base(policy: Policy<PolicyScope.ProcessWideSafe, *>): ProcessPolicyBuilder = base(policy.definition)

    @IgnorableReturnValue
    public fun base(definition: PolicyDefinition<PolicyScope.ProcessWideSafe>): ProcessPolicyBuilder =
        apply {
            definition.requireNoWorkerFilesystemIntent()
            configuration.base(definition)
        }

    @IgnorableReturnValue
    public fun blockProcessCreation(): ProcessPolicyBuilder = apply { configuration.blockProcessCreation() }

    @IgnorableReturnValue
    public fun blockCrossProcessInspection(): ProcessPolicyBuilder = apply { configuration.blockCrossProcessInspection() }

    @IgnorableReturnValue
    public fun blockNetwork(): ProcessPolicyBuilder = apply { configuration.blockNetwork() }

    @IgnorableReturnValue
    public fun blockFilesystemMutations(): ProcessPolicyBuilder = apply { configuration.blockFilesystemMutations() }

    @IgnorableReturnValue
    public fun denyExecutableMappings(): ProcessPolicyBuilder = apply { configuration.denyExecutableMappings() }

    @JvmOverloads
    @IgnorableReturnValue
    public fun allowMmapExec(allow: Boolean = true): ProcessPolicyBuilder = apply { configuration.setExecutableMappings(allow) }

    @JvmOverloads
    @IgnorableReturnValue
    public fun allowNonThreadClone(allow: Boolean = true): ProcessPolicyBuilder = apply { configuration.setNonThreadClone(allow) }

    /** Unsafe pointer-bearing prctl options retain the documented sibling-thread TOCTOU limitation. */
    @JvmOverloads
    @IgnorableReturnValue
    public fun allowUnsafePrctl(allow: Boolean = true): ProcessPolicyBuilder = apply { configuration.setUnsafePrctl(allow) }

    @IgnorableReturnValue
    public fun lockIntelCet(): ProcessPolicyBuilder = apply { configuration.lockIntelCet() }

    /** Restricts `socket(domain, ...)` creation to the provided Linux address families (empty blocks all). */
    @IgnorableReturnValue
    public fun restrictSocketDomains(domains: Set<Int>): ProcessPolicyBuilder = apply { configuration.restrictSocketDomains(domains) }

    /** Restricts `socket(domain, ...)` creation according to [policy]. */
    @IgnorableReturnValue
    public fun restrictSocketDomains(policy: SocketDomainPolicy): ProcessPolicyBuilder = apply { configuration.restrictSocketDomains(policy) }

    @IgnorableReturnValue
    public fun customViolationPhrase(phrase: String): ProcessPolicyBuilder = apply { configuration.customViolationPhrase(phrase) }

    @IgnorableReturnValue
    public fun customViolationRegex(regex: Regex): ProcessPolicyBuilder = apply { configuration.customViolationRegex(regex) }

    @IgnorableReturnValue
    public fun customViolationRegex(pattern: String): ProcessPolicyBuilder = customViolationRegex(Regex(pattern))

    @IgnorableReturnValue
    public fun customViolationRegex(pattern: java.util.regex.Pattern): ProcessPolicyBuilder = customViolationRegex(pattern.toRegex())

    public fun build(): Policy<PolicyScope.ProcessWideSafe, Uncompiled> = Policy(configuration.build())

    public companion object {
        @JvmStatic
        public fun denyList(): ProcessPolicyBuilder = ProcessPolicyBuilder(PolicyBuilder.process())

        /** Includes the canonical JVM coordination/read floor; workload permissions remain explicit. */
        @JvmStatic
        public fun allowList(): ProcessPolicyBuilder =
            ProcessPolicyBuilder(
                PolicyBuilder
                    .process()
                    .defaultAction(SeccompAction.ACT_ERRNO())
                    .apply { JvmFloorPresets.fullJvmFloor().forEach { allow(it) } },
            )

        @JvmStatic
        public fun from(base: Policy<PolicyScope.ProcessWideSafe, *>): ProcessPolicyBuilder = from(base.definition)

        @JvmStatic
        public fun from(base: PolicyDefinition<PolicyScope.ProcessWideSafe>): ProcessPolicyBuilder {
            base.requireNoWorkerFilesystemIntent()
            return ProcessPolicyBuilder(
                PolicyBuilder.process().apply {
                    copyBaseFrom(base, adoptDefaultAction = true)
                },
            )
        }
    }
}
