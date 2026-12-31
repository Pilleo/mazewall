package dev.mazewall.enforcer.api

/**
 * Effective argument-inspection rules for a [Policy], independent of syscall
 * allow/deny maps. Operators can read this instead of inferring hidden builder flags.
 */
public class PolicyArgumentRules(
    /** When false, BPF denies `mmap`/`mprotect` with `PROT_EXEC`. */
    public val allowExecutableMappings: Boolean,
    /** When true, BPF requires `CLONE_THREAD` on `clone` / `clone3` fallback. */
    public val inspectNonThreadClone: Boolean,
    /** When true, BPF inspects `prctl` option codes (TOCTOU-limited). */
    public val inspectUnsafePrctl: Boolean,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is PolicyArgumentRules &&
                    allowExecutableMappings == other.allowExecutableMappings &&
                    inspectNonThreadClone == other.inspectNonThreadClone &&
                    inspectUnsafePrctl == other.inspectUnsafePrctl
            )

    override fun hashCode(): Int = java.util.Objects.hash(allowExecutableMappings, inspectNonThreadClone, inspectUnsafePrctl)

    override fun toString(): String =
        "PolicyArgumentRules(allowExecutableMappings=$allowExecutableMappings, " +
            "inspectNonThreadClone=$inspectNonThreadClone, inspectUnsafePrctl=$inspectUnsafePrctl)"

    public companion object {
        @JvmStatic
        public fun of(definition: PolicyDefinition<*>): PolicyArgumentRules =
            PolicyArgumentRules(
                allowExecutableMappings = definition.allowMmapExec,
                inspectNonThreadClone = !definition.allowNonThreadClone,
                inspectUnsafePrctl = !definition.allowUnsafePrctl,
            )
    }
}
