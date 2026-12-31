package dev.mazewall.enforcer.api

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.MazewallException
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

/** The strength of evidence behind a containment diagnostic. */
public enum class ContainmentViolationEvidence {
    /** Mazewall observed the policy denial at its kernel-facing boundary. */
    KERNEL_OBSERVED,

    /** A JDK or third-party exception resembled a permission failure but was not directly observed by Mazewall. */
    JDK_PERMISSION_DENIAL,
}

/**
 * Exception thrown when a contained task violates the configured policy
 * (e.g., attempts to execute a blocked syscall).
 *
 * When Mazewall itself observes the kernel decision (supervisor verdicts, raw-syscall wrappers),
 * violations carry [errno], [errnoName], [syscallNr], [syscall], and [arch] so callers never need
 * to parse locale-sensitive messages. [ContainmentViolationDetector] matches this type structurally
 * first before applying any JDK permission-denial heuristics.
 *
 * @param message human-readable description of the violation.
 * @param cause underlying exception that triggered or accompanied the violation, if any.
 * @property errno kernel errno of the denied decision, when known (see [NativeConstants]).
 * @property syscallNr syscall number whose execution was denied, when known.
 * @property evidence whether Mazewall directly observed the denial or inferred it from a JDK exception.
 * @property syscall resolved [Syscall] corresponding to [syscallNr] on [arch], when known.
 * @property arch Linux architecture on which the denied syscall occurred, when known.
 * @property errnoName symbolic errno name (e.g. `"EPERM"`, `"EACCES"`) when known.
 */
public class ContainmentViolationException
    @JvmOverloads
    constructor(
        message: String,
        cause: Throwable? = null,
        public val errno: Int? = null,
        public val syscallNr: Int? = null,
        public val evidence: ContainmentViolationEvidence = ContainmentViolationEvidence.KERNEL_OBSERVED,
        public val syscall: Syscall? = resolveSyscall(syscallNr, null),
        public val arch: Arch? = null,
        public val errnoName: String? = errno?.let(::resolveErrnoName),
    ) : MazewallException(message, cause) {
    private companion object {
        fun resolveErrnoName(errno: Int): String? =
            when (errno) {
                NativeConstants.EPERM -> "EPERM"
                NativeConstants.EACCES -> "EACCES"
                NativeConstants.ENOSYS -> "ENOSYS"
                NativeConstants.EINVAL -> "EINVAL"
                NativeConstants.ENOENT -> "ENOENT"
                NativeConstants.EOPNOTSUPP -> "EOPNOTSUPP"
                else -> null
            }

        fun resolveSyscall(
            syscallNr: Int?,
            arch: Arch?,
        ): Syscall? {
            if (syscallNr == null) return null
            val targetArch =
                arch ?: try {
                    Arch.current()
                } catch (_: dev.mazewall.platform.syscall.UnsupportedArchitectureException) {
                    return null
                }
            return Syscall.fromNumber(targetArch, syscallNr)
        }
    }
}
