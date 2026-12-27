package io.mazewall.seccomp

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.state.*
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall

/**
 * Context provided to [SyscallInspector]s to determine how to build their rules.
 */
internal data class InspectionContext(
    val syscallActions: Map<Int, SeccompAction>,
    val defaultAction: SeccompAction,
    val jvmCriticalNrs: Set<Int>,
    val allowMmapExec: Boolean,
    val allowNonThreadClone: Boolean,
    val allowUnsafePrctl: Boolean,
    val allowedSocketDomains: Set<Int>? = null,
) {
    /**
     * Resolves the effective action for a given syscall number, taking into account
     * critical JVM requirements (which override policy) and default fallbacks.
     */
    fun resolveEffectiveAction(nr: Int): SeccompAction {
        if (nr in jvmCriticalNrs) return SeccompAction.ACT_ALLOW
        return syscallActions[nr] ?: defaultAction
    }
}

/**
 * A plugin that generates Seccomp-BPF argument inspections for specific syscalls.
 */
internal interface SyscallInspector {
    /**
     * Returns a list of standard, argument-based inspections to be emitted.
     */
    fun getInspections(
        arch: Arch,
        context: InspectionContext,
    ): List<SyscallInspection> = emptyList()

    /**
     * Emits special, non-standard BPF logic directly into the builder.
     * Used for syscalls that don't fit the standard ArgCheck model (e.g. clone3).
     */
    fun emitSpecial(
        builder: BpfBuilder.Active,
        arch: Arch,
        context: InspectionContext,
        handledNrs: MutableSet<Int>,
    ) {
    }
}

/**
 * Ensures clone3 always returns ENOSYS, as it is complex to inspect and usually not
 * needed by JVMs if standard clone is available.
 */
internal class Clone3Inspector : SyscallInspector {
    override fun emitSpecial(
        builder: BpfBuilder.Active,
        arch: Arch,
        context: InspectionContext,
        handledNrs: MutableSet<Int>,
    ) {
        if (arch[Syscall.CLONE3] >= 0) {
            val enosysAction = SeccompAction.ACT_ERRNO(NativeConstants.ENOSYS)
            require(handledNrs.add(arch[Syscall.CLONE3])) { "Duplicate inspection for syscall ${arch[Syscall.CLONE3]}" }
            builder.expect(arch[Syscall.CLONE3]) {
                ret(enosysAction)
            }
        }
    }
}

/**
 * Inspects memory mapping syscalls (mmap, mprotect, pkey_mprotect) to block PROT_EXEC
 * when execution is not explicitly allowed.
 */
internal class MmapExecInspector : SyscallInspector {
    override fun getInspections(
        arch: Arch,
        context: InspectionContext,
    ): List<SyscallInspection> {
        if (context.allowMmapExec) return emptyList()

        val mmapInspections =
            listOf(arch[Syscall.MMAP], arch[Syscall.MPROTECT], arch[Syscall.PKEY_MPROTECT])
                .filter { it >= 0 }
                .map { nr ->
                    val effectiveAction = context.resolveEffectiveAction(nr)
                    SyscallInspection(
                        syscallNumber = nr,
                        argument = SyscallArgument.THIRD,
                        check = ArgCheck.MaskEquals(PROT_EXEC, 0x00L),
                        ifMatched = effectiveAction,
                        ifNotMatched = effectiveAction.stricter(SeccompAction.ACT_ERRNO()),
                    )
                }
        val personalityNr = arch[Syscall.PERSONALITY]
        val personalityInspection =
            if (personalityNr >= 0) {
                val effectiveAction = context.resolveEffectiveAction(personalityNr)
                listOf(
                    SyscallInspection(
                        syscallNumber = personalityNr,
                        argument = SyscallArgument.FIRST,
                        check = ArgCheck.EqualsAny32(emptyList()),
                        ifMatched = effectiveAction,
                        ifNotMatched = effectiveAction.stricter(SeccompAction.ACT_ERRNO()),
                    ),
                )
            } else {
                emptyList()
            }
        return mmapInspections + personalityInspection
    }

    private companion object {
        private const val PROT_EXEC = 0x04L
    }
}

/**
 * Inspects clone to ensure it is only used for creating threads (CLONE_THREAD)
 * and not full processes, when non-thread cloning is not allowed.
 *
 * ### Safepoint Deadlock Prevention
 * JVM thread creation (via `Thread.start()`) calls `clone(CLONE_THREAD | ...)`.
 * If this syscall is intercepted and sent to the JVM supervisor, the supervisor
 * will call `Thread.getStackTrace()`, which triggers a JVM safepoint.
 * However, the thread-creating thread holds internal JVM locks that are required
 * for a safepoint to complete, leading to a permanent deadlock.
 *
 * SOLUTION: The BPF filter must unconditionally ALLOW `clone` when `CLONE_THREAD`
 * is set, bypassing seccomp interception entirely for Java thread creation.
 */
internal class ThreadCloneInspector : SyscallInspector {
    override fun getInspections(
        arch: Arch,
        context: InspectionContext,
    ): List<SyscallInspection> {
        if (arch[Syscall.CLONE] < 0) return emptyList()

        val nr = arch[Syscall.CLONE]
        val effectiveAction = context.resolveEffectiveAction(nr)
        if (effectiveAction == SeccompAction.ACT_ALLOW && context.allowNonThreadClone) {
            return listOf(
                SyscallInspection(
                    syscallNumber = nr,
                    argument = SyscallArgument.FIRST,
                    check = ArgCheck.MaskEquals(CLONE_NEW_MASK, 0L),
                    ifMatched = SeccompAction.ACT_ALLOW,
                    ifNotMatched = SeccompAction.ACT_ERRNO(),
                ),
            )
        }

        val nonThreadAction =
            if (effectiveAction != SeccompAction.ACT_ALLOW) effectiveAction else SeccompAction.ACT_ERRNO()
        return listOf(
            SyscallInspection(
                syscallNumber = nr,
                argument = SyscallArgument.FIRST,
                check = ArgCheck.MaskEquals(CLONE_THREAD or CLONE_NEW_MASK, CLONE_THREAD),
                ifMatched = SeccompAction.ACT_ALLOW, // Bypass supervisor for JVM threads without CLONE_NEW_*
                ifNotMatched = nonThreadAction,
            ),
        )
    }

    private companion object {
        private const val CLONE_THREAD = 0x00010000L
        private const val CLONE_NEW_MASK = NativeConstants.CLONE_NEW_MASK.toLong()
    }
}

/**
 * Inspects prctl to block dangerous sub-commands (like PR_SET_MM or PR_SET_PTRACER)
 * when unsafe prctl operations are not explicitly allowed.
 *
 * WARNING: While inspecting registers such as args[0] (the prctl option code) is immune to TOCTOU,
 * allowing unsafe prctl options or relying on pointer arguments in some prctl options (such as
 * PR_SET_MM or PR_SET_NAME) is inherently vulnerable to concurrent memory mutation attacks (TOCTOU)
 * by sibling threads. This is because a sibling thread can modify the memory pointed to by the prctl
 * pointer argument concurrently after the BPF check but before kernel execution.
 */
internal class UnsafePrctlInspector : SyscallInspector {
    override fun getInspections(
        arch: Arch,
        context: InspectionContext,
    ): List<SyscallInspection> {
        if (context.allowUnsafePrctl || arch[Syscall.PRCTL] < 0) return emptyList()

        val nr = arch[Syscall.PRCTL]
        val effectiveAction = context.resolveEffectiveAction(nr)
        return listOf(
            SyscallInspection(
                syscallNumber = nr,
                argument = SyscallArgument.FIRST,
                check = ArgCheck.EqualsAny32(SAFE_PRCTL_OPTIONS),
                ifMatched = SeccompAction.ACT_ALLOW,
                ifNotMatched = effectiveAction.stricter(SeccompAction.ACT_ERRNO()),
            ),
        )
    }

    private companion object {
        // linux/prctl.h values are kept named so the BPF allow-list is reviewable.
        private const val PR_SET_NAME = 15
        private const val PR_GET_NAME = 16
        private const val PR_GET_SECCOMP = 21
        private const val PR_SET_SECCOMP = 22
        private const val PR_SET_NO_NEW_PRIVS = 38
        private const val PR_GET_NO_NEW_PRIVS = 39

        private val SAFE_PRCTL_OPTIONS = listOf(
            PR_SET_NAME,
            PR_GET_NAME,
            PR_GET_SECCOMP,
            PR_SET_SECCOMP,
            PR_SET_NO_NEW_PRIVS,
            PR_GET_NO_NEW_PRIVS,
        )
    }
}

/**
 * Inspects socket creation to permit only local Unix Domain Sockets (AF_UNIX = 1)
 * while denying IP and other remote network families when the policy restricts sockets.
 */
internal class SocketAddressFamilyInspector : SyscallInspector {
    override fun getInspections(
        arch: Arch,
        context: InspectionContext,
    ): List<SyscallInspection> {
        if (arch[Syscall.SOCKET] < 0) return emptyList()

        val socketNr = arch[Syscall.SOCKET]
        val effectiveAction = context.resolveEffectiveAction(socketNr)
        val explicitDomains = context.allowedSocketDomains
        // Do not unconditionally punch an AF_UNIX hole under NO_NETWORK / PURE_COMPUTE:
        // OpenJDK UnixDispatcher uses socketpair(), not socket(). Callers that require AF_UNIX
        // socket() must opt in explicitly via allowedSocketDomains.
        return if (explicitDomains != null) {
            explicitDomainInspections(socketNr, effectiveAction, explicitDomains)
        } else {
            emptyList()
        }
    }

    private fun explicitDomainInspections(
        socketNr: Int,
        effectiveAction: SeccompAction,
        domains: Set<Int>,
    ): List<SyscallInspection> {
        val denyAction =
            if (effectiveAction != SeccompAction.ACT_ALLOW) {
                effectiveAction
            } else {
                SeccompAction.ACT_ERRNO()
            }
        if (domains.isEmpty()) {
            return if (effectiveAction == SeccompAction.ACT_ALLOW) {
                listOf(
                    SyscallInspection(
                        syscallNumber = socketNr,
                        argument = SyscallArgument.FIRST,
                        check = ArgCheck.EqualsAny32(emptyList()),
                        ifMatched = SeccompAction.ACT_ALLOW,
                        ifNotMatched = denyAction,
                    ),
                )
            } else {
                emptyList()
            }
        }
        // Never downgrade ACT_NOTIFY (or ACT_LOG) to ACT_ALLOW on explicitly listed domains.
        val matchAction =
            if (effectiveAction == SeccompAction.ACT_NOTIFY || effectiveAction == SeccompAction.ACT_LOG) {
                effectiveAction
            } else {
                SeccompAction.ACT_ALLOW
            }
        return listOf(
            SyscallInspection(
                syscallNumber = socketNr,
                argument = SyscallArgument.FIRST,
                check = ArgCheck.EqualsAny32(domains.sorted()),
                ifMatched = matchAction,
                ifNotMatched = denyAction,
            ),
        )
    }
}

/**
 * Permits monotonic `seccomp(SECCOMP_SET_MODE_FILTER, 0 | SECCOMP_FILTER_FLAG_TSYNC, ...)`
 * narrowing on default-deny (`ALLOW_LIST`) policies while rejecting `NEW_LISTENER`, `LOG`,
 * `STRICT`, `GET_ACTION_AVAIL`, and any high-32-bit garbage in register arguments.
 */
internal class SeccompMonotonicInspector : SyscallInspector {
    override fun emitSpecial(
        builder: BpfBuilder.Active,
        arch: Arch,
        context: InspectionContext,
        handledNrs: MutableSet<Int>,
    ) {
        val nr = arch.seccompSyscallNumber
        if (nr < 0) return
        val effectiveAction = context.resolveEffectiveAction(nr)
        if (effectiveAction == SeccompAction.ACT_ALLOW) return

        require(handledNrs.add(nr)) { "Duplicate inspection for syscall $nr" }
        builder.expect(nr) {
            val deny = nextLabel("seccomp_deny")
            val checkArg0Lo = nextLabel("seccomp_arg0_lo")
            val checkArg1Hi = nextLabel("seccomp_arg1_hi")
            val checkArg1Lo = nextLabel("seccomp_arg1_lo")
            val allow = nextLabel("seccomp_allow")

            loadAbsolute(ARG0_HI)
            jumpIfEqual(0, jt = checkArg0Lo, jf = deny)
            mark(checkArg0Lo)
            loadAbsolute(ARG0_LO)
            jumpIfEqual(NativeConstants.SECCOMP_SET_MODE_FILTER, jt = checkArg1Hi, jf = deny)
            mark(checkArg1Hi)
            loadAbsolute(ARG1_HI)
            jumpIfEqual(0, jt = checkArg1Lo, jf = deny)
            mark(checkArg1Lo)
            loadAbsolute(ARG1_LO)
            jumpIfEqual(0, jt = allow, jf = null)
            jumpIfEqual(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC, jt = allow, jf = deny)
            mark(deny)
            ret(effectiveAction)
            mark(allow)
            ret(SeccompAction.ACT_ALLOW)
        }
    }

    private companion object {
        private const val ARG0_LO = 16
        private const val ARG0_HI = 20
        private const val ARG1_LO = 24
        private const val ARG1_HI = 28
    }
}
