package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.lifecycle.SyscallNumber
import io.mazewall.platform.seccomp.SupervisedKind
import io.mazewall.platform.syscall.Arch

internal sealed interface JvmVerdict {
    data class Deny(
        val errorNr: Int,
    ) : JvmVerdict

    data object Allow : JvmVerdict

    data object InjectFd : JvmVerdict

    fun toWire(): Int =
        when (this) {
        is Deny -> 0
        is Allow -> 1
        is InjectFd -> 2
    }
}

/** Raw wire decoding remains open-ended; security routing receives a known verdict only. */
internal sealed interface JvmVerdictParse {
    data class Known(
        val verdict: JvmVerdict,
    ) : JvmVerdictParse

    data class Unknown(
        val rawDecision: Int,
    ) : JvmVerdictParse
}

internal sealed interface TerminalSupervisorRoute : SupervisorRoute

internal sealed interface SupervisorRoute {
    data object Continue : TerminalSupervisorRoute

    data object AskJvm : SupervisorRoute

    data object InjectFd : TerminalSupervisorRoute

    data object SecureExec : TerminalSupervisorRoute

    data class Abort(
        val errno: Int,
        val reason: String,
    ) : TerminalSupervisorRoute
}

internal object SupervisorNotificationMachine {
    fun classify(
        nr: SyscallNumber,
        arch: Arch,
    ): SupervisedKind = SupervisedKind.classify(nr, arch)

    fun decodeJvmVerdict(
        decision: Int,
        errorNr: Int,
    ): JvmVerdictParse =
        when (decision) {
            JVM_DECISION_DENY -> JvmVerdictParse.Known(JvmVerdict.Deny(errorNr))
            JVM_DECISION_ALLOW -> JvmVerdictParse.Known(JvmVerdict.Allow)
            JVM_DECISION_INJECT_FD -> JvmVerdictParse.Known(JvmVerdict.InjectFd)
            else -> JvmVerdictParse.Unknown(decision)
        }

    /** Compatibility boundary: unknown peer data is rejected with EPERM. */
    fun parseJvmVerdict(
        decision: Int,
        errorNr: Int,
    ): JvmVerdict =
        when (val parsed = decodeJvmVerdict(decision, errorNr)) {
            is JvmVerdictParse.Known -> parsed.verdict
            is JvmVerdictParse.Unknown -> JvmVerdict.Deny(NativeConstants.EPERM)
        }

    private const val JVM_DECISION_DENY = 0
    private const val JVM_DECISION_ALLOW = 1
    private const val JVM_DECISION_INJECT_FD = 2
    private const val UINT32_MASK = 0xFFFF_FFFFL
    private const val FLAG_HIGH_SHIFT = 32

    fun extractOpenFlags(
        nr: Int,
        args: LongArray,
        openHow: OpenHowDecode,
        arch: Arch,
    ): Long? =
        when (nr) {
            arch.open -> args.getOrNull(1)
            arch.openat -> args.getOrNull(2)
            arch.openat2 ->
                when (openHow) {
                    is OpenHowDecode.Parsed ->
                        openHow.how.flags.value
                            .toLong() and UINT32_MASK
                    is OpenHowDecode.Rejected, OpenHowDecode.Absent -> null
                }
            else -> null
        }

    /** 64-bit allowlist: only pure read-only opens without create/truncate/append/tmpfile/high bits may bypass to InjectFd. */
    fun isReadOnlyBypassEligible(
        flags: Long,
        arch: Arch,
    ): Boolean {
        if ((flags ushr FLAG_HIGH_SHIFT) != 0L) return false
        if ((flags and NativeConstants.O_ACCMODE.toLong()) != NativeConstants.O_RDONLY.toLong()) return false
        val archFlags = NativeConstants.openFlagsFor(arch)
        val allowed =
            (
                NativeConstants.O_CLOEXEC or
                    NativeConstants.O_NONBLOCK.toInt() or
                    archFlags.directory or
                    archFlags.nofollow or
                    archFlags.largefile or
                    NativeConstants.O_PATH
            ).toLong()
        return (flags and allowed.inv()) == 0L
    }

    fun evaluateFastPath(
        kind: SupervisedKind,
        resolvedPath: java.nio.file.Path?,
        rawPath: String?,
        openFlags: Long? = null,
        arch: Arch = Arch.current(),
    ): SupervisorRoute {
        return when (kind) {
            is SupervisedKind.Open -> evaluateOpenFastPath(resolvedPath, rawPath, openFlags, arch)
            is SupervisedKind.Connect,
            is SupervisedKind.Accept,
            is SupervisedKind.Exec,
            is SupervisedKind.Spawn,
            -> SupervisorRoute.AskJvm
            is SupervisedKind.Unknown -> unsupportedRoute()
        }
    }

    fun evaluateJvm(
        kind: SupervisedKind,
        verdict: JvmVerdict,
    ): SupervisorRoute {
        return when (verdict) {
            is JvmVerdict.Deny ->
                SupervisorRoute.Abort(verdict.errorNr, "jvm deny")
            is JvmVerdict.InjectFd -> when (kind) {
                is SupervisedKind.Open,
                is SupervisedKind.Connect,
                -> SupervisorRoute.InjectFd
                // accept(2) writes its peer address into caller-owned memory.  The
                // supervisor cannot reproduce that write safely because its pidfd
                // identity proof does not authorize remote-memory mutation.
                is SupervisedKind.Accept -> SupervisorRoute.Continue
                is SupervisedKind.Exec,
                is SupervisedKind.Spawn,
                is SupervisedKind.Unknown,
                -> unsupportedRoute()
            }
            is JvmVerdict.Allow -> when (kind) {
                is SupervisedKind.Open,
                is SupervisedKind.Connect,
                -> SupervisorRoute.InjectFd
                // Keep peer-address writes in the tracee's kernel-mediated accept
                // path; this preserves sockaddr/addrlen and EFAULT semantics.
                is SupervisedKind.Accept -> SupervisorRoute.Continue
                is SupervisedKind.Exec -> SupervisorRoute.SecureExec
                // The spawn authorization depends on register flags and parent identity,
                // never on clone's child stack/TID pointer contents. CLONE_THREAD remains
                // unconditionally allowed by the BPF argument inspector.
                is SupervisedKind.Spawn -> SupervisorRoute.Continue
                is SupervisedKind.Unknown -> unsupportedRoute()
            }
        }
    }

    private fun evaluateOpenFastPath(
        resolvedPath: java.nio.file.Path?,
        rawPath: String?,
        openFlags: Long?,
        arch: Arch,
    ): SupervisorRoute {
        if (resolvedPath == null || rawPath == null) {
            return SupervisorRoute.Abort(NativeConstants.EPERM, "unresolved open path")
        }
        val readOnlyEligible = openFlags != null && isReadOnlyBypassEligible(openFlags, arch)
        if (readOnlyEligible && BypassPaths.isBypassPath(resolvedPath)) {
            // Even a trusted path must execute the copied request: CONTINUE would
            // let a sibling mutate the tracee pathname after authorization.
            return SupervisorRoute.InjectFd
        }
        return SupervisorRoute.AskJvm
    }

    private fun unsupportedRoute(): SupervisorRoute.Abort = SupervisorRoute.Abort(NativeConstants.EPERM, "unsupported supervised operation")
}

internal sealed interface InjectTarget {
    data object Open : InjectTarget

    data object Connect : InjectTarget

    data object Accept : InjectTarget

    data object Unsupported : InjectTarget
}

internal fun injectTarget(kind: SupervisedKind): InjectTarget =
    when (kind) {
    is SupervisedKind.Open -> InjectTarget.Open
    is SupervisedKind.Connect -> InjectTarget.Connect
    is SupervisedKind.Accept -> InjectTarget.Accept
    is SupervisedKind.Exec, is SupervisedKind.Spawn, is SupervisedKind.Unknown -> InjectTarget.Unsupported
}

internal sealed interface ExecRewritePlan {
    data class Ready(
        val path: String,
    ) : ExecRewritePlan

    data object UnsupportedArch : ExecRewritePlan

    data object MissingPath : ExecRewritePlan
}

internal fun planExecRewrite(
    arch: Arch,
    pathStr: String?,
    jvmPath: String?,
): ExecRewritePlan {
    if (arch.audit != Arch.AUDIT_ARCH_X86_64) return ExecRewritePlan.UnsupportedArch
    val openPath = when {
        pathStr != null -> pathStr
        !jvmPath.isNullOrEmpty() -> jvmPath
        else -> return ExecRewritePlan.MissingPath
    }
    return ExecRewritePlan.Ready(openPath)
}
