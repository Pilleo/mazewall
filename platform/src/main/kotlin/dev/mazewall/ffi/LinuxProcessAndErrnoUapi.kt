package dev.mazewall.ffi

import dev.mazewall.platform.lifecycle.MazewallInternal

/** Supported `fcntl(2)` command constants. */
@MazewallInternal
public enum class FcntlCommand(
    public val cmd: Int,
) {
    GETFD(NativeConstants.F_GETFD),
    SETFD(NativeConstants.F_SETFD),
    GETFL(NativeConstants.F_GETFL),
    SETFL(NativeConstants.F_SETFL),
    DUPFD(NativeConstants.F_DUPFD),
    DUPFD_CLOEXEC(NativeConstants.F_DUPFD_CLOEXEC),
    SETOWN(NativeConstants.F_SETOWN),
    SETSIG(NativeConstants.F_SETSIG),
    SETOWN_EX(NativeConstants.F_SETOWN_EX),
    SETLEASE(NativeConstants.F_SETLEASE),
    NOTIFY(NativeConstants.F_NOTIFY),
    ADD_SEALS(NativeConstants.F_ADD_SEALS),
    GET_SEALS(NativeConstants.F_GET_SEALS),
}

/** Closed classification of a `waitid(2)` `siginfo_t` child status outcome. */
@MazewallInternal
public sealed interface WaitidChildStatus {
    @MazewallInternal
    public data object NoChange : WaitidChildStatus

    @MazewallInternal
    public data class Exited(
        public val exitCode: Int,
    ) : WaitidChildStatus

    @MazewallInternal
    public data class Killed(
        public val signal: Int,
    ) : WaitidChildStatus

    @MazewallInternal
    public data class Dumped(
        public val signal: Int,
    ) : WaitidChildStatus

    @MazewallInternal
    public data class Unknown(
        public val rawSiCode: Int,
        public val rawStatus: Int,
    ) : WaitidChildStatus

    @MazewallInternal
    public companion object {
        /** Decodes `(si_pid, si_code, si_status)` from a zero-initialized `siginfo_t` after `waitid(2)`. */
        public fun fromSiginfo(
            siPid: Int,
            siCode: Int,
            siStatus: Int,
        ): WaitidChildStatus {
            if (siPid == 0) return NoChange
            return when (siCode) {
                NativeConstants.CLD_EXITED -> Exited(siStatus)
                NativeConstants.CLD_KILLED -> Killed(siStatus)
                NativeConstants.CLD_DUMPED -> Dumped(siStatus)
                else -> Unknown(siCode, siStatus)
            }
        }
    }
}

/** Closed classification of raw Linux `errno` values for control-flow decisions. */
@MazewallInternal
public sealed interface ErrnoOutcome {
    @MazewallInternal
    public data object Interrupted : ErrnoOutcome

    @MazewallInternal
    public data object WouldBlock : ErrnoOutcome

    @MazewallInternal
    public data class PermissionDenied(
        public val errno: Int,
    ) : ErrnoOutcome

    @MazewallInternal
    public data class NotFound(
        public val errno: Int,
    ) : ErrnoOutcome

    @MazewallInternal
    public data class Unsupported(
        public val errno: Int,
    ) : ErrnoOutcome

    @MazewallInternal
    public data class Failed(
        public val errno: Int,
    ) : ErrnoOutcome

    @MazewallInternal
    public companion object {
        public fun classify(errno: Int): ErrnoOutcome =
            when (errno) {
                NativeConstants.EINTR -> Interrupted
                NativeConstants.EAGAIN -> WouldBlock
                NativeConstants.EPERM, NativeConstants.EACCES -> PermissionDenied(errno)
                NativeConstants.ENOENT -> NotFound(errno)
                NativeConstants.ENOSYS, NativeConstants.EOPNOTSUPP, NativeConstants.ENOPKG -> Unsupported(errno)
                else -> Failed(errno)
            }
    }
}
