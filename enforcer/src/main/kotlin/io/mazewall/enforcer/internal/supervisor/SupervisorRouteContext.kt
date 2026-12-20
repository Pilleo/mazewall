package io.mazewall.enforcer.internal.supervisor

import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.syscall.Arch

internal sealed interface OpenHowDecode {
    data object Absent : OpenHowDecode

    data class Parsed(
        val how: OpenHow,
    ) : OpenHowDecode

    data class Rejected(
        val errno: Int,
    ) : OpenHowDecode
}

internal data class SyscallArguments(
    val pathStr: String?,
    val sockaddrBytes: ByteArray?,
    val dirfd: TraceeDirFd = TraceeDirFd.CurrentWorkingDirectory,
    val openHow: OpenHowDecode = OpenHowDecode.Absent,
)

/** Immutable notification fields shared by every supervisor route. */
internal data class NotifHeader(
    val nr: Int,
    val tid: Tid,
    val arch: Arch,
    val audit: Int,
    val ppid: Int,
    val args: LongArray,
)

/** Request frame sent to the JVM policy listener. */
internal data class JvmVerdictRequest(
    val id: Long,
    val header: NotifHeader,
    val path: String?,
    val sockaddrBytes: ByteArray?,
)

/** Data required to execute one route and emit its single seccomp response. */
internal data class SupervisorRouteContext(
    val request: JvmVerdictRequest,
    val extracted: SyscallArguments,
    val response: ManagedSegment,
)

/** Result of resolving the optional daemon-side fast-path target. */
internal data class ResolvedFastPath(
    val path: java.nio.file.Path?,
    val displayPath: String?,
)
