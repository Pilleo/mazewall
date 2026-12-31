package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch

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
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is SyscallArguments &&
                    pathStr == other.pathStr &&
                    nullableByteArraysEqual(sockaddrBytes, other.sockaddrBytes) &&
                    dirfd == other.dirfd &&
                    openHow == other.openHow
            )

    override fun hashCode(): Int {
        var result = pathStr?.hashCode() ?: 0
        result = 31 * result + (sockaddrBytes?.contentHashCode() ?: 0)
        result = 31 * result + dirfd.hashCode()
        result = 31 * result + openHow.hashCode()
        return result
    }
}

/** Immutable notification fields shared by every supervisor route. */
internal data class NotifHeader(
    val nr: Int,
    val tid: Tid,
    val arch: Arch,
    val audit: Int,
    val ppid: Int,
    val args: LongArray,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is NotifHeader &&
                    nr == other.nr &&
                    tid == other.tid &&
                    arch == other.arch &&
                    audit == other.audit &&
                    ppid == other.ppid &&
                    args.contentEquals(other.args)
            )

    override fun hashCode(): Int {
        var result = nr
        result = 31 * result + tid.hashCode()
        result = 31 * result + arch.hashCode()
        result = 31 * result + audit
        result = 31 * result + ppid
        result = 31 * result + args.contentHashCode()
        return result
    }
}

/** Request frame sent to the JVM policy listener. */
internal data class JvmVerdictRequest(
    val id: Long,
    val header: NotifHeader,
    val path: String?,
    val sockaddrBytes: ByteArray?,
) {
    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is JvmVerdictRequest &&
                    id == other.id &&
                    header == other.header &&
                    path == other.path &&
                    nullableByteArraysEqual(sockaddrBytes, other.sockaddrBytes)
            )

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + header.hashCode()
        result = 31 * result + (path?.hashCode() ?: 0)
        result = 31 * result + (sockaddrBytes?.contentHashCode() ?: 0)
        return result
    }
}

private fun nullableByteArraysEqual(
    first: ByteArray?,
    second: ByteArray?,
): Boolean = if (first == null) second == null else second != null && first.contentEquals(second)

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
