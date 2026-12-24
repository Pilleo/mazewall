package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Pid
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.platform.seccomp.UserNotifValidation
import io.mazewall.profiler.api.NetworkEndpoint
import io.mazewall.profiler.compiler.EndpointClassifier
import io.mazewall.profiler.compiler.ExplicitTransportProtocol
import io.mazewall.profiler.compiler.ObservedTransportProtocol
import java.nio.file.Files
import java.nio.file.Path

internal sealed interface SocketKind {
    data object Tcp : SocketKind

    data object Udp : SocketKind

    data object Sctp : SocketKind

    data object Raw : SocketKind

    data object LocalOrNetlink : SocketKind

    data object Unknown : SocketKind
}

internal fun SocketKind.toObservedTransportProtocol(): ObservedTransportProtocol? =
    when (this) {
        SocketKind.Tcp -> ObservedTransportProtocol.TCP
        SocketKind.Udp -> ObservedTransportProtocol.UDP
        SocketKind.Sctp -> ObservedTransportProtocol.SCTP
        SocketKind.Raw, SocketKind.LocalOrNetlink, SocketKind.Unknown -> null
    }

internal sealed interface SocketCacheEntry {
    data class Homogeneous(
        val kind: SocketKind,
    ) : SocketCacheEntry

    data object Heterogeneous : SocketCacheEntry
}

internal object SubprocessSocketInspector {
    private val NON_TYPE_FLAG_MASK = (NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC).inv()
    private val TGID_LINE_REGEX = Regex("""^Tgid:\s+(\d+)""")

    fun classifySocket(
        domain: Int?,
        type: Int?,
        protocol: Int?,
    ): SocketKind {
        val cleanType = type?.let { it and NON_TYPE_FLAG_MASK }
        return when (domain) {
            NativeConstants.AF_UNIX, NativeConstants.AF_NETLINK -> SocketKind.LocalOrNetlink
            NativeConstants.AF_INET, NativeConstants.AF_INET6 -> classifyInetSocket(cleanType, protocol)
            else -> SocketKind.Unknown
        }
    }

    private fun classifyInetSocket(
        cleanType: Int?,
        protocol: Int?,
    ): SocketKind =
        when (cleanType) {
            NativeConstants.SOCK_RAW -> SocketKind.Raw
            NativeConstants.SOCK_DGRAM -> SocketKind.Udp
            NativeConstants.SOCK_STREAM -> if (protocol == NativeConstants.IPPROTO_SCTP) SocketKind.Sctp else SocketKind.Tcp
            NativeConstants.SOCK_SEQPACKET -> if (protocol == NativeConstants.IPPROTO_SCTP) SocketKind.Sctp else SocketKind.Unknown
            else -> SocketKind.Unknown
        }

    fun tagEndpoint(
        endpoint: NetworkEndpoint,
        kind: SocketKind,
    ): NetworkEndpoint =
        when (kind) {
            SocketKind.Udp -> EndpointClassifier.tag(endpoint, ExplicitTransportProtocol.UDP)
            SocketKind.Sctp -> EndpointClassifier.tag(endpoint, ExplicitTransportProtocol.SCTP)
            SocketKind.Raw -> EndpointClassifier.tag(endpoint, ExplicitTransportProtocol.RAW)
            SocketKind.Tcp, SocketKind.LocalOrNetlink, SocketKind.Unknown -> endpoint
        }

    context(arena: NativeArena)
    fun inspectRemoteSocketKind(
        engine: NativeEngine,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notifId: Long,
        tid: Tid,
        targetFd: Int,
        procStatusReader: (Tid) -> Int? = ::readTgidFromProc,
    ): SocketKind {
        val pidfd =
            if (targetFd >= 0) {
                openTargetPidfd(engine, tid, procStatusReader)
            } else {
                null
            }
        return if (pidfd == null) {
            SocketKind.Unknown
        } else {
            try {
                inspectDupSocket(engine, listenerFd, notifId, pidfd, targetFd)
            } finally {
                if (pidfd.isLiveForIo()) {
                    pidfd.close(engine.fileSystem)
                }
            }
        }
    }

    context(arena: NativeArena)
    private fun inspectDupSocket(
        engine: NativeEngine,
        listenerFd: FileDescriptor<FileDescriptorRole.SeccompNotif, FdState.Open, FdOwnership.Owned>,
        notifId: Long,
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
        targetFd: Int,
    ): SocketKind =
        UserNotifValidation.withValidatedRead(
            raw = engine.raw,
            listenerFd = listenerFd,
            id = notifId,
            onInvalid = { SocketKind.Unknown },
            read = {
                val dupRes = engine.process.pidfdGetFd(pidfd, targetFd, 0)
                if (dupRes !is LinuxNative.SyscallResult.Success) {
                    null
                } else {
                    val dupFd = dupRes.takeDescriptorReceipt().consume(FileDescriptorRole.Generic)
                    try {
                        Triple(
                            readSocketIntOption(engine, dupFd, NativeConstants.SO_DOMAIN),
                            readSocketIntOption(engine, dupFd, NativeConstants.SO_TYPE),
                            readSocketIntOption(engine, dupFd, NativeConstants.SO_PROTOCOL),
                        )
                    } finally {
                        if (dupFd.isLiveForIo()) {
                            dupFd.close(engine.fileSystem)
                        }
                    }
                }
            },
            commit = { options, _ ->
                if (options == null) SocketKind.Unknown else classifySocket(options.first, options.second, options.third)
            },
        )

    private fun openTargetPidfd(
        engine: NativeEngine,
        tid: Tid,
        procStatusReader: (Tid) -> Int?,
    ): FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>? {
        val direct = engine.process.pidfdOpen(Pid(tid.value), NativeConstants.PIDFD_THREAD)
        if (direct is LinuxNative.SyscallResult.Success) {
            return direct.takeDescriptorReceipt().consume(FileDescriptorRole.Pid)
        }
        val tgid =
            if (direct is LinuxNative.SyscallResult.Error && direct.errno == NativeConstants.EINVAL) {
                procStatusReader(tid) ?: tid.value
            } else {
                return null
            }
        val group = engine.process.pidfdOpen(Pid(tgid), 0)
        return if (group is LinuxNative.SyscallResult.Success) {
            group.takeDescriptorReceipt().consume(FileDescriptorRole.Pid)
        } else {
            null
        }
    }

    context(arena: NativeArena)
    private fun readSocketIntOption(
        engine: NativeEngine,
        sockFd: FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>,
        optname: Int,
    ): Int? {
        val optval = arena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
        val optlen = arena.allocate(Int.SIZE_BYTES.toLong(), Int.SIZE_BYTES.toLong())
        optlen.writeInt(0L, Int.SIZE_BYTES)
        val res = engine.networking.getsockopt(sockFd, NativeConstants.SOL_SOCKET, optname, optval, optlen)
        return if (res is LinuxNative.SyscallResult.Success && optlen.readInt(0L) >= Int.SIZE_BYTES) {
            optval.readInt(0L)
        } else {
            null
        }
    }

    private fun readTgidFromProc(tid: Tid): Int? =
        try {
            Files.readString(Path.of("/proc/${tid.value}/status"))
        } catch (_: java.io.IOException) {
            null
        } catch (_: SecurityException) {
            null
        }?.lineSequence()
            ?.firstNotNullOfOrNull { line ->
                TGID_LINE_REGEX
                    .find(line)
                    ?.groupValues
                    ?.getOrNull(1)
                    ?.toIntOrNull()
            }
}
