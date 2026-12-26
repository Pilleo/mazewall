@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.internal.scoped

import io.mazewall.enforcer.api.UnsupportedKernelFeatureException
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.NativeCloseFailure
import io.mazewall.platform.fd.use
import io.mazewall.profiler.api.ConnectResolution
import io.mazewall.profiler.api.SocketIdentity
import io.mazewall.profiler.internal.SockaddrDecoder
import java.io.File

// @ref: docs/architecture/scoped-sbob-profiling.md — Layer 1 TCP_INFO conservation sensor

/**
 * Captures a point-in-time snapshot of all open IPv4/IPv6 TCP sockets via `/proc/self/fd`,
 * `fstat`, `SO_COOKIE`, `getpeername`, `getsockname`, and the 216-byte `<linux/tcp.h>` `TCP_INFO` prefix.
 *
 * Uses non-owning [FileDescriptor.generic] borrows (ADR-004) and double-`fstat` `(st_dev, st_ino)`
 * checks against concurrent FD recycling. Fails closed on missing `/proc/self/fd`, `SO_COOKIE` errors,
 * and unexpected kernel/permission denials.
 */
internal class TcpConservationSensor(
    private val nativeProvider: () -> NativeEngine = { LinuxNative.snapshot() },
    private val fdDirProvider: () -> Array<String>? = { File("/proc/self/fd").list() },
) {
    constructor(
        native: NativeEngine,
        fdDirProvider: () -> Array<String>? = { File("/proc/self/fd").list() },
    ) : this(nativeProvider = { native }, fdDirProvider = fdDirProvider)

    fun snapshot(): TcpSnapshot {
        val entries = checkNotNull(fdDirProvider()) {
            "Unable to list /proc/self/fd; refusing to return empty TCP snapshot (fail-closed)."
        }
        val native = nativeProvider()
        val sockets = HashMap<SocketIdentity, TcpSocketRecord>()
        val listeningEndpoints = HashSet<TcpEndpoint>()
        val ioUringFds = HashSet<Int>()

        NativeArena.ofConfined().use { arena ->
            val buffers = SnapshotBuffers(arena)
            for (name in entries) {
                val fd = name.toIntOrNull() ?: continue
                inspectFd(native, fd, buffers, sockets, listeningEndpoints, ioUringFds)
            }
        }
        return TcpSnapshot(sockets, listeningEndpoints, ioUringFds)
    }

    /** Probes live `SO_COOKIE` and 216-byte `TCP_INFO` support on a temporary loopback TCP socket. */
    fun probeKernelSupport(): String? {
        val native = nativeProvider()
        return try {
            val fd = native.networking
                .socket(NativeConstants.AF_INET, NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC, 0)
                .getFdOrThrow("ScopedProfiler kernel probe socket")
            val _ = fd.use(native.fileSystem) { live ->
                NativeArena.ofConfined().use { arena ->
                    val buf = SnapshotBuffers(arena)
                    val _ = readTcpInfo(native, live, buf)
                        ?: throw UnsupportedKernelFeatureException("getsockopt(IPPROTO_TCP, TCP_INFO) unsupported on probe socket.")
                    readSocketCookie(native, live, buf)
                        ?: throw UnsupportedKernelFeatureException("getsockopt(SOL_SOCKET, SO_COOKIE) unsupported on probe socket.")
                }
            }
            null
        } catch (ex: UnsupportedKernelFeatureException) {
            ex.message ?: "Required TCP_INFO/SO_COOKIE kernel feature unavailable."
        } catch (ex: IllegalStateException) {
            ex.message ?: "Kernel probe failed."
        }
    }

    private fun inspectFd(
        native: NativeEngine,
        fd: Int,
        buf: SnapshotBuffers,
        sockets: MutableMap<SocketIdentity, TcpSocketRecord>,
        listeningEndpoints: MutableSet<TcpEndpoint>,
        ioUringFds: MutableSet<Int>,
    ) {
        val fdToken = FileDescriptor.generic(fd)
        if (native.fileSystem.fstat(fdToken, buf.statBefore) !is LinuxNative.SyscallResult.Success) return
        val mode = buf.statBefore.readInt(Layouts.STAT_MODE_OFFSET)
        val devBefore = buf.statBefore.readLong(Layouts.STAT_DEV_OFFSET)
        val inoBefore = buf.statBefore.readLong(Layouts.STAT_INO_OFFSET)
        val fileType = mode and NativeConstants.S_IFMT
        if (fileType == NativeConstants.S_IFSOCK) {
            inspectTcpSocket(native, fd, fdToken, devBefore, inoBefore, buf, sockets, listeningEndpoints)
        } else if (fileType == 0) {
            // Linux anon_inodefs descriptors (including io_uring) report zero S_IFMT bits.
            recordIfIoUring(native, fd, buf, ioUringFds)
        }
    }

    private fun inspectTcpSocket(
        native: NativeEngine,
        fd: Int,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        devBefore: Long,
        inoBefore: Long,
        buf: SnapshotBuffers,
        sockets: MutableMap<SocketIdentity, TcpSocketRecord>,
        listeningEndpoints: MutableSet<TcpEndpoint>,
    ) {
        val tcpInfo = readTcpInfo(native, fdToken, buf) ?: return
        if (tcpInfo.state == NativeConstants.TCP_LISTEN) {
            val local = readEndpoint(native, fdToken, buf.localAddr, buf.localLen, isPeer = false) ?: return
            if (isStatStable(native, fdToken, devBefore, inoBefore, buf)) {
                listeningEndpoints += local
            }
            return
        }
        recordEstablishedSocket(native, fd, fdToken, devBefore, inoBefore, tcpInfo, buf, sockets)
    }

    private fun recordEstablishedSocket(
        native: NativeEngine,
        fd: Int,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        devBefore: Long,
        inoBefore: Long,
        tcpInfo: TcpInfoSample,
        buf: SnapshotBuffers,
        sockets: MutableMap<SocketIdentity, TcpSocketRecord>,
    ) {
        val cookie = readSocketCookie(native, fdToken, buf) ?: return
        val remote = readEndpoint(native, fdToken, buf.peerAddr, buf.peerLen, isPeer = true) ?: return
        val local = readEndpoint(native, fdToken, buf.localAddr, buf.localLen, isPeer = false)
        if (isStatStable(native, fdToken, devBefore, inoBefore, buf)) {
            val key = SocketIdentity(cookie, inoBefore)
            sockets[key] = TcpSocketRecord(fd, key, tcpInfo.state, local, remote, tcpInfo.logicalBytes)
        }
    }

    private fun isStatStable(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        devBefore: Long,
        inoBefore: Long,
        buf: SnapshotBuffers,
    ): Boolean =
        native.fileSystem.fstat(fdToken, buf.statAfter) is LinuxNative.SyscallResult.Success &&
            buf.statAfter.readLong(Layouts.STAT_DEV_OFFSET) == devBefore &&
            buf.statAfter.readLong(Layouts.STAT_INO_OFFSET) == inoBefore

    private fun recordIfIoUring(
        native: NativeEngine,
        fd: Int,
        buf: SnapshotBuffers,
        ioUringFds: MutableSet<Int>,
    ) {
        val target = ProcReadlink.read(native, buf.arena, "/proc/self/fd/$fd", buf.linkBuf) ?: return
        if (target.startsWith(IO_URING_PREFIX)) {
            ioUringFds += fd
        }
    }

    private fun readTcpInfo(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: SnapshotBuffers,
    ): TcpInfoSample? {
        buf.optlen.writeInt(0L, Layouts.TCP_INFO_ALLOC_SIZE.toInt())
        val res = native.networking.getsockopt(
            fdToken,
            NativeConstants.IPPROTO_TCP,
            NativeConstants.TCP_INFO,
            buf.tcpInfo,
            buf.optlen,
        )
        return when (res) {
            is LinuxNative.SyscallResult.Error -> {
                if (res.errno in NON_TCP_OR_RACED_ERRNOS) {
                    null
                } else {
                    throw UnsupportedKernelFeatureException("getsockopt(IPPROTO_TCP, TCP_INFO) failed with errno=${res.errno} (fail-closed).")
                }
            }
            is LinuxNative.SyscallResult.Success -> {
                val returnedLen = buf.optlen.readInt(0L)
                check(returnedLen >= Layouts.TCP_INFO_PREFIX_SIZE.toInt()) {
                    "Kernel returned truncated struct tcp_info optlen=$returnedLen < ${Layouts.TCP_INFO_PREFIX_SIZE}"
                }
                val state = buf.tcpInfo.readByte(Layouts.TCP_INFO_STATE_OFFSET).toInt() and BYTE_MASK
                val notsent = buf.tcpInfo.readInt(Layouts.TCP_INFO_NOTSENT_BYTES_OFFSET)
                val bytesSent = buf.tcpInfo.readLong(Layouts.TCP_INFO_BYTES_SENT_OFFSET)
                val bytesRetrans = buf.tcpInfo.readLong(Layouts.TCP_INFO_BYTES_RETRANS_OFFSET)
                TcpInfoSample(state, TcpConservationDiff.logicalBytes(bytesSent, bytesRetrans, notsent))
            }
        }
    }

    private fun readSocketCookie(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        buf: SnapshotBuffers,
    ): Long? {
        buf.optlen.writeInt(0L, Long.SIZE_BYTES)
        val res = native.networking.getsockopt(
            fdToken,
            NativeConstants.SOL_SOCKET,
            NativeConstants.SO_COOKIE,
            buf.cookie,
            buf.optlen,
        )
        return when (res) {
            is LinuxNative.SyscallResult.Error -> {
                if (res.errno == NativeConstants.EBADF || res.errno == NativeConstants.ENOTSOCK) {
                    null
                } else {
                    throw UnsupportedKernelFeatureException("getsockopt(SOL_SOCKET, SO_COOKIE) failed with errno=${res.errno} (fail-closed).")
                }
            }
            is LinuxNative.SyscallResult.Success -> {
                val returnedLen = buf.optlen.readInt(0L)
                check(returnedLen == Long.SIZE_BYTES) {
                    "Kernel returned unexpected SO_COOKIE optlen=$returnedLen (expected ${Long.SIZE_BYTES})"
                }
                buf.cookie.readLong(0L)
            }
        }
    }

    private fun readEndpoint(
        native: NativeEngine,
        fdToken: FileDescriptor<*, FdState.Open, FdOwnership>,
        addrBuf: ManagedSegment,
        lenBuf: ManagedSegment,
        isPeer: Boolean,
    ): TcpEndpoint? {
        lenBuf.writeInt(0L, SockaddrDecoder.MAX_BYTES)
        val res = if (isPeer) {
            native.networking.getpeername(fdToken, addrBuf, lenBuf)
        } else {
            native.networking.getsockname(fdToken, addrBuf, lenBuf)
        }
        if (res !is LinuxNative.SyscallResult.Success) return null
        val len = lenBuf.readInt(0L).coerceIn(0, SockaddrDecoder.MAX_BYTES)
        if (len < MIN_SOCKADDR_BYTES) return null
        val addrBytes = ByteArray(len)
        ManagedSegment.copy(addrBuf, 0L, addrBytes, 0, len)
        val decoded = SockaddrDecoder.decode(addrBytes)
        return if (decoded is ConnectResolution.Resolved && decoded.endpoint.port != null) {
            TcpEndpoint(normalizeIpHost(decoded.endpoint.host), decoded.endpoint.port)
        } else {
            null
        }
    }

    private data class TcpInfoSample(
        val state: Int,
        val logicalBytes: Long,
    )

    private class SnapshotBuffers(
        val arena: NativeArena,
    ) {
        val statBefore: ManagedSegment = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
        val statAfter: ManagedSegment = arena.allocate(Layouts.STAT_SIZE, ALIGN_8)
        val tcpInfo: ManagedSegment = arena.allocate(Layouts.TCP_INFO_ALLOC_SIZE, ALIGN_8)
        val cookie: ManagedSegment = arena.allocate(Long.SIZE_BYTES.toLong(), ALIGN_8)
        val optlen: ManagedSegment = arena.allocate(Int.SIZE_BYTES.toLong(), ALIGN_4)
        val peerAddr: ManagedSegment = arena.allocate(SockaddrDecoder.MAX_BYTES.toLong(), ALIGN_8)
        val peerLen: ManagedSegment = arena.allocate(Int.SIZE_BYTES.toLong(), ALIGN_4)
        val localAddr: ManagedSegment = arena.allocate(SockaddrDecoder.MAX_BYTES.toLong(), ALIGN_8)
        val localLen: ManagedSegment = arena.allocate(Int.SIZE_BYTES.toLong(), ALIGN_4)
        val linkBuf: ManagedSegment = arena.allocate(LINK_BUFFER_BYTES, 1L)
    }

    private companion object {
        private const val IO_URING_PREFIX = "anon_inode:[io_uring]"
        private const val LINK_BUFFER_BYTES = 256L
        private const val MIN_SOCKADDR_BYTES = 2
        private const val BYTE_MASK = 0xFF
        private const val ALIGN_4 = 4L
        private const val ALIGN_8 = 8L
        private val NON_TCP_OR_RACED_ERRNOS = setOf(
            NativeConstants.EBADF,
            NativeConstants.ENOTSOCK,
            NativeConstants.ENOPROTOOPT,
            NativeConstants.EOPNOTSUPP,
        )
    }
}
