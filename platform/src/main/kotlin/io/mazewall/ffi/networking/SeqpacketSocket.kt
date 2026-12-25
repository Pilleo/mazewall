package io.mazewall.ffi.networking

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.CmsghdrSegment
import io.mazewall.ffi.memory.ConfinedSegment
import io.mazewall.ffi.memory.IovecSegment
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.MsghdrSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.unwrap
import io.mazewall.ffi.memory.writeInt
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdEpoch
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout

@MazewallInternal
public class SeqpacketMessage(
    public val payload: ByteArray,
    public val descriptors: List<FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned>>,
)

/**
 * Framed `AF_UNIX` `SOCK_SEQPACKET` + multi-FD `SCM_RIGHTS` transport for the Track 2C sealed spawner.
 * Host->helper requests can use [writePacket] (plain `write(2)`) so `NO_NETWORK`/`DEFAULT_SAFE` policies work,
 * while helper->host replies use [sendPacket]/[recvPacket] with strict multi-`cmsghdr` validation.
 */
@MazewallInternal
public object SeqpacketSocket {
    public const val MAX_PACKET_FDS: Int = 8
    private const val DEFAULT_MIN_DUP_FD = 4
    private const val MAX_CONTROL_EXTRA_BYTES = 128L

    public fun createPair(
        engine: NativeEngine = LinuxNative.snapshot(),
    ): Pair<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> =
        createUnixPair(engine, NativeConstants.SOCK_SEQPACKET, "SOCK_SEQPACKET")

    public fun createStreamPair(
        engine: NativeEngine = LinuxNative.snapshot(),
    ): Pair<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> =
        createUnixPair(engine, NativeConstants.SOCK_STREAM, "SOCK_STREAM")

    private fun createUnixPair(
        engine: NativeEngine,
        socketType: Int,
        label: String,
    ): Pair<FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>> =
        NativeArena.ofConfined().use { arena ->
            val sv = arena.allocate(2L * Int.SIZE_BYTES)
            engine.networking
                .socketpair(
                    NativeConstants.AF_UNIX,
                    socketType or NativeConstants.SOCK_CLOEXEC,
                    0,
                    sv,
                ).getFdPairOrThrow("socketpair(AF_UNIX, $label)", FileDescriptorRole.UnixSocket, engine.fileSystem)
        }

    public fun adoptInherited(
        engine: NativeEngine,
        rawFd: Int,
        minDupFd: Int = DEFAULT_MIN_DUP_FD,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = adoptInheritedSocket(engine, rawFd, NativeConstants.SOCK_SEQPACKET, "SOCK_SEQPACKET", minDupFd)

    public fun adoptInheritedStream(
        engine: NativeEngine,
        rawFd: Int,
        minDupFd: Int = DEFAULT_MIN_DUP_FD,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> = adoptInheritedSocket(engine, rawFd, NativeConstants.SOCK_STREAM, "SOCK_STREAM", minDupFd)

    private fun adoptInheritedSocket(
        engine: NativeEngine,
        rawFd: Int,
        expectedType: Int,
        typeLabel: String,
        minDupFd: Int,
    ): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
        require(rawFd >= 0 && minDupFd > rawFd) { "invalid inherited $typeLabel fd ($rawFd) or minDupFd ($minDupFd)" }
        val inherited = FileDescriptor.acquired(rawFd, FileDescriptorRole.UnixSocket)
        var closeOriginal = false
        try {
            val domain = readIntSockOpt(engine, inherited, NativeConstants.SOL_SOCKET, NativeConstants.SO_DOMAIN)
            val type = readIntSockOpt(engine, inherited, NativeConstants.SOL_SOCKET, NativeConstants.SO_TYPE)
            check(domain == NativeConstants.AF_UNIX && type == expectedType) {
                "inherited FD $rawFd is not AF_UNIX $typeLabel (domain=$domain, type=$type)"
            }
            val dup =
                engine.raw
                    .fcntl(inherited, NativeConstants.F_DUPFD_CLOEXEC, minDupFd.toLong())
                    .getFdOrThrow("dup inherited $typeLabel socket", FileDescriptorRole.UnixSocket)
            closeOriginal = true
            return ResourceRetirement.runWithRollback(
                action = {
                    inherited.close(engine.fileSystem)
                    dup
                },
                rollback = { dup.close(engine.fileSystem) },
            )
        } finally {
            if (!closeOriginal) {
                val _ = FdEpoch.retire(rawFd, inherited.generation)
            }
        }
    }

    public fun writePacket(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        payload: ByteArray,
    ) {
        require(payload.isNotEmpty()) { "seqpacket write payload must not be empty" }
        NativeArena.ofConfined().use { arena ->
            val buf = arena.allocate(payload.size.toLong())
            ManagedSegment.copy(payload, 0, buf, 0L, payload.size)
            val written =
                FdEpoch.withLiveDescriptors(listOf(socket)) {
                    retryInterruptible("seqpacket write") {
                        engine.memory.write(socket, buf, payload.size.toLong())
                    }
                } ?: throw IOException("descriptor closed before seqpacket write")
            if (written != payload.size.toLong()) {
                throw IOException("seqpacket short write: $written != ${payload.size}")
            }
        }
    }

    public fun sendPacket(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    ) {
        require(payload.isNotEmpty()) { "seqpacket send payload must not be empty" }
        require(descriptors.size <= MAX_PACKET_FDS) { "too many seqpacket descriptors: ${descriptors.size}" }
        val sent =
            FdEpoch.withLiveDescriptors(listOf(socket) + descriptors) {
                performSend(engine, socket, payload, descriptors)
            } ?: throw IOException("descriptor closed before seqpacket send")
        if (sent != payload.size.toLong()) {
            throw IOException("seqpacket short send: $sent != ${payload.size}")
        }
    }

    public fun recvPacket(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        maxPayloadBytes: Int,
        maxFds: Int = MAX_PACKET_FDS,
        rejectAnyAncillary: Boolean = false,
    ): SeqpacketMessage? {
        require(maxPayloadBytes > 0) { "maxPayloadBytes must be positive" }
        require(maxFds in 0..MAX_PACKET_FDS) { "maxFds out of bounds: $maxFds" }
        val controlCapacity = CmsghdrSegment.cmsgSpace(maxOf(maxFds, 1)) + MAX_CONTROL_EXTRA_BYTES
        return NativeArena.ofConfined().use { nativeArena ->
            val arena = nativeArena.arena
            val payloadBuf = nativeArena.allocate(maxPayloadBytes.toLong())
            val controlBuf = arena.allocate(controlCapacity)
            val iov =
                IovecSegment(arena.allocate(Layouts.IOVEC)).apply {
                    setIovBase(payloadBuf.unwrap)
                    setIovLen(maxPayloadBytes.toLong())
                }
            val msg =
                MsghdrSegment(arena.allocate(Layouts.MSGHDR)).apply {
                    setMsgIov(iov.segment)
                    setMsgIovlen(1L)
                    setMsgControl(controlBuf)
                    setMsgControllen(controlCapacity)
                    setMsgFlags(0)
                }
            val bytesReceived =
                FdEpoch.withLiveDescriptors(listOf(socket)) {
                    receiveWithReset(engine, socket, msg, controlBuf, controlCapacity)
                } ?: return@use null
            validateAndAcquireReceived(
                engine = engine,
                bytesReceived = bytesReceived,
                payloadBuf = payloadBuf,
                msg = msg,
                controlBuf = controlBuf,
                maxPayloadBytes = maxPayloadBytes,
                maxFds = maxFds,
                rejectAnyAncillary = rejectAnyAncillary,
            )
        }
    }

    private fun readIntSockOpt(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        level: Int,
        optname: Int,
    ): Int =
        NativeArena.ofConfined().use { arena ->
            val optval = arena.allocate(Int.SIZE_BYTES.toLong())
            val optlen = arena.allocate(Int.SIZE_BYTES.toLong()).apply { writeInt(0L, Int.SIZE_BYTES) }
            when (val res = engine.networking.getsockopt(socket, level, optname, optval, optlen)) {
                is LinuxNative.SyscallResult.Success -> optval.readInt(0L)
                is LinuxNative.SyscallResult.Error -> error("getsockopt($level, $optname) failed: errno=${res.errno}")
            }
        }

    private fun performSend(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
    ): Long =
        NativeArena.ofConfined().use { nativeArena ->
            val arena = nativeArena.arena
            val payloadSeg = nativeArena.allocate(payload.size.toLong())
            ManagedSegment.copy(payload, 0, payloadSeg, 0L, payload.size)
            val iov =
                IovecSegment(arena.allocate(Layouts.IOVEC)).apply {
                    setIovBase(payloadSeg.unwrap)
                    setIovLen(payload.size.toLong())
                }
            val controlLen = if (descriptors.isEmpty()) 0L else CmsghdrSegment.cmsgLen(descriptors.size)
            val controlBuf =
                if (descriptors.isEmpty()) {
                    MemorySegment.NULL
                } else {
                    arena.allocate(CmsghdrSegment.cmsgSpace(descriptors.size)).also { buf ->
                        buf.fill(0)
                        val cmsg = CmsghdrSegment(buf)
                        cmsg.setCmsgLen(controlLen)
                        cmsg.setCmsgLevel(NativeConstants.SOL_SOCKET)
                        cmsg.setCmsgType(NativeConstants.SCM_RIGHTS)
                        descriptors.forEachIndexed { index, fd -> cmsg.setDataFd(index, fd.value) }
                    }
                }
            val msg =
                MsghdrSegment(arena.allocate(Layouts.MSGHDR)).apply {
                    setMsgIov(iov.segment)
                    setMsgIovlen(1L)
                    setMsgControl(controlBuf)
                    setMsgControllen(controlLen)
                    setMsgFlags(0)
                }
            retryInterruptible("seqpacket sendmsg") {
                engine.networking.sendmsg(socket, ConfinedSegment(msg.segment), NativeConstants.MSG_NOSIGNAL)
            }
        }

    private fun receiveWithReset(
        engine: NativeEngine,
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership>,
        msg: MsghdrSegment,
        controlBuf: MemorySegment,
        controlCapacity: Long,
    ): Long =
        retryInterruptible("seqpacket recvmsg") {
            controlBuf.fill(0)
            msg.setMsgControllen(controlCapacity)
            msg.setMsgFlags(0)
            engine.networking.recvmsg(socket, ConfinedSegment(msg.segment), NativeConstants.MSG_CMSG_CLOEXEC)
        }

    private fun validateAndAcquireReceived(
        engine: NativeEngine,
        bytesReceived: Long,
        payloadBuf: ManagedSegment,
        msg: MsghdrSegment,
        controlBuf: MemorySegment,
        maxPayloadBytes: Int,
        maxFds: Int,
        rejectAnyAncillary: Boolean,
    ): SeqpacketMessage? {
        val controlLength = msg.getMsgControllen()
        val msgFlags = msg.getMsgFlags()
        val decodedFds = SupervisorSocketUtils.decodeAllDescriptors(controlBuf, controlLength)
        if (bytesReceived == 0L && controlLength == 0L && (msgFlags and (NativeConstants.MSG_TRUNC or NativeConstants.MSG_CTRUNC)) == 0) {
            return null
        }
        val rejectionReason =
            findRejectionReason(bytesReceived, maxPayloadBytes, controlBuf, controlLength, msgFlags, decodedFds, maxFds, rejectAnyAncillary)
        if (rejectionReason != null) {
            SupervisorSocketUtils.closeRejectedDescriptors(decodedFds, FileDescriptorRole.Generic, engine.fileSystem)
            throw IOException(rejectionReason)
        }
        val ownedFds =
            io.mazewall.platform.fd.ResourceRetirement.transaction {
                decodedFds.map { fd ->
                    bindFd(FileDescriptor.acquired(fd, FileDescriptorRole.Generic), engine.fileSystem)
                }
            }
        val out =
            io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    val bytes = ByteArray(bytesReceived.toInt())
                    ManagedSegment.copy(payloadBuf, 0L, bytes, 0, bytes.size)
                    bytes
                },
                rollback = {
                    for (fd in ownedFds) {
                        attempt {
                            if (fd.isLiveForIo()) fd.close(engine.fileSystem)
                        }
                    }
                },
            )
        return SeqpacketMessage(out, ownedFds)
    }

    private fun findRejectionReason(
        bytesReceived: Long,
        maxPayloadBytes: Int,
        controlBuf: MemorySegment,
        controlLength: Long,
        msgFlags: Int,
        decodedFds: List<Int>,
        maxFds: Int,
        rejectAnyAncillary: Boolean,
    ): String? =
        when {
            (msgFlags and (NativeConstants.MSG_TRUNC or NativeConstants.MSG_CTRUNC)) != 0 -> "seqpacket message or control truncated"
            bytesReceived <= 0L || bytesReceived > maxPayloadBytes.toLong() -> "unexpected seqpacket payload size: $bytesReceived"
            rejectAnyAncillary && controlLength != 0L -> "unexpected ancillary data on seqpacket channel"
            controlLength > 0L && !SupervisorSocketUtils.hasOnlyRightsHeaders(controlBuf, controlLength) ->
                "unexpected non-SCM_RIGHTS control header on seqpacket channel"
            decodedFds.size > maxFds -> "too many SCM_RIGHTS descriptors received: ${decodedFds.size}"
            else -> null
        }

    private fun retryInterruptible(
        label: String,
        action: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
    ): Long {
        while (true) {
            when (val res = action()) {
                is LinuxNative.SyscallResult.Success -> return res.value
                is LinuxNative.SyscallResult.Error ->
                    if (res.errno != NativeConstants.EINTR) {
                        throw IOException("$label failed: errno=${res.errno}")
                    }
            }
        }
    }
}
