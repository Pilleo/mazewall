package dev.mazewall.enforcer.subprocess

import dev.mazewall.ffi.networking.SeqpacketMessage
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.close

/** Framed message + descriptor transport boundary for testing and real `SOCK_SEQPACKET` IPC. */
internal interface SealedSpawnerTransport : Retireable {
    val rawFd: Int

    fun writeRequest(payload: ByteArray)

    fun sendReply(
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    )

    fun recvPacket(
        maxPayloadBytes: Int,
        maxFds: Int,
        rejectAnyAncillary: Boolean,
    ): SeqpacketMessage?
}

internal class SeqpacketSpawnerTransport(
    private val engine: NativeEngine,
    private val socket: OwnedUnixSocketFd,
) : SealedSpawnerTransport {
    override val rawFd: Int get() = socket.value

    override fun writeRequest(payload: ByteArray) {
        SeqpacketSocket.writePacket(engine, socket, payload)
    }

    override fun sendReply(
        payload: ByteArray,
        descriptors: List<FileDescriptor<*, FdState.Open, FdOwnership>>,
    ) {
        SeqpacketSocket.sendPacket(engine, socket, payload, descriptors)
    }

    override fun recvPacket(
        maxPayloadBytes: Int,
        maxFds: Int,
        rejectAnyAncillary: Boolean,
    ): SeqpacketMessage? =
        SeqpacketSocket.recvPacket(
            engine = engine,
            socket = socket,
            maxPayloadBytes = maxPayloadBytes,
            maxFds = maxFds,
            rejectAnyAncillary = rejectAnyAncillary,
        )

    override fun retire() {
        if (socket.isLiveForIo()) {
            socket.close(engine.fileSystem)
        }
    }
}
