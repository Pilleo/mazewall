// @ref: docs/architecture/portals.md
package io.mazewall.portal.spi

import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.lifecycle.MazewallInternal
import java.io.EOFException
import java.io.IOException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure-JDK Unix-domain socket portal transport backed by JDK 25 `StandardProtocolFamily.UNIX`
 * `SocketChannel` and `ServerSocketChannel`.
 *
 * Used strictly under opt-in `PortalContainmentPolicy.CrossPlatformDevOnly`, where Linux FFM
 * syscalls and `SCM_RIGHTS` capability descriptor transfer are intentionally unavailable.
 */
@MazewallInternal
public class JdkUnixDomainPortalChannel(
    private val channel: SocketChannel,
) : AutoCloseable {
    private val closed = AtomicBoolean(false)
    private val readLock = Any()
    private val writeLock = Any()

    /** Sends a descriptor-free [PortalFrame] using the standard 24-byte `MWP1` wire framing. */
    public fun send(frame: PortalFrame) {
        require(frame.fdCount == 0) {
            "SCM_RIGHTS capability descriptors are not supported on JdkUnixDomainPortalChannel (CrossPlatformDevOnly)"
        }
        check(!closed.get()) { "portal channel is closed" }
        val header = ByteBuffer.wrap(frame.headerBytes())
        val payload = ByteBuffer.wrap(frame.payload.unsafeBytes())
        synchronized(writeLock) {
            check(!closed.get()) { "portal channel is closed" }
            writeFully(header)
            writeFully(payload)
        }
    }

    /** Receives the next descriptor-free [PortalFrame], throwing [PortalPeerClosedException] on clean EOF. */
    public fun receive(): PortalFrame {
        check(!closed.get()) { "portal channel is closed" }
        synchronized(readLock) {
            check(!closed.get()) { "portal channel is closed" }
            val headerBytes = readFully(PortalFrame.HEADER_SIZE, allowCleanEof = true)
            val header = PortalFrame.parseHeader(headerBytes)
            require(header.fdCount == 0) {
                "SCM_RIGHTS capability descriptors are not supported on JdkUnixDomainPortalChannel (CrossPlatformDevOnly)"
            }
            val payloadBytes = readFully(header.payloadLen, allowCleanEof = false)
            return PortalFrame(header.kind, header.requestId, header.method, PortalPayload.wrapOwned(payloadBytes), fdCount = 0)
        }
    }

    public override fun close() {
        if (closed.compareAndSet(false, true)) {
            channel.close()
        }
    }

    private fun writeFully(buffer: ByteBuffer) {
        while (buffer.hasRemaining()) {
            val written = channel.write(buffer)
            if (written < 0) throw IOException("portal Unix socket write failed")
        }
    }

    private fun readFully(
        size: Int,
        allowCleanEof: Boolean,
    ): ByteArray {
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) {
            val read = channel.read(buffer)
            if (read == -1) {
                if (allowCleanEof && buffer.position() == 0) {
                    throw PortalPeerClosedException()
                }
                throw EOFException("portal frame truncated after ${buffer.position()} of $size bytes")
            }
        }
        return bytes
    }

    /** Owning Unix-domain server socket wrapper that deletes [socketPath] on close. */
    @MazewallInternal
    public class Server internal constructor(
        private val serverChannel: ServerSocketChannel,
        public val socketPath: Path,
    ) : AutoCloseable {
        private val closed = AtomicBoolean(false)

        // SUPPRESSION-RATIONALE: [ownership-transfer] Accepted socket is closed on rollback or transferred to the returned JdkUnixDomainPortalChannel.
        @Suppress("MissingUseCall")
        public fun accept(): JdkUnixDomainPortalChannel {
            check(!closed.get()) { "portal server socket is closed" }
            val accepted = serverChannel.accept()
            return ResourceRetirement.runWithRollback(
                action = { JdkUnixDomainPortalChannel(accepted) },
                rollback = { accepted.close() },
            )
        }

        public override fun close() {
            if (closed.compareAndSet(false, true)) {
                val cleanup = CleanupCollector()
                cleanup.attempt("JDK Unix domain server channel") { serverChannel.close() }
                cleanup.attempt("JDK Unix domain socket path") {
                    val _ = Files.deleteIfExists(socketPath)
                }
                cleanup.outcome().failureOrNull()?.let { throw it }
            }
        }
    }

    @MazewallInternal
    public companion object {
        // SUPPRESSION-RATIONALE: [ownership-transfer] Connected socket is closed on rollback or transferred to the returned JdkUnixDomainPortalChannel.
        @Suppress("MissingUseCall")
        @JvmStatic
        public fun connect(socketPath: Path): JdkUnixDomainPortalChannel {
            val channel = SocketChannel.open(StandardProtocolFamily.UNIX)
            return ResourceRetirement.runWithRollback(
                action = {
                    val _ = channel.connect(UnixDomainSocketAddress.of(socketPath))
                    JdkUnixDomainPortalChannel(channel)
                },
                rollback = { channel.close() },
            )
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Bound server socket is closed on rollback or transferred to the returned Server.
        @Suppress("MissingUseCall")
        @JvmStatic
        public fun openServer(socketPath: Path): Server {
            val serverChannel = ServerSocketChannel.open(StandardProtocolFamily.UNIX)
            return ResourceRetirement.runWithRollback(
                action = {
                    val _ = serverChannel.bind(UnixDomainSocketAddress.of(socketPath))
                    Server(serverChannel, socketPath)
                },
                rollback = {
                    val cleanup = CleanupCollector()
                    cleanup.attempt("JDK Unix domain server channel") { serverChannel.close() }
                    cleanup.attempt("JDK Unix domain socket path") {
                        val _ = Files.deleteIfExists(socketPath)
                    }
                    cleanup.outcome().failureOrNull()?.let { throw it }
                },
            )
        }
    }
}
