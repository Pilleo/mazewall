// @ref: docs/architecture/portals.md
package dev.mazewall.portal.spi

import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalMalformedPayloadException
import java.io.EOFException
import java.io.IOException
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

/**
 * Pure-JDK Unix-domain socket portal transport backed by JDK 25 `StandardProtocolFamily.UNIX`
 * `SocketChannel` and `ServerSocketChannel` with `Selector`-based read/write deadlines.
 *
 * Used strictly under opt-in `PortalContainmentPolicy.CrossPlatformDevOnly`, where Linux FFM
 * syscalls and `SCM_RIGHTS` capability descriptor transfer are intentionally unavailable.
 */
@MazewallInternal
public class JdkUnixDomainPortalChannel(
    private val channel: SocketChannel,
    @Volatile private var sendPayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
    @Volatile private var receivePayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
    @Volatile private var capabilityLimit: Int = 0,
) : AutoCloseable {
    public constructor(channel: SocketChannel) : this(
        channel = channel,
        sendPayloadLimit = PortalFrame.MAX_PAYLOAD,
        receivePayloadLimit = PortalFrame.MAX_PAYLOAD,
        capabilityLimit = 0,
    )

    private val closed = AtomicBoolean(false)
    private val resourcesRetired = AtomicBoolean(false)

    // Canonical lock order: writeLock -> readLock.
    private val writeLock = ReentrantLock()
    private val readLock = ReentrantLock()
    private val readSelector: Selector
    private val writeSelector: Selector

    init {
        require(sendPayloadLimit in 1..PortalFrame.MAX_PAYLOAD && receivePayloadLimit in 1..PortalFrame.MAX_PAYLOAD) {
            "portal channel payload limits out of bounds"
        }
        require(capabilityLimit in 0..PortalFrame.MAX_FDS) { "portal channel capability limit out of bounds" }
        var openedRead: Selector? = null
        var openedWrite: Selector? = null
        val selectors =
            ResourceRetirement.runWithFailureRollback(
                action = {
                    val _ = channel.configureBlocking(false)
                    val r = Selector.open()
                    openedRead = r
                    val w = Selector.open()
                    openedWrite = w
                    val _ = channel.register(r, SelectionKey.OP_READ)
                    val _ = channel.register(w, SelectionKey.OP_WRITE)
                    r to w
                },
                rollback = {
                    attempt { openedRead?.close() }
                    attempt { openedWrite?.close() }
                    attempt { channel.close() }
                },
            )
        readSelector = selectors.first
        writeSelector = selectors.second
    }

    @MazewallInternal
    public fun currentSendPayloadLimit(): Int = sendPayloadLimit

    @MazewallInternal
    public fun isClosedForIo(): Boolean = closed.get()

    /** Lock-free wake of active `Selector` waits after a protocol violation or shutdown. */
    @MazewallInternal
    public fun abortForProtocolFailure() {
        closed.set(true)
        val _ = readSelector.wakeup()
        val _ = writeSelector.wakeup()
    }

    @MazewallInternal
    public fun configureTransportBounds(
        sendPayloadLimit: Int,
        receivePayloadLimit: Int,
        capabilityLimit: Int,
    ) {
        require(sendPayloadLimit in 1..PortalFrame.MAX_PAYLOAD && receivePayloadLimit in 1..PortalFrame.MAX_PAYLOAD) {
            "portal channel payload limits out of bounds"
        }
        require(capabilityLimit in 0..PortalFrame.MAX_FDS) { "portal channel capability limit out of bounds" }
        val deadline = Deadline.afterMillis(PortalChannel.DEFAULT_TIMEOUT_MS)
        PortalAdmission.acquire(writeLock, deadline, closed::get)
        try {
            PortalAdmission.acquire(readLock, deadline, closed::get)
            try {
                check(!closed.get()) { "portal channel is closed" }
                this.sendPayloadLimit = sendPayloadLimit
                this.receivePayloadLimit = receivePayloadLimit
                this.capabilityLimit = capabilityLimit
            } finally {
                readLock.unlock()
            }
        } finally {
            writeLock.unlock()
        }
    }

    /** Sends a descriptor-free [PortalFrame] using the standard 24-byte `MWP1` wire framing. */
    public fun send(frame: PortalFrame): Unit = send(frame, Deadline.afterMillis(PortalChannel.DEFAULT_TIMEOUT_MS))

    /** Sends a descriptor-free [PortalFrame] bounded by [deadline]. */
    public fun send(
        frame: PortalFrame,
        deadline: Deadline,
    ) {
        require(frame.fdCount == 0) {
            "SCM_RIGHTS capability descriptors are not supported on JdkUnixDomainPortalChannel (CrossPlatformDevOnly)"
        }
        require(frame.payload.size <= sendPayloadLimit) { "Portal frame exceeds configured send payload bound" }
        terminalOnFailure(writeLock, deadline) {
            writeFrame(frame, deadline)
        }
    }

    @MazewallInternal
    public fun sendControl(
        frame: PortalFrame,
        deadline: Deadline,
    ) {
        require(
            frame.method in
                listOf(
                    PortalParentAuthorization.METHOD,
                    PortalWorkerReady.METHOD,
                    PortalInternalMethods.INHERITED_FD_BOOT_READY,
                ) &&
                frame.requestId == 0 &&
                frame.fdCount == 0 &&
                frame.payload.size <= PortalChannel.MAX_CONTROL_BYTES,
        ) {
            "invalid startup control frame"
        }
        terminalOnFailure(writeLock, deadline) {
            writeFrame(frame, deadline)
        }
    }

    /** Receives the next descriptor-free [PortalFrame], throwing [PortalPeerClosedException] on clean EOF. */
    public fun receive(): PortalFrame = receive(Deadline.afterMillis(PortalChannel.DEFAULT_TIMEOUT_MS))

    /** Receives the next descriptor-free [PortalFrame] within [timeoutMs]. */
    public fun receive(timeoutMs: Long): PortalFrame = receive(Deadline.afterMillis(timeoutMs))

    /** Receives the next descriptor-free [PortalFrame] bounded by [deadline]. */
    public fun receive(deadline: Deadline): PortalFrame =
        receiveBounded(
            deadline = deadline,
            payloadLimit = receivePayloadLimit,
            replyOnly = false,
            allowedKinds = null,
            onHeader = {},
        )

    @MazewallInternal
    public fun receiveControl(deadline: Deadline): PortalFrame =
        receiveBounded(
            deadline = deadline,
            payloadLimit = PortalChannel.MAX_CONTROL_BYTES,
            replyOnly = false,
            allowedKinds = null,
            onHeader = {},
        )

    internal fun receiveReply(
        deadline: Deadline,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): PortalFrame =
        receiveBounded(
            deadline = deadline,
            payloadLimit = receivePayloadLimit,
            replyOnly = true,
            allowedKinds = null,
            onHeader = onHeader,
        )

    internal fun receiveReplyOrCallbackYield(
        deadline: Deadline,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): PortalFrame =
        receiveBounded(
            deadline = deadline,
            payloadLimit = receivePayloadLimit,
            replyOnly = false,
            allowedKinds = REPLY_OR_CALLBACK_YIELD_KINDS,
            onHeader = onHeader,
        )

    private fun receiveBounded(
        deadline: Deadline,
        payloadLimit: Int,
        replyOnly: Boolean,
        allowedKinds: Set<PortalKind>?,
        onHeader: (PortalFrame.ParsedHeader) -> Unit,
    ): PortalFrame =
        terminalOnFailure(readLock, deadline) {
            val headerBytes = readFully(PortalFrame.HEADER_SIZE, allowCleanEof = true, deadline = deadline)
            val header = parseAndValidateHeader(headerBytes, payloadLimit, replyOnly, allowedKinds)
            onHeader(header)
            val payloadBytes = readFully(header.payloadLen, allowCleanEof = false, deadline = deadline)
            PortalFrame(header.kind, header.requestId, header.method, PortalPayload.wrapOwned(payloadBytes), fdCount = 0)
        }

    private fun parseAndValidateHeader(
        headerBytes: ByteArray,
        payloadLimit: Int,
        replyOnly: Boolean,
        allowedKinds: Set<PortalKind>?,
    ): PortalFrame.ParsedHeader {
        val isReplyMode = replyOnly || allowedKinds != null
        val header =
            try {
                PortalFrame.parseHeader(headerBytes)
            } catch (invalid: IllegalArgumentException) {
                failHeader(isReplyMode, invalid.message ?: "invalid portal reply header", invalid)
            }
        val violation =
            when {
                header.fdCount != 0 ->
                    "SCM_RIGHTS capability descriptors are not supported on JdkUnixDomainPortalChannel (CrossPlatformDevOnly)"
                replyOnly && header.kind != PortalKind.Response && header.kind != PortalKind.Error ->
                    "expected a Portal worker reply, got ${header.kind}"
                allowedKinds != null && header.kind !in allowedKinds ->
                    "unexpected Portal frame kind ${header.kind} during callback exchange"
                header.payloadLen > payloadLimit -> "Portal response exceeds configured transport bounds"
                else -> null
            }
        if (violation != null) failHeader(isReplyMode, violation)
        return header
    }

    private fun failHeader(
        isReplyMode: Boolean,
        message: String,
        cause: Throwable? = null,
    ): Nothing =
        if (isReplyMode) {
            throw PortalMalformedPayloadException(message, cause = cause)
        } else {
            throw IllegalArgumentException(message, cause)
        }

    public override fun close(): Unit = retire(null)

    @MazewallInternal
    public fun retire(deadline: Deadline? = null) {
        abortForProtocolFailure()
        val completed =
            writeLock.withRetirementDeadline(deadline) {
                readLock.withRetirementDeadline(deadline) {
                    if (resourcesRetired.compareAndSet(false, true)) {
                        val cleanup = ResourceRetirement()
                        cleanup.attempt { readSelector.close() }
                        cleanup.attempt { writeSelector.close() }
                        cleanup.attempt { channel.close() }
                        cleanup.finish()
                    }
                    true
                } ?: false
            }
        if (completed != true) {
            throw TimeoutException("Portal dev channel I/O did not release before broker close deadline")
        }
    }

    private fun writeFrame(
        frame: PortalFrame,
        deadline: Deadline,
    ) {
        val header = ByteBuffer.wrap(frame.headerBytes())
        val payload = ByteBuffer.wrap(frame.payload.unsafeBytes())
        writeFully(header, deadline)
        writeFully(payload, deadline)
    }

    private fun writeFully(
        buffer: ByteBuffer,
        deadline: Deadline,
    ) {
        while (buffer.hasRemaining()) {
            if (closed.get()) throw IOException("portal channel is closed")
            val written = channel.write(buffer)
            if (written < 0) throw IOException("portal Unix socket write failed")
            if (written == 0) {
                awaitWritable(deadline)
            }
        }
    }

    private fun awaitWritable(deadline: Deadline) {
        val remainingMs = deadline.remainingMillis()
        if (remainingMs <= 0) throw PortalIncompleteFrameException()
        writeSelector.selectedKeys().clear()
        val _ = writeSelector.select(minOf(remainingMs.toLong(), SELECT_SLICE_MS))
        writeSelector.selectedKeys().clear()
    }

    private fun readFully(
        size: Int,
        allowCleanEof: Boolean,
        deadline: Deadline,
    ): ByteArray {
        val bytes = ByteArray(size)
        if (size == 0) return bytes
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) {
            if (closed.get()) throw IOException("portal channel is closed")
            val read = channel.read(buffer)
            if (read == -1) {
                throwReadEof(allowCleanEof, buffer.position(), size)
            }
            if (read == 0) {
                awaitReadable(allowCleanEof, buffer.position(), deadline)
            }
        }
        return bytes
    }

    private fun throwReadEof(
        allowCleanEof: Boolean,
        position: Int,
        size: Int,
    ): Nothing {
        if (allowCleanEof && position == 0) {
            throw PortalPeerClosedException()
        }
        throw EOFException("portal frame truncated after $position of $size bytes")
    }

    private fun awaitReadable(
        allowCleanEof: Boolean,
        position: Int,
        deadline: Deadline,
    ) {
        val remainingMs = deadline.remainingMillis()
        if (remainingMs <= 0) {
            if (allowCleanEof && position == 0) {
                throw PortalReadTimeoutException()
            }
            throw PortalIncompleteFrameException()
        }
        readSelector.selectedKeys().clear()
        val _ = readSelector.select(minOf(remainingMs.toLong(), SELECT_SLICE_MS))
        readSelector.selectedKeys().clear()
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Signal shutdown before releasing lock so retire() runs unlocked in canonical lock order without ABBA deadlock.
    @Suppress("TooGenericExceptionCaught")
    private fun <T> terminalOnFailure(
        lock: ReentrantLock,
        deadline: Deadline,
        action: () -> T,
    ): T {
        check(!closed.get()) { "portal channel is closed" }
        PortalAdmission.acquire(lock, deadline, closed::get)
        var idleTimeout = false
        return ResourceRetirement.runWithFailureRollback(
            action = {
                try {
                    check(!closed.get()) { "portal channel is closed" }
                    action()
                } catch (idle: PortalReadTimeoutException) {
                    idleTimeout = true
                    throw idle
                } catch (failure: Throwable) {
                    abortForProtocolFailure()
                    throw failure
                } finally {
                    lock.unlock()
                }
            },
            rollback = { if (!idleTimeout) attempt { retire() } },
        )
    }

    /** Owning Unix-domain server socket wrapper that deletes [socketPath] on close. */
    @MazewallInternal
    public class Server internal constructor(
        private val serverChannel: ServerSocketChannel,
        private val acceptSelector: Selector,
        public val socketPath: Path,
    ) : AutoCloseable {
        private val closed = AtomicBoolean(false)
        private val acceptLock = ReentrantLock()

        // SUPPRESSION-RATIONALE: [ownership-transfer] Accepted socket is closed on rollback or transferred to the returned JdkUnixDomainPortalChannel.
        @Suppress("MissingUseCall")
        public fun accept(): JdkUnixDomainPortalChannel =
            accept(
                deadline = Deadline.afterMillis(PortalChannel.DEFAULT_TIMEOUT_MS),
                isAlive = { true },
                active = { true },
                sendPayloadLimit = PortalFrame.MAX_PAYLOAD,
                receivePayloadLimit = PortalFrame.MAX_PAYLOAD,
            )

        // SUPPRESSION-RATIONALE: [ownership-transfer] Accepted socket is closed on rollback or transferred to the returned JdkUnixDomainPortalChannel.
        @Suppress("MissingUseCall")
        internal fun accept(
            deadline: Deadline,
            isAlive: () -> Boolean,
            active: () -> Boolean,
            sendPayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
            receivePayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
        ): JdkUnixDomainPortalChannel {
            check(!closed.get()) { "portal server socket is closed" }
            PortalAdmission.acquire(acceptLock, deadline, closed::get)
            try {
                while (true) {
                    check(!closed.get()) { "portal server socket is closed" }
                    check(active()) { "portal worker acquisition cancelled" }
                    val accepted = serverChannel.accept()
                    if (accepted != null) {
                        return ResourceRetirement.runWithRollback(
                            action = {
                                JdkUnixDomainPortalChannel(
                                    channel = accepted,
                                    sendPayloadLimit = sendPayloadLimit,
                                    receivePayloadLimit = receivePayloadLimit,
                                    capabilityLimit = 0,
                                )
                            },
                            rollback = { accepted.close() },
                        )
                    }
                    check(isAlive()) { "portal worker exited before connecting to $socketPath" }
                    val remainingMs = deadline.remainingMillis()
                    if (remainingMs <= 0) {
                        throw PortalReadTimeoutException()
                    }
                    acceptSelector.selectedKeys().clear()
                    val _ = acceptSelector.select(minOf(remainingMs.toLong(), SELECT_SLICE_MS))
                    acceptSelector.selectedKeys().clear()
                }
            } finally {
                acceptLock.unlock()
            }
        }

        public override fun close() {
            if (closed.compareAndSet(false, true)) {
                val _ = acceptSelector.wakeup()
                val _ =
                    acceptLock.withRetirementDeadline(null) {
                        val cleanup = ResourceRetirement()
                        cleanup.attempt { acceptSelector.close() }
                        cleanup.attempt { serverChannel.close() }
                        cleanup.attempt {
                            val _ = Files.deleteIfExists(socketPath)
                        }
                        cleanup.finish()
                    }
            }
        }
    }

    @MazewallInternal
    public companion object {
        private const val SELECT_SLICE_MS: Long = 50L
        private val REPLY_OR_CALLBACK_YIELD_KINDS =
            setOf(PortalKind.Response, PortalKind.Error, PortalKind.CallbackYield)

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
            var selector: Selector? = null
            return ResourceRetirement.runWithRollback(
                action = {
                    val _ = serverChannel.bind(UnixDomainSocketAddress.of(socketPath))
                    val _ = serverChannel.configureBlocking(false)
                    val opened = Selector.open()
                    selector = opened
                    val _ = serverChannel.register(opened, SelectionKey.OP_ACCEPT)
                    Server(serverChannel, opened, socketPath)
                },
                rollback = {
                    val cleanup = ResourceRetirement()
                    cleanup.attempt { selector?.close() }
                    cleanup.attempt { serverChannel.close() }
                    cleanup.attempt {
                        val _ = Files.deleteIfExists(socketPath)
                    }
                    cleanup.finish()
                },
            )
        }
    }
}
