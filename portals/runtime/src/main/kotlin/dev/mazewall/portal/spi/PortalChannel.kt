package dev.mazewall.portal.spi
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.NativeCloseFailure
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.OpenFlags
import dev.mazewall.platform.socket.RealSocketManager
import dev.mazewall.platform.socket.SocketManager
import dev.mazewall.portal.Capability
import dev.mazewall.portal.PortalBlob
import dev.mazewall.portal.PortalDescriptorIdentity
import dev.mazewall.portal.PortalMalformedPayloadException
import java.nio.file.Path
import java.util.concurrent.locks.ReentrantLock

/** Thrown when a portal read deadline expires. Distinct from fatal socket errors so idle
 *  workers can keep polling (issue: pooled-worker 30s self-exit). */
@MazewallInternal
public class PortalReadTimeoutException : java.io.IOException("portal read timed out")

@MazewallInternal
public class PortalIncompleteFrameException : java.io.IOException("portal frame incomplete at deadline")

/** Clean peer shutdown before receiving the first byte of a new frame. */
@MazewallInternal
public class PortalPeerClosedException : java.io.EOFException("portal peer closed between frames")

/**
 * Owns the supplied socket and descriptors received but not yet delivered to a caller.
 * Successful receive transfers capabilities to its caller; sending borrows capabilities only.
 * Close rejects new I/O, retires all retained owners, and permits retry after pre-native failure.
 */
@MazewallInternal
public class PortalChannel(
    private val socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    private val sockets: SocketManager = RealSocketManager,
    sendPayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
    receivePayloadLimit: Int = PortalFrame.MAX_PAYLOAD,
    capabilityLimit: Int = PortalFrame.MAX_FDS,
    private val useEpollWait: Boolean = true,
) : Retireable {
    public constructor(
        socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        sockets: SocketManager,
        sendPayloadLimit: Int,
        receivePayloadLimit: Int,
        capabilityLimit: Int,
    ) : this(socket, sockets, sendPayloadLimit, receivePayloadLimit, capabilityLimit, useEpollWait = true)

    @MazewallInternal
    public companion object {
        public const val DEFAULT_TIMEOUT_MS: Long = 30_000L
        public const val MAX_CONTROL_BYTES: Int = 640
        private const val CONTROL_CLOSE_POLL_MS = 1_000L
    }

    private enum class ReceiveMode {
        GENERAL,
        CONTROL,
        REPLY,
        REPLY_OR_CALLBACK,
        ;

        val bufferReadAhead: Boolean
            get() =
                when (this) {
                    GENERAL, CONTROL -> false
                    REPLY, REPLY_OR_CALLBACK -> true
                }

        fun validateKind(kind: PortalKind) {
            when (this) {
                GENERAL, CONTROL -> Unit
                REPLY ->
                    if (kind != PortalKind.Response && kind != PortalKind.Error) {
                        throw PortalMalformedPayloadException("expected a Portal worker reply")
                    }
                REPLY_OR_CALLBACK ->
                    if (kind != PortalKind.Response && kind != PortalKind.Error && kind != PortalKind.CallbackYield) {
                        throw PortalMalformedPayloadException("unexpected Portal frame kind $kind during callback exchange")
                    }
            }
        }
    }

    private data class TransportBounds(
        val sendPayloadLimit: Int,
        val receivePayloadLimit: Int,
        val capabilityLimit: Int,
    ) {
        init {
            require(sendPayloadLimit in 1..PortalFrame.MAX_PAYLOAD && receivePayloadLimit in 1..PortalFrame.MAX_PAYLOAD)
            require(capabilityLimit in 0..PortalFrame.MAX_FDS)
        }
    }

    @Volatile
    private var bounds =
        ResourceRetirement.runWithFailureRollback(
            action = { TransportBounds(sendPayloadLimit, receivePayloadLimit, capabilityLimit) },
            rollback = { attempt { sockets.close(socket) } },
        )

    @MazewallInternal
    public fun currentSendPayloadLimit(): Int = bounds.sendPayloadLimit

    private val closed = java.util.concurrent.atomic
        .AtomicBoolean()

    // Canonical lock order: sendLock -> receiveLock -> socketPollLock.
    private val sendLock = ReentrantLock()
    private val receiveLock = ReentrantLock()
    private val socketPollLock = Any()
    private var socketRetired = false
    private val bufferedReader = BufferedReaderState()
    private val received = ArrayList<Capability.ReadFd>(PortalFrame.MAX_FDS)
    private val io: PortalIo =
        ResourceRetirement.runWithFailureRollback(
            action = {
                PortalIo(socket, closing = { closed.get() }, useEpollWait = useEpollWait)
            },
            rollback = {
                attempt { sockets.close(socket) }
            },
        )

    @MazewallInternal
    public fun configureTransportBounds(
        sendPayloadLimit: Int,
        receivePayloadLimit: Int,
        capabilityLimit: Int,
    ) {
        val nextBounds = TransportBounds(sendPayloadLimit, receivePayloadLimit, capabilityLimit)
        val deadline = Deadline.afterMillis(DEFAULT_TIMEOUT_MS)
        PortalAdmission.acquire(sendLock, deadline, closed::get)
        try {
            PortalAdmission.acquire(receiveLock, deadline, closed::get)
            try {
                check(!closed.get()) { "portal channel is closed" }
                bounds = nextBounds
            } finally {
                receiveLock.unlock()
            }
        } finally {
            sendLock.unlock()
        }
    }

    @MazewallInternal
    public fun checkStartupDescriptors(launch: PortalLaunchContract) {
        if (launch.requiresStrictDescriptors) PortalStartupDescriptors.check(socket)
    }

    /**
     * Sends a frame without `SCM_RIGHTS`. Worker replies use this path.
     * Capability grants go through [sendCapabilities] (broker → worker only).
     */
    public fun send(
        frame: PortalFrame,
        deadline: Deadline = Deadline.afterMillis(DEFAULT_TIMEOUT_MS),
    ) {
        require(frame.fdCount == 0) {
            "portal frames with file descriptors must use sendCapabilities (broker → worker only)"
        }
        require(frame.payload.size <= bounds.sendPayloadLimit) { "Portal frame exceeds configured send payload bound" }
        terminalOnFailure(sendLock, deadline) {
            writeFrame(frame, deadline)
        }
    }

    @OptIn(MazewallExperimental::class)
    internal fun sendCapabilities(
        frame: PortalFrame,
        capabilities: List<Capability.ReadFd>,
        deadline: Deadline,
    ) {
        sendFrameWithAuxiliary(frame, capabilities, emptyList(), deadline)
    }

    @OptIn(MazewallExperimental::class)
    internal fun sendFrameWithAuxiliary(
        frame: PortalFrame,
        capabilities: List<Capability.ReadFd>,
        auxiliaryBlobs: List<PortalBlob>,
        deadline: Deadline,
        auxiliaryFds: List<FileDescriptor<*, FdState.Open, FdOwnership>> = emptyList(),
    ) {
        require(capabilities.size + auxiliaryBlobs.size + auxiliaryFds.size == frame.fdCount)
        val currentBounds = bounds
        require(frame.payload.size <= currentBounds.sendPayloadLimit && frame.fdCount <= currentBounds.capabilityLimit) { "Portal frame exceeds configured send bounds" }
        terminalOnFailure(sendLock, deadline) {
            if (capabilities.isEmpty() && auxiliaryBlobs.isEmpty() && auxiliaryFds.isEmpty()) {
                writeFrame(frame, deadline)
            } else {
                val targets =
                    buildList(capabilities.size + auxiliaryBlobs.size) {
                        capabilities.forEach { add(DescriptorTarget.Cap(it)) }
                        auxiliaryBlobs.forEach { add(DescriptorTarget.Blob(it)) }
                    }
                val orderedUnique = targets.distinctBy { it.lockOrder }.sortedBy { it.lockOrder }
                val borrowed = HashMap<Long, FileDescriptor<*, FdState.Open, FdOwnership>>(orderedUnique.size)
                borrowAllTargets(orderedUnique, 0, deadline, borrowed) {
                    val fds = targets.map { borrowed.getValue(it.lockOrder) } + auxiliaryFds
                    io.sendFrameWithDescriptors(frame.headerBytes(), frame.payload.unsafeBytes(), fds, deadline)
                }
            }
        }
    }

    @OptIn(MazewallExperimental::class)
    private sealed interface DescriptorTarget {
        val lockOrder: Long

        data class Cap(
            val capability: Capability.ReadFd,
        ) : DescriptorTarget {
            override val lockOrder: Long get() = capability.lockOrder
        }

        data class Blob(
            val blob: PortalBlob,
        ) : DescriptorTarget {
            override val lockOrder: Long get() = blob.lockOrder
        }
    }

    @OptIn(MazewallExperimental::class)
    private fun borrowAllTargets(
        orderedTargets: List<DescriptorTarget>,
        index: Int,
        deadline: Deadline,
        borrowed: MutableMap<Long, FileDescriptor<*, FdState.Open, FdOwnership>>,
        block: () -> Unit,
    ) {
        if (index == orderedTargets.size) {
            block()
            return
        }
        val target = orderedTargets[index]
        val next: (FileDescriptor<*, FdState.Open, FdOwnership>) -> Unit = { fd ->
            borrowed[target.lockOrder] = fd
            borrowAllTargets(orderedTargets, index + 1, deadline, borrowed, block)
        }
        when (target) {
            is DescriptorTarget.Cap -> target.capability.borrowUntil(deadline, closed::get, next)
            is DescriptorTarget.Blob -> target.blob.borrowUntil(deadline, closed::get, next)
        }
    }

    public fun receive(timeoutMs: Long = DEFAULT_TIMEOUT_MS): Pair<PortalFrame, List<Capability.ReadFd>> = receive(Deadline.afterMillis(timeoutMs))

    public fun receive(deadline: Deadline): Pair<PortalFrame, List<Capability.ReadFd>> {
        val currentBounds = bounds
        return receiveBounded(deadline, currentBounds.receivePayloadLimit, currentBounds.capabilityLimit, ReceiveMode.GENERAL)
    }

    internal fun receiveReply(
        deadline: Deadline,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): PortalFrame =
        receiveBounded(
            deadline = deadline,
            payloadLimit = bounds.receivePayloadLimit,
            fdLimit = 0,
            mode = ReceiveMode.REPLY,
            onHeader = onHeader,
        ).first

    internal fun receiveReplyOrCallbackYield(
        deadline: Deadline,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): PortalFrame =
        receiveBounded(
            deadline = deadline,
            payloadLimit = bounds.receivePayloadLimit,
            fdLimit = 0,
            mode = ReceiveMode.REPLY_OR_CALLBACK,
            onHeader = onHeader,
        ).first

    internal fun isClosedForIo(): Boolean = closed.get()

    /** Lock-free wake of active epoll waits after a protocol violation on an auxiliary descriptor. */
    internal fun abortForProtocolFailure() {
        closed.set(true)
        io.cancelWait()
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
                frame.payload.size <= MAX_CONTROL_BYTES,
        ) {
            "invalid startup control frame"
        }
        terminalOnFailure(sendLock, deadline) { writeFrame(frame, deadline) }
    }

    @MazewallInternal
    public fun receiveControl(deadline: Deadline): PortalFrame = receiveBounded(deadline, MAX_CONTROL_BYTES, 0, ReceiveMode.CONTROL).first

    internal fun sendDescriptor(
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        deadline: Deadline,
    ) {
        terminalOnFailure(sendLock, deadline) {
            io.sendDescriptor(fd, deadline)
        }
    }

    internal fun <R : FileDescriptorRole> receiveDescriptor(
        role: R,
        deadline: Deadline,
    ): FileDescriptor<R, FdState.Open, FdOwnership.Owned> =
        terminalOnFailure(receiveLock, deadline) {
            check(bufferedReader.available == 0) {
                "portal channel has ${bufferedReader.available} unread buffered bytes before standalone descriptor receive"
            }
            io.receiveDescriptor(role, deadline)
        }

    /** The isolated launcher control channel is a lifetime token; any post-handoff byte is invalid. */
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Release receiveLock before retire() to preserve canonical lock order without ABBA deadlock.
    internal fun awaitPeerClose(
        pollMillis: Long = CONTROL_CLOSE_POLL_MS,
        active: () -> Boolean = { true },
    ) {
        require(pollMillis > 0) { "control close poll must be positive" }
        PortalAdmission.acquire(receiveLock, Deadline.afterMillis(DEFAULT_TIMEOUT_MS), closed::get)
        ResourceRetirement.runWithFailureRollback(
            action = {
                try {
                    if (bufferedReader.available > 0) {
                        error("isolated launcher control channel received unexpected data")
                    }
                    while (!closed.get()) {
                        check(active()) { "isolated launcher service is stopping" }
                        try {
                            val _ = io.read(1, Deadline.afterMillis(pollMillis), idleAllowed = true)
                            error("isolated launcher control channel received unexpected data")
                        } catch (_: PortalReadTimeoutException) {
                            // A healthy broker holds the channel open without traffic.
                        } catch (_: PortalPeerClosedException) {
                            return@runWithFailureRollback
                        }
                    }
                } catch (failure: Throwable) {
                    closed.set(true)
                    io.cancelWait()
                    throw failure
                } finally {
                    receiveLock.unlock()
                }
            },
            rollback = { attempt { retire() } },
        )
    }

    /**
     * Reads one framed message within [payloadLimit] and [fdLimit].
     *
     * Buffered read-ahead ([ReceiveMode.bufferReadAhead]) is strictly reserved for `fdLimit == 0`
     * broker reply paths where the peer can never pipeline `SCM_RIGHTS` messages (`Syscall.SENDMSG`
     * is denied on workers). On Linux `AF_UNIX` `SOCK_STREAM` (`unix_stream_read_generic`), a large
     * `read(2)` does not stop before a queued `SCM_RIGHTS` skb and silently closes its attached
     * descriptors when `msg_control == NULL`; therefore [ReceiveMode.GENERAL] (which may precede
     * `receiveDescriptor(...)` or carry capabilities) and [ReceiveMode.CONTROL] always read exact
     * frame boundaries without read-ahead, while still safely draining any previously buffered
     * 0-FD bytes if a caller transitions from `receiveReply` to `receive`.
     */
    private fun receiveBounded(
        deadline: Deadline,
        payloadLimit: Int,
        fdLimit: Int,
        mode: ReceiveMode,
        onHeader: (PortalFrame.ParsedHeader) -> Unit = {},
    ): Pair<PortalFrame, List<Capability.ReadFd>> =
        terminalOnFailure(receiveLock, deadline) {
            val bufferReadAhead = mode.bufferReadAhead
            require(!bufferReadAhead || fdLimit == 0) {
                "buffered read-ahead is forbidden when fdLimit > 0"
            }
            val headerBytes = readFrameHeader(bufferReadAhead, fdLimit, deadline)
            val header = parseAndValidateHeader(headerBytes, payloadLimit, fdLimit, mode)
            onHeader(header)
            val payload =
                if (bufferReadAhead) {
                    io.readBuffered(bufferedReader, header.payloadLen, deadline, idleAllowed = false)
                } else {
                    io.readDrainingBufferedUnbuffered(bufferedReader, header.payloadLen, deadline, idleAllowed = false)
                }
            val delivery = PortalFrame(header.kind, header.requestId, header.method, PortalPayload.wrapOwned(payload), header.fdCount) to received.toList()
            received.clear() // Transfer ownership only after every allocation for delivery succeeded.
            delivery
        }

    private fun parseAndValidateHeader(
        headerBytes: ByteArray,
        payloadLimit: Int,
        fdLimit: Int,
        mode: ReceiveMode,
    ): PortalFrame.ParsedHeader {
        val isReplyMode = mode == ReceiveMode.REPLY || mode == ReceiveMode.REPLY_OR_CALLBACK
        val header =
            try {
                PortalFrame.parseHeader(headerBytes)
            } catch (invalid: IllegalArgumentException) {
                failHeader(isReplyMode, invalid.message ?: "invalid portal reply header", invalid)
            }
        mode.validateKind(header.kind)
        val violation =
            when {
                header.payloadLen > payloadLimit || header.fdCount > fdLimit -> "Portal response exceeds configured transport bounds"
                received.size != header.fdCount ->
                    "portal header declared ${header.fdCount} descriptors but received ${received.size} attached to frame start"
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

    private fun readFrameHeader(
        bufferReadAhead: Boolean,
        fdLimit: Int,
        deadline: Deadline,
    ): ByteArray =
        when {
            bufferReadAhead -> io.readBuffered(bufferedReader, PortalFrame.HEADER_SIZE, deadline, idleAllowed = true)
            bufferedReader.available > 0 -> io.readBufferedTransitionHeader(bufferedReader, PortalFrame.HEADER_SIZE, deadline)
            fdLimit == 0 -> io.read(PortalFrame.HEADER_SIZE, deadline, idleAllowed = true)
            else ->
                io.readHeaderWithDescriptors(
                    size = PortalFrame.HEADER_SIZE,
                    maxFds = fdLimit,
                    deadline = deadline,
                    idleAllowed = true,
                    onAdoptDescriptors = ::adoptReceivedDescriptors,
                )
        }

    private fun adoptReceivedDescriptors(rawFds: List<Int>) {
        var index = 0
        ResourceRetirement.runWithFailureRollback(
            action = {
                while (index < rawFds.size) {
                    val fd = FileDescriptor.acquired(rawFds[index], FileDescriptorRole.Granted)
                    index++
                    val capability =
                        ResourceRetirement.runWithFailureRollback(
                            action = { Capability.readFd(fd) },
                            rollback = { attempt { sockets.close(fd) } },
                        )
                    val _ =
                        ResourceRetirement.runWithFailureRollback(
                            action = { received.add(capability) },
                            rollback = { attempt { capability.close() } },
                        )
                }
            },
            rollback = {
                val remaining = rawFds.subList(index, rawFds.size)
                if (remaining.isNotEmpty()) {
                    attempt { io.closeRejectedDescriptors(remaining) }
                }
            },
        )
    }

    @MazewallInternal
    public fun pollPeerDisconnected(): Boolean =
        synchronized(socketPollLock) {
            if (closed.get() || socketRetired) false else io.pollPeerDisconnected()
        }

    /**
     * Stops the shared epoll poller daemon immediately before `Runtime.halt` so HotSpot's
     * `VM_Exit::wait_for_threads_in_native_to_block` does not stall ~300ms on `epoll_wait`.
     */
    @MazewallInternal
    public fun stopPollerForHalt() {
        io.stopPollerForHalt()
    }

    public override fun retire(): Unit = retire(null)

    internal fun retire(deadline: Deadline?) {
        // Signal and wake any pending epoll waits before acquiring the I/O gates.
        closed.set(true)
        io.cancelWait()
        val completed =
            sendLock.withRetirementDeadline(deadline) {
                receiveLock.withRetirementDeadline(deadline) {
                    val cleanup = ResourceRetirement()
                    cleanup.attempt {
                        try {
                            Capability.closeAll(received)
                        } finally {
                            received.removeAll { it.isRetired }
                        }
                    }
                    if (!socketRetired) {
                        cleanup.attempt { retireSocket() }
                    }
                    cleanup.finish()
                    true
                } ?: false
            }
        if (completed != true) {
            throw java.util.concurrent.TimeoutException("Portal channel I/O did not release before broker close deadline")
        }
    }

    private fun retireSocket() {
        synchronized(socketPollLock) {
            val cleanup = ResourceRetirement()
            cleanup.attempt { io.unregister() }
            cleanup.attempt {
                try {
                    sockets.close(socket)
                    socketRetired = true
                } catch (nativeFailure: NativeCloseFailure) {
                    socketRetired = true // A completed native close must never retry a possibly reused integer.
                    throw nativeFailure
                }
            }
            if (socketRetired) {
                bufferedReader.reset()
                cleanup.attempt { io.closeSharedBuffers() }
            }
            cleanup.finish()
        }
    }

    private fun writeFrame(
        frame: PortalFrame,
        deadline: Deadline,
    ) {
        io.writeFrame(frame.headerBytes(), frame.payload.unsafeBytes(), deadline)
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
                    closed.set(true)
                    io.cancelWait()
                    throw failure
                } finally {
                    lock.unlock()
                }
            },
            rollback = { if (!idleTimeout) attempt { retire() } },
        )
    }
}

@MazewallInternal
public fun openGrantedRead(
    rootDir: Path,
    relative: String,
): Capability.ReadFd = openGrantedRead(rootDir, relative, null)

private const val OPEN_GRANT_RESOLVE_FLAGS: Long =
    NativeConstants.RESOLVE_BENEATH or
        NativeConstants.RESOLVE_NO_SYMLINKS or
        NativeConstants.RESOLVE_NO_MAGICLINKS or
        NativeConstants.RESOLVE_NO_XDEV

internal fun openGrantedRead(
    rootDir: Path,
    relative: String,
    provenance: PortalGrantProvenance?,
    engine: NativeEngine = LinuxNative,
    expectedRootIdentity: PortalDescriptorIdentity? = null,
): Capability.ReadFd {
    require(relative.isNotEmpty()) { "relative path required" }
    require(!relative.startsWith("/")) { "absolute paths are not granted; pass a path relative to root" }
    require('\u0000' !in relative) { "NUL in path" }

    NativeArena.ofConfined().use { arena ->
        val rootFlags =
            OpenFlags(
                NativeConstants.O_RDONLY or
                    NativeConstants.O_DIRECTORY or
                    NativeConstants.O_CLOEXEC or
                    NativeConstants.O_NOFOLLOW,
            )
        val rootFd =
            engine.fileSystem
                .open(arena.allocateFrom(rootDir.toAbsolutePath().toString()), rootFlags)
                .getFdOrThrow("open grant root")
        var rootClosed = false
        try {
            if (expectedRootIdentity != null) {
                val statBuf = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                engine.fileSystem.fstat(rootFd, statBuf).getOrThrow("fstat grant root")
                val actualIdentity =
                    PortalDescriptorIdentity(
                        device = statBuf.readLong(Layouts.STAT_DEV_OFFSET),
                        inode = statBuf.readLong(Layouts.STAT_INO_OFFSET),
                    )
                check(actualIdentity == expectedRootIdentity) {
                    "portal grant root identity changed: $rootDir"
                }
            }
            val how = arena.allocate(Layouts.OPEN_HOW_SIZE)
            how.writeLong(
                Layouts.OPEN_HOW_FLAGS_OFFSET,
                (NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC).toLong() or NativeConstants.O_NONBLOCK,
            )
            how.writeLong(Layouts.OPEN_HOW_MODE_OFFSET, 0L)
            how.writeLong(Layouts.OPEN_HOW_RESOLVE_OFFSET, OPEN_GRANT_RESOLVE_FLAGS)
            when (
                val opened =
                    engine.fileSystem.openat2(
                        rootFd,
                        arena.allocateFrom(relative),
                        how,
                        Layouts.OPEN_HOW_SIZE,
                    )
            ) {
                is LinuxNative.SyscallResult.Error -> {
                    check(opened.errno != NativeConstants.ENOSYS) {
                        "openat2 is required for granted FDs (fail closed)"
                    }
                    opened.throwErrno("openat2 $relative")
                }

                is LinuxNative.SyscallResult.Success -> {
                    val granted = opened.getFdOrThrow("open grant", FileDescriptorRole.Granted)
                    val readFd = with(engine) { Capability.ReadFd(granted, provenance, engine).requireRegularFile(relative) }
                    rootClosed = true
                    return ResourceRetirement.runWithFailureRollback(
                        action = {
                            rootFd.close(engine.fileSystem)
                            readFd
                        },
                        rollback = {
                            attempt { readFd.close() }
                        },
                    )
                }
            }
        } finally {
            if (!rootClosed) {
                rootFd.close(engine.fileSystem)
            }
        }
    }
}

/**
 * `openat2` pins the resolved object before this check. Calling `fstat(2)` on the owned
 * descriptor validates that exact inode without re-resolving any path or touching `/proc/self/fd`.
 */
context(engine: NativeEngine)
private fun Capability.ReadFd.requireRegularFile(relative: String): Capability.ReadFd =
    ResourceRetirement.runWithRollback(
        action = {
            val isRegular =
                borrow { fd ->
                    NativeArena.ofConfined().use { arena ->
                        val statBuf = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                        engine.fileSystem.fstat(fd, statBuf).getOrThrow("fstat $relative")
                        val fileType = statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT
                        (fileType == NativeConstants.S_IFREG).also { regular ->
                            if (regular) {
                                val currentFlags = engine.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL) $relative")
                                engine.raw
                                    .fcntl(fd, NativeConstants.F_SETFL, currentFlags and NativeConstants.O_NONBLOCK.inv())
                                    .getOrThrow("fcntl(F_SETFL) $relative")
                            }
                        }
                    }
                }
            require(isRegular) { "granted path is not a regular file: $relative" }
            this
        },
        rollback = { close() },
    )
