package dev.mazewall.portal.spi

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.networking.SupervisorSocketUtils
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.Retireable
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference

internal const val PORTAL_IO_STAGING_BYTES: Int = 64 * 1024
internal const val PORTAL_IO_MAX_WRITE_IOV: Int = 2

/**
 * Channel-scoped shared native buffers owned by [PortalIo] and retired strictly inside
 * [PortalChannel.retire] after `socketRetired = true` under canonical lock order
 * (`sendLock -> receiveLock -> socketPollLock`).
 *
 * Lock ownership:
 * - [writeHeader], [writeIov], [writePayload], [writePollFd]: `PortalChannel.sendLock`
 * - [readBuffer], [readPollFd]: `PortalChannel.receiveLock`
 * - [disconnectPollFd]: `PortalChannel.socketPollLock`
 */
internal class PortalIoSharedBuffers(
    private val arena: NativeArena,
    val writeHeader: ManagedSegment,
    val writeIov: ManagedSegment,
    val writePayload: ManagedSegment,
    val readBuffer: ManagedSegment,
    val writePollFd: ManagedSegment,
    val readPollFd: ManagedSegment,
    val disconnectPollFd: ManagedSegment,
) : Retireable {
    override fun retire() {
        arena.close()
    }
}

/**
 * Lazily allocates one [NativeArena.ofShared] per [PortalIo] without blocking or monitor nesting,
 * closing it deterministically when [PortalChannel.retire] completes socket retirement.
 */
internal class PortalIoBufferOwner : Retireable {
    private sealed interface State {
        data object Unallocated : State

        data class Allocated(
            val buffers: PortalIoSharedBuffers,
        ) : State

        data object Closed : State
    }

    private val state = AtomicReference<State>(State.Unallocated)

    fun acquire(): PortalIoSharedBuffers {
        while (true) {
            when (val current = state.get()) {
                is State.Allocated -> return current.buffers
                State.Closed -> throw IOException("portal channel is closed")
                State.Unallocated -> {
                    val created = allocate()
                    if (state.compareAndSet(State.Unallocated, State.Allocated(created))) {
                        return created
                    }
                    created.retire()
                }
            }
        }
    }

    override fun retire() {
        when (val previous = state.getAndSet(State.Closed)) {
            is State.Allocated -> previous.buffers.retire()
            State.Unallocated, State.Closed -> Unit
        }
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Shared arena ownership transfers into PortalIoBufferOwner and closes deterministically in close().
    @Suppress("MissingUseCall")
    private fun allocate(): PortalIoSharedBuffers {
        val arena = NativeArena.ofShared()
        return ResourceRetirement.runWithFailureRollback(
            action = {
                PortalIoSharedBuffers(
                    arena = arena,
                    writeHeader = arena.allocate(PortalFrame.HEADER_SIZE.toLong()),
                    writeIov = arena.allocate(SupervisorSocketUtils.IOVEC_BYTE_SIZE * PORTAL_IO_MAX_WRITE_IOV),
                    writePayload = arena.allocate(PORTAL_IO_STAGING_BYTES.toLong()),
                    readBuffer = arena.allocate(PORTAL_IO_STAGING_BYTES.toLong()),
                    writePollFd = arena.allocate(Layouts.POLLFD),
                    readPollFd = arena.allocate(Layouts.POLLFD),
                    disconnectPollFd = arena.allocate(Layouts.POLLFD),
                )
            },
            rollback = { attempt { arena.close() } },
        )
    }
}

/**
 * Tracks unread bytes inside [PortalIoSharedBuffers.readBuffer] for `fdLimit == 0` reads
 * (strictly owned by `PortalChannel.receiveLock`).
 */
internal class BufferedReaderState {
    private var position: Int = 0
    private var limit: Int = 0

    val available: Int get() = limit - position

    fun drainInto(
        segment: ManagedSegment,
        dest: ByteArray,
        destOffset: Int,
        maxBytes: Int,
    ): Int {
        val count = minOf(available, maxBytes)
        if (count <= 0) return 0
        ManagedSegment.copy(segment, position.toLong(), dest, destOffset, count)
        position += count
        if (position == limit) reset()
        return count
    }

    fun retainUnread(
        start: Int,
        end: Int,
    ) {
        if (start < end) {
            position = start
            limit = end
        } else {
            reset()
        }
    }

    fun reset() {
        position = 0
        limit = 0
    }
}
