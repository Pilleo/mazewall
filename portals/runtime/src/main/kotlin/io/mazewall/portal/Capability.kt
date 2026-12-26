package io.mazewall.portal

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readByte
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.memory.readLong
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.NativeMapping
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.mapMemory
import io.mazewall.platform.fd.*
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.MmapFlags
import io.mazewall.platform.lifecycle.MmapProt
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.portal.spi.CleanupCollector
import io.mazewall.portal.spi.CleanupFailure
import io.mazewall.portal.spi.CleanupOutcome
import io.mazewall.portal.spi.PortalAdmission
import io.mazewall.portal.spi.PortalGrantProvenance
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ReadOnlyBufferException
import java.nio.channels.ClosedChannelException
import java.nio.channels.NonWritableChannelException
import java.nio.channels.SeekableByteChannel
import java.util.Objects
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Broker-granted resources. These are not live host Java objects; they become
 * `SCM_RIGHTS` descriptors on the wire.
 */
public class Capability private constructor() {
    /**
     * Sole owner of a granted descriptor, shared by every in-process wrapper alias.
     * Borrow keeps the descriptor alive through an operation. Close waits for borrows, rejects
     * later borrows, and is idempotent after native retirement; failed pre-native close is retryable.
     * A descriptor borrowed by a callback must never escape that callback.
     */
    public class ReadFd internal constructor(
        private val fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>,
        internal val provenance: PortalGrantProvenance?,
        private val engine: NativeEngine = LinuxNative,
    ) : AutoCloseable {
        internal constructor(fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>) : this(fd, null)

        private val lock = ReentrantLock()
        private var closed = false
        private var retired = false
        private var readOnlyMapping: NativeMapping? = null
        internal val isRetired: Boolean get() = lock.withLock { retired && readOnlyMapping == null }
        internal val lockOrder: Long get() = fd.generation

        /** The descriptor must not escape this borrow. Close waits until the action returns. */
        @MazewallInternal
        public fun <T> borrow(action: (FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>) -> T): T =
            lock.withLock {
            check(!closed) { "capability is closed" }
            action(fd)
        }

        internal fun <T> borrowUntil(
            deadline: Deadline,
            cancelled: () -> Boolean,
            action: (FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>) -> T,
        ): T {
            PortalAdmission.acquire(lock, deadline, cancelled)
            try {
                check(!closed) { "capability is closed" }
                return action(fd)
            } finally {
                lock.unlock()
            }
        }

        internal fun duplicateUntil(
            deadline: Deadline,
            cancelled: () -> Boolean,
        ): ReadFd =
            borrowUntil(deadline, cancelled) { source ->
                val duplicate =
                    (if (isLinuxHost) reopenIndependentIfRegular(source) else null)
                        ?: engine.raw.fcntl(source, NativeConstants.F_DUPFD_CLOEXEC, 0).getFdOrThrow("duplicate portal grant", FileDescriptorRole.Granted)
                ReadFd(duplicate, provenance, engine)
            }

        private fun reopenIndependentIfRegular(
            source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
        ): FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>? =
            NativeArena.ofConfined().use { arena ->
                val sourceStat = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                engine.fileSystem.fstat(source, sourceStat).getOrThrow("fstat portal grant")
                val fileType = sourceStat.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT
                if (fileType != NativeConstants.S_IFREG) {
                    return@use null
                }
                val expectedDev = sourceStat.readLong(Layouts.STAT_DEV_OFFSET)
                val expectedIno = sourceStat.readLong(Layouts.STAT_INO_OFFSET)
                val reopened =
                    engine.fileSystem
                        .open(
                            arena.allocateFrom("/proc/self/fd/${source.value}"),
                            OpenFlags(NativeConstants.O_RDONLY or NativeConstants.O_CLOEXEC),
                        ).getFdOrThrow("reopen portal grant", FileDescriptorRole.Granted)
                ResourceRetirement.runWithRollback(
                    action = {
                        val reopenedStat = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                        engine.fileSystem.fstat(reopened, reopenedStat).getOrThrow("fstat reopened portal grant")
                        check(
                            reopenedStat.readLong(Layouts.STAT_DEV_OFFSET) == expectedDev &&
                                reopenedStat.readLong(Layouts.STAT_INO_OFFSET) == expectedIno,
                        ) { "reopened portal grant identity changed" }
                        reopened
                    },
                    rollback = { reopened.close(engine.fileSystem) },
                )
            }

        /** Reads at the shared file offset. Returns zero at EOF. Use a buffer of at most 64 KiB. */
        public fun read(buffer: ByteArray): Int {
            require(buffer.size in 1..MAX_READ_BYTES) { "Portal read buffer must contain 1 to 65536 bytes" }
            return borrow { source ->
                NativeArena.ofConfined().use { arena ->
                    val scratch = arena.allocate(buffer.size.toLong())
                    val count = readWithRetry(source, scratch, buffer.size.toLong())
                    ManagedSegment.copy(scratch, 0, buffer, 0, count)
                    count
                }
            }
        }

        /** Returns the current file size in bytes via `fstat(2)` without altering the file offset. */
        public fun sizeBytes(): Long = borrow { source -> sizeBytesLocked(source) }

        /**
         * Returns a non-owning [InputStream] view over the shared descriptor offset.
         * Closing the returned stream closes only the view; [ReadFd.close] still owns the descriptor.
         */
        public fun asInputStream(): InputStream = ReadFdInputStream(this)

        /**
         * Returns a non-owning read-only [SeekableByteChannel] backed by `pread64(2)` with an
         * independent cursor so seeks and reads never mutate the shared descriptor offset.
         * Closing the returned channel closes only the view; [ReadFd.close] still owns the descriptor.
         */
        public fun asSeekableByteChannel(): SeekableByteChannel = ReadFdSeekableByteChannel(this)

        /**
         * Returns a read-only [ByteBuffer] view over a private `PROT_READ` mapping owned by this
         * [ReadFd] and unmapped deterministically by [close]. Empty files return a zero-length
         * read-only buffer without calling `mmap(2)`. Buffers become invalid after [close].
         */
        public fun asReadOnlyByteBuffer(): ByteBuffer =
            borrow { source ->
                val mapping =
                    readOnlyMapping ?: run {
                        val size = sizeBytesLocked(source, requireRegular = true)
                        if (size == 0L) {
                            return@borrow EMPTY_READ_ONLY_BUFFER.duplicate()
                        }
                        require(size <= Int.MAX_VALUE.toLong()) {
                            "capability size $size exceeds ByteBuffer limit (${Int.MAX_VALUE})"
                        }
                        engine
                            .mapMemory(
                                length = size,
                                prot = MmapProt(NativeConstants.PROT_READ),
                                flags = MmapFlags(NativeConstants.MAP_PRIVATE),
                                fd = source,
                            ).also { readOnlyMapping = it }
                    }
                mapping.asReadOnlyByteBuffer()
            }

        private fun sizeBytesLocked(
            source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
            requireRegular: Boolean = false,
        ): Long =
            NativeArena.ofConfined().use { arena ->
                val statBuf = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                engine.fileSystem.fstat(source, statBuf).getOrThrow("fstat portal grant size")
                if (requireRegular) {
                    val fileType = statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT
                    require(fileType == NativeConstants.S_IFREG) {
                        "asReadOnlyByteBuffer requires a regular file (file type=0x${fileType.toString(HEX_RADIX)})"
                    }
                }
                val size = statBuf.readLong(Layouts.STAT_SIZE_OFFSET)
                check(size >= 0L) { "fstat returned negative file size: $size" }
                size
            }

        private fun isClosed(): Boolean = lock.withLock { closed }

        private fun <T> borrowForChannel(action: (FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>) -> T): T =
            lock.withLock {
                if (closed) throw ClosedChannelException()
                action(fd)
            }

        private fun readWithRetry(
            source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
            scratch: ManagedSegment,
            length: Long,
        ): Int = retryOnEintr("read portal grant") { engine.memory.read(source, scratch, length) }

        private fun preadWithRetry(
            source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
            scratch: ManagedSegment,
            length: Long,
            offset: Long,
        ): Int = retryOnEintr("pread portal grant") { engine.memory.pread(source, scratch, length, offset) }

        private fun retryOnEintr(
            context: String,
            call: () -> LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled>,
        ): Int {
            while (true) {
                when (val result = call()) {
                    is LinuxNative.SyscallResult.Success -> return result.value.toInt()
                    is LinuxNative.SyscallResult.Error -> {
                        if (result.errno == NativeConstants.EINTR) continue
                        result.getOrThrow(context)
                    }
                }
            }
        }

        public override fun close(): Unit =
            lock.withLock {
                check(lock.holdCount == 1) { "cannot close capability from its active borrow" }
                if (retired && readOnlyMapping == null) return@withLock
                closed = true
                val retirement = ResourceRetirement()
                readOnlyMapping?.let { mapping ->
                    retirement.attempt {
                        mapping.close()
                        readOnlyMapping = null
                    }
                }
                if (!retired) {
                    val result = engine.fileSystem.close(fd)
                    retired = true // Native result is terminal, even errno: its integer may already be reused.
                    retirement.attempt { result.getOrThrow("close portal capability") }
                }
                retirement.finish()
            }

        private class ReadFdInputStream(
            private val owner: ReadFd,
        ) : InputStream() {
            @Volatile
            private var closed = false

            private fun ensureOpen() {
                if (closed) throw IOException("capability stream is closed")
            }

            override fun read(): Int {
                ensureOpen()
                return owner.borrow { source ->
                    NativeArena.ofConfined().use { arena ->
                        val scratch = arena.allocate(1L)
                        val count = owner.readWithRetry(source, scratch, 1L)
                        if (count == 0) -1 else scratch.readByte(0L).toInt() and BYTE_MASK
                    }
                }
            }

            override fun read(
                b: ByteArray,
                off: Int,
                len: Int,
            ): Int {
                Objects.checkFromIndexSize(off, len, b.size)
                if (len == 0) return 0
                ensureOpen()
                val chunkSize = minOf(len, MAX_READ_BYTES)
                val count =
                    owner.borrow { source ->
                        NativeArena.ofConfined().use { arena ->
                            val scratch = arena.allocate(chunkSize.toLong())
                            val readCount = owner.readWithRetry(source, scratch, chunkSize.toLong())
                            if (readCount > 0) {
                                ManagedSegment.copy(scratch, 0L, b, off, readCount)
                            }
                            readCount
                        }
                    }
                return if (count == 0) -1 else count
            }

            override fun skip(n: Long): Long {
                if (n <= 0L) return 0L
                ensureOpen()
                val scratchSize = minOf(n, MAX_READ_BYTES.toLong())
                var remaining = n
                owner.borrow { source ->
                    NativeArena.ofConfined().use { arena ->
                        val scratch = arena.allocate(scratchSize)
                        while (remaining > 0L) {
                            val toRead = minOf(remaining, scratchSize)
                            val count = owner.readWithRetry(source, scratch, toRead)
                            if (count == 0) break
                            remaining -= count
                        }
                    }
                }
                return n - remaining
            }

            override fun close() {
                closed = true
            }
        }

        private class ReadFdSeekableByteChannel(
            private val owner: ReadFd,
        ) : SeekableByteChannel {
            private val channelLock = ReentrantLock()
            private var position = 0L
            private var open = true

            private fun ensureOpenLocked() {
                if (!open || owner.isClosed()) throw ClosedChannelException()
            }

            override fun isOpen(): Boolean = channelLock.withLock { open && !owner.isClosed() }

            override fun position(): Long =
                channelLock.withLock {
                    ensureOpenLocked()
                    position
                }

            override fun position(newPosition: Long): SeekableByteChannel {
                require(newPosition >= 0L) { "position must be non-negative: $newPosition" }
                return channelLock.withLock {
                    ensureOpenLocked()
                    position = newPosition
                    this
                }
            }

            override fun size(): Long =
                channelLock.withLock {
                    ensureOpenLocked()
                    owner.borrowForChannel { source -> owner.sizeBytesLocked(source) }
                }

            override fun read(dst: ByteBuffer): Int {
                if (dst.isReadOnly) throw ReadOnlyBufferException()
                return channelLock.withLock {
                    ensureOpenLocked()
                    val requested = dst.remaining()
                    if (requested == 0) return@withLock 0
                    val totalRead = owner.borrowForChannel { source -> readChunks(source, dst, requested, position) }
                    if (totalRead == 0) {
                        -1
                    } else {
                        position += totalRead
                        totalRead
                    }
                }
            }

            private fun readChunks(
                source: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership>,
                dst: ByteBuffer,
                requested: Int,
                startPosition: Long,
            ): Int {
                val chunkCap = minOf(requested, MAX_READ_BYTES)
                val temp = ByteArray(chunkCap)
                var totalRead = 0
                NativeArena.ofConfined().use { arena ->
                    val scratch = arena.allocate(chunkCap.toLong())
                    while (totalRead < requested) {
                        if (totalRead.toLong() > Long.MAX_VALUE - startPosition) {
                            throw IOException("file offset overflow")
                        }
                        val toRead = minOf(requested - totalRead, chunkCap)
                        val count = owner.preadWithRetry(source, scratch, toRead.toLong(), startPosition + totalRead)
                        if (count == 0) break
                        ManagedSegment.copy(scratch, 0L, temp, 0, count)
                        dst.put(temp, 0, count)
                        totalRead += count
                        if (count < toRead) break
                    }
                }
                return totalRead
            }

            override fun write(src: ByteBuffer): Int = throw NonWritableChannelException()

            override fun truncate(size: Long): SeekableByteChannel = throw NonWritableChannelException()

            override fun close() {
                channelLock.withLock { open = false }
            }
        }
    }

    @MazewallInternal
    public companion object {
        private const val MAX_READ_BYTES = 64 * 1024
        private const val BYTE_MASK = 0xFF
        private const val HEX_RADIX = 16
        private val EMPTY_READ_ONLY_BUFFER: ByteBuffer = ByteBuffer.allocate(0).asReadOnlyBuffer()
        private val isLinuxHost: Boolean =
            System.getProperty("os.name").lowercase(java.util.Locale.ROOT).contains("linux")

        /**
         * Retire every supplied owner and return the owners whose close failed before native
         * dispatch. Callers must retain [CapabilityRetirementOutcome.retained] and retry them.
         */
        internal fun retireAll(capabilities: List<ReadFd>): CapabilityRetirementOutcome {
            val cleanup = CleanupCollector()
            capabilities.forEachIndexed { index, capability ->
                cleanup.attempt("portal capability[$index]") { capability.close() }
            }
            return CapabilityRetirementOutcome(
                failures = cleanup.outcome().failures,
                retained = capabilities.filterNot(ReadFd::isRetired),
            )
        }

        /** Release every in-process owner, preserving fatal failures and avoiding skipped descriptors. */
        @MazewallInternal
        public fun closeAll(capabilities: List<ReadFd>) {
            retireAll(capabilities).failureOrNull()?.let { throw it }
        }

        /** Adopt a granted FD received by the worker. Not a host `InputStream`. */
        @JvmStatic
        @MazewallInternal
        public fun readFd(fd: FileDescriptor<FileDescriptorRole.Granted, FdState.Open, FdOwnership.Owned>): ReadFd = ReadFd(fd)
    }
}

internal data class CapabilityRetirementOutcome(
    val failures: List<CleanupFailure>,
    val retained: List<Capability.ReadFd>,
) {
    val complete: Boolean get() = failures.isEmpty() && retained.isEmpty()

    fun failureOrNull(): Throwable? = CleanupOutcome(failures).failureOrNull()
}
