package io.mazewall.portal

import io.mazewall.enforcer.api.MazewallExperimental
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
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.Deadline
import io.mazewall.platform.lifecycle.MmapFlags
import io.mazewall.platform.lifecycle.MmapProt
import io.mazewall.portal.spi.PortalAdmission
import io.mazewall.portal.wire.PortalAuxiliaryDescriptors
import io.mazewall.portal.wire.PortalCodec
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.util.Locale
import java.util.Objects
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Immutable, sealed anonymous `memfd`-backed byte payload for zero-copy inbound portal transport.
 *
 * The backing descriptor is created with `MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL`
 * (on pre-6.3 kernels lacking `MFD_NOEXEC_SEAL`, `:platform` falls back only to
 * `MFD_CLOEXEC | MFD_ALLOW_SEALING` without applying `F_SEAL_EXEC` before writes), populated via
 * `write(2)` without any writable mapping, and locked with
 * `F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE`. Write/shrink/grow/seal immutability
 * is never downgraded.
 */
@MazewallExperimental
public class PortalBlob private constructor(
    private val backing: Backing,
    public val sizeBytes: Long,
    private val engine: NativeEngine? = null,
) : AutoCloseable {
    internal constructor(
        fd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
        sizeBytes: Long,
        engine: NativeEngine = LinuxNative,
    ) : this(Backing.OwnedMemfd(fd), sizeBytes, engine)

    private sealed interface Backing {
        class InlineBytes(
            val bytes: ByteArray,
        ) : Backing

        class OwnedMemfd(
            val fd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
        ) : Backing

        class BorrowedReadFd(
            val readFd: Capability.ReadFd,
        ) : Backing

        class OutboundWritten(
            val slot: Capability.ReadFd,
        ) : Backing
    }

    init {
        require(sizeBytes >= 0L) { "portal blob sizeBytes must not be negative: $sizeBytes" }
    }

    private val lock = ReentrantLock()
    private var closed = false
    private var retired = false
    private var readOnlyMapping: NativeMapping? = null
    internal val isInline: Boolean
        get() = backing is Backing.InlineBytes
    internal val lockOrder: Long
        get() =
            when (val current = backing) {
                is Backing.InlineBytes -> 0L
                is Backing.OwnedMemfd -> current.fd.generation
                is Backing.BorrowedReadFd -> current.readFd.lockOrder
                is Backing.OutboundWritten -> current.slot.lockOrder
            }
    internal val isClosed: Boolean
        get() = lock.withLock { closed }

    /**
     * Returns a read-only [ByteBuffer] view backed by a `PROT_READ` [NativeMapping] owned by this
     * blob and unmapped cleanly before FD close. Zero-byte blobs return an empty read-only buffer
     * without calling `mmap(2)`. Buffers become invalid after [close].
     */
    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Returned mapping is stored in readOnlyMapping and unmapped deterministically in close().
    public fun asReadOnlyByteBuffer(): ByteBuffer =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            if (sizeBytes == 0L) {
                return@withLock EMPTY_READ_ONLY_BUFFER.duplicate()
            }
            when (val current = backing) {
                is Backing.InlineBytes -> ByteBuffer.wrap(current.bytes).asReadOnlyBuffer()
                is Backing.OwnedMemfd, is Backing.BorrowedReadFd, is Backing.OutboundWritten -> {
                    val mapping = readOnlyMapping ?: createReadOnlyMappingLocked().also { readOnlyMapping = it }
                    mapping.asReadOnlyByteBuffer()
                }
            }
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned mapping is stored in readOnlyMapping and unmapped deterministically in close().
    @Suppress("MissingUseCall")
    private fun createReadOnlyMappingLocked(): NativeMapping {
        require(sizeBytes <= Int.MAX_VALUE.toLong()) {
            "portal blob size $sizeBytes exceeds ByteBuffer limit (${Int.MAX_VALUE})"
        }
        return when (val current = backing) {
            is Backing.InlineBytes -> error("inline portal blob does not require mmap")
            is Backing.OwnedMemfd -> mapReadOnly(current.fd)
            is Backing.BorrowedReadFd -> current.readFd.borrow(::mapReadOnly)
            is Backing.OutboundWritten -> current.slot.borrow(::mapReadOnly)
        }
    }

    private fun requireEngine(): NativeEngine = engine ?: LinuxNative

    // SUPPRESSION-RATIONALE: [ownership-transfer] Mapping ownership transfers directly to the caller's readOnlyMapping field.
    @Suppress("MissingUseCall")
    private fun mapReadOnly(fd: FileDescriptor<*, FdState.Open, FdOwnership>): NativeMapping =
        requireEngine().mapMemory(
            length = sizeBytes,
            prot = MmapProt(NativeConstants.PROT_READ),
            flags = MmapFlags(NativeConstants.MAP_PRIVATE),
            fd = fd,
        )

    /**
     * Returns a non-owning [InputStream] view with its own independent cursor backed by `pread64(2)`.
     * Closing the returned stream closes only the view; [PortalBlob.close] still owns the mapping and FD.
     */
    public fun asInputStream(): InputStream = PortalBlobInputStream(this)

    override fun close(): Unit =
        lock.withLock {
            check(lock.holdCount == 1) { "cannot close portal blob from its active borrow" }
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
                when (val current = backing) {
                    is Backing.InlineBytes -> retired = true
                    is Backing.OwnedMemfd -> {
                        val result = requireEngine().fileSystem.close(current.fd)
                        retired = true
                        retirement.attempt { result.getOrThrow("close portal blob memfd") }
                    }
                    is Backing.BorrowedReadFd, is Backing.OutboundWritten -> {
                        // Ownership remains with the worker's Capability.ReadFd list.
                        retired = true
                    }
                }
            }
            retirement.finish()
        }

    internal fun isOutboundWrittenTo(slot: Capability.ReadFd): Boolean =
        when (val current = backing) {
            is Backing.OutboundWritten -> current.slot === slot
            is Backing.InlineBytes, is Backing.OwnedMemfd, is Backing.BorrowedReadFd -> false
        }

    internal fun writeToOutboundSlot(target: Capability.ReadFd): Long =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            val targetEngine = requireEngine()
            target.borrow { dstFd ->
                when (val current = backing) {
                    is Backing.InlineBytes -> writeAllBytes(targetEngine, dstFd, current.bytes)
                    is Backing.OwnedMemfd, is Backing.BorrowedReadFd ->
                        asInputStream().use { input ->
                            copyStreamBounded(targetEngine, dstFd, input, sizeBytes, reportedMaxBytes = sizeBytes)
                        }
                    is Backing.OutboundWritten -> {
                        check(current.slot === target) { "portal blob was written to a different outbound slot" }
                        sizeBytes
                    }
                }
            }
        }

    internal fun inlineBytesCopy(): ByteArray =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            when (val current = backing) {
                is Backing.InlineBytes -> current.bytes.copyOf()
                is Backing.OwnedMemfd, is Backing.BorrowedReadFd, is Backing.OutboundWritten -> copyNonInlineBytesLocked()
            }
        }

    private fun copyNonInlineBytesLocked(): ByteArray {
        if (sizeBytes > PortalCodec.MAX_PAYLOAD_BYTES.toLong()) {
            throw PortalCallException(
                "portal blob size $sizeBytes exceeds inline wire payload limit of ${PortalCodec.MAX_PAYLOAD_BYTES} bytes",
                PortalInvocationEvidence.NOT_STARTED,
            )
        }
        val buffer = ByteArray(sizeBytes.toInt())
        asInputStream().use { stream ->
            var offset = 0
            while (offset < buffer.size) {
                val read = stream.read(buffer, offset, buffer.size - offset)
                if (read < 0) break
                offset += read
            }
            return if (offset == buffer.size) buffer else buffer.copyOf(offset)
        }
    }

    internal fun <T> borrowUntil(
        deadline: Deadline,
        cancelled: () -> Boolean,
        action: (FileDescriptor<*, FdState.Open, FdOwnership>) -> T,
    ): T {
        PortalAdmission.acquire(lock, deadline, cancelled)
        try {
            check(!closed) { "portal blob is closed" }
            return when (val current = backing) {
                is Backing.InlineBytes -> error("inline portal blob does not own a file descriptor")
                is Backing.OwnedMemfd -> action(current.fd)
                is Backing.BorrowedReadFd -> current.readFd.borrowUntil(deadline, cancelled, action)
                is Backing.OutboundWritten -> current.slot.borrowUntil(deadline, cancelled, action)
            }
        } finally {
            lock.unlock()
        }
    }

    private fun <T> borrow(action: (FileDescriptor<*, FdState.Open, FdOwnership>) -> T): T =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            when (val current = backing) {
                is Backing.InlineBytes -> error("inline portal blob does not own a file descriptor")
                is Backing.OwnedMemfd -> action(current.fd)
                is Backing.BorrowedReadFd -> current.readFd.borrow(action)
                is Backing.OutboundWritten -> current.slot.borrow(action)
            }
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned Capability.ReadFd owns the duplicated FD and is closed by the caller.
    @Suppress("MissingUseCall")
    internal fun duplicateAsGrantedReadFd(): Capability.ReadFd =
        borrow { source ->
            val duplicate =
                requireEngine()
                    .raw
                    .fcntl(source, NativeConstants.F_DUPFD_CLOEXEC, 0)
                    .getFdOrThrow("duplicate portal blob memfd", FileDescriptorRole.Granted)
            Capability.readFd(duplicate)
        }

    private fun preadWithRetry(
        source: FileDescriptor<*, FdState.Open, FdOwnership>,
        scratch: ManagedSegment,
        length: Long,
        offset: Long,
    ): Int {
        val targetEngine = requireEngine()
        while (true) {
            when (val result = targetEngine.memory.pread(source, scratch, length, offset)) {
                is LinuxNative.SyscallResult.Success -> return result.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (result.errno == NativeConstants.EINTR) continue
                    result.getOrThrow("pread portal blob memfd")
                }
            }
        }
    }

    private class PortalBlobInputStream(
        private val owner: PortalBlob,
    ) : InputStream() {
        private val cursorLock = ReentrantLock()
        private var position = 0L
        private var streamClosed = false

        private fun ensureOpenLocked() {
            if (streamClosed) throw IOException("portal blob stream is closed")
        }

        override fun read(): Int =
            cursorLock.withLock {
                ensureOpenLocked()
                if (position >= owner.sizeBytes) return@withLock -1
                val value =
                    when (val current = owner.backing) {
                        is Backing.InlineBytes ->
                            owner.lock.withLock {
                                check(!owner.closed) { "portal blob is closed" }
                                current.bytes[position.toInt()].toInt() and BYTE_MASK
                            }
                        is Backing.OwnedMemfd, is Backing.BorrowedReadFd, is Backing.OutboundWritten ->
                            owner.borrow { source ->
                                NativeArena.ofConfined().use { arena ->
                                    val scratch = arena.allocate(1L)
                                    val count = owner.preadWithRetry(source, scratch, 1L, position)
                                    if (count == 0) -1 else scratch.readByte(0L).toInt() and BYTE_MASK
                                }
                            }
                    }
                if (value >= 0) position++
                value
            }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            Objects.checkFromIndexSize(off, len, b.size)
            if (len == 0) return 0
            return cursorLock.withLock {
                ensureOpenLocked()
                if (position >= owner.sizeBytes) return@withLock -1
                val remaining = owner.sizeBytes - position
                val chunkSize = minOf(len.toLong(), remaining, READ_CHUNK_BYTES.toLong()).toInt()
                val count =
                    when (val current = owner.backing) {
                        is Backing.InlineBytes ->
                            owner.lock.withLock {
                                check(!owner.closed) { "portal blob is closed" }
                                val start = position.toInt()
                                System.arraycopy(current.bytes, start, b, off, chunkSize)
                                chunkSize
                            }
                        is Backing.OwnedMemfd, is Backing.BorrowedReadFd, is Backing.OutboundWritten ->
                            owner.borrow { source ->
                                NativeArena.ofConfined().use { arena ->
                                    val scratch = arena.allocate(chunkSize.toLong())
                                    val readCount = owner.preadWithRetry(source, scratch, chunkSize.toLong(), position)
                                    if (readCount > 0) {
                                        ManagedSegment.copy(scratch, 0L, b, off, readCount)
                                    }
                                    readCount
                                }
                            }
                    }
                if (count == 0) {
                    -1
                } else {
                    position += count
                    count
                }
            }
        }

        override fun skip(n: Long): Long {
            if (n <= 0L) return 0L
            return cursorLock.withLock {
                ensureOpenLocked()
                val remaining = maxOf(0L, owner.sizeBytes - position)
                val skipped = minOf(n, remaining)
                position += skipped
                skipped
            }
        }

        override fun close() {
            cursorLock.withLock { streamClosed = true }
        }
    }

    public companion object {
        /** Byte-size threshold at or below which [PortalBlob] stays inline without `memfd_create`. */
        public const val INLINE_THRESHOLD_BYTES: Int = 256 * 1024

        private val isLinuxHost: Boolean =
            System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

        private const val MEMFD_NAME = "mazewall-portal-blob"
        private const val CREATE_FLAGS: Int =
            NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
        private const val REQUIRED_SEALS: Int =
            NativeConstants.F_SEAL_SEAL or
                NativeConstants.F_SEAL_SHRINK or
                NativeConstants.F_SEAL_GROW or
                NativeConstants.F_SEAL_WRITE
        private const val WRITE_CHUNK_BYTES = 256 * 1024
        private const val READ_CHUNK_BYTES = 64 * 1024
        private const val BYTE_MASK = 0xFF
        private const val EBUSY_ERRNO = 16
        private val EMPTY_READ_ONLY_BUFFER: ByteBuffer = ByteBuffer.allocate(0).asReadOnlyBuffer()

        /**
         * Creates a blob containing a copy of [bytes]. Payloads at or below
         * [INLINE_THRESHOLD_BYTES] (or on non-Linux hosts) remain inline without allocating a
         * `memfd`; larger payloads on Linux use a sealed `memfd`.
         */
        @JvmStatic
        public fun fromBytes(bytes: ByteArray): PortalBlob = fromBytes(bytes, engine = null, isLinux = isLinuxHost)

        // SUPPRESSION-RATIONALE: [ownership-transfer] Returned PortalBlob is owned by the caller.
        @Suppress("MissingUseCall")
        internal fun fromBytes(
            bytes: ByteArray,
            engine: NativeEngine? = null,
            isLinux: Boolean = isLinuxHost,
        ): PortalBlob =
            if (bytes.size <= INLINE_THRESHOLD_BYTES || !isLinux || PortalAuxiliaryDescriptors.isInsideWorkerScope()) {
                PortalBlob(Backing.InlineBytes(bytes.copyOf()), bytes.size.toLong(), engine)
            } else {
                createSealed(engine ?: LinuxNative) { targetEngine, fd ->
                    writeAllBytes(targetEngine, fd, bytes)
                }
            }

        internal fun fromInlineBytes(bytes: ByteArray): PortalBlob = PortalBlob(Backing.InlineBytes(bytes), bytes.size.toLong(), engine = null)

        /**
         * Copies at most [maxBytes] from [source] into a blob without closing [source].
         * Probes up to [INLINE_THRESHOLD_BYTES] first so small payloads remain inline without
         * calling `memfd_create`; larger payloads on Linux spill to a sealed `memfd`.
         * Throws [PortalCallException] with [PortalInvocationEvidence.NOT_STARTED] if [source] exceeds [maxBytes].
         */
        @JvmStatic
        public fun fromStream(
            source: InputStream,
            maxBytes: Long,
        ): PortalBlob = fromStream(source, maxBytes, engine = null, isLinux = isLinuxHost)

        internal fun fromStream(
            source: InputStream,
            maxBytes: Long,
            engine: NativeEngine? = null,
            isLinux: Boolean = isLinuxHost,
        ): PortalBlob {
            require(maxBytes >= 0L) { "portal blob maxBytes must not be negative" }
            val workerScope = PortalAuxiliaryDescriptors.currentScopeOrNull()
            val canStreamToFd = isLinux && (workerScope == null || workerScope.supportsFdTransfer)
            val inlineCap =
                if (canStreamToFd) {
                    minOf(maxBytes, INLINE_THRESHOLD_BYTES.toLong()).toInt()
                } else {
                    minOf(maxBytes, PortalCodec.MAX_PAYLOAD_BYTES.toLong()).toInt()
                }
            val (prefix, prefixLen) = readStreamPrefix(source, inlineCap + 1)
            if (prefixLen <= inlineCap) {
                val copy = if (prefixLen == prefix.size) prefix else prefix.copyOf(prefixLen)
                return PortalBlob(Backing.InlineBytes(copy), copy.size.toLong(), engine)
            }
            if (prefixLen.toLong() > maxBytes) rejectOverflow(maxBytes)
            if (workerScope != null) return fromStreamInsideWorker(workerScope, prefix, prefixLen, source, maxBytes, engine)
            if (!isLinux) rejectInlineLimit(PortalCodec.MAX_PAYLOAD_BYTES)
            return fromPrefixAndStream(prefix, prefixLen, source, maxBytes, engine ?: LinuxNative)
        }

        private fun readStreamPrefix(
            source: InputStream,
            probeLimit: Int,
        ): Pair<ByteArray, Int> {
            val prefix = ByteArray(probeLimit)
            var prefixLen = 0
            while (prefixLen < probeLimit) {
                val readLimit = minOf(READ_CHUNK_BYTES, probeLimit - prefixLen)
                val read = source.read(prefix, prefixLen, readLimit)
                if (read < 0) break
                if (read > 0) prefixLen += read
            }
            return prefix to prefixLen
        }

        private fun fromStreamInsideWorker(
            workerScope: PortalAuxiliaryDescriptors.WorkerScope,
            prefix: ByteArray,
            prefixLen: Int,
            source: InputStream,
            maxBytes: Long,
            engine: NativeEngine?,
        ): PortalBlob {
            val outboundSlot = workerScope.tryClaimOutboundSlot()
            if (outboundSlot != null) {
                val targetEngine = engine ?: LinuxNative
                val total =
                    outboundSlot.borrow { dstFd ->
                        val writtenPrefix = writePrefixBytes(targetEngine, dstFd, prefix, prefixLen)
                        val remaining = maxBytes - writtenPrefix
                        writtenPrefix + copyStreamBounded(targetEngine, dstFd, source, remaining, reportedMaxBytes = maxBytes)
                    }
                return PortalBlob(Backing.OutboundWritten(outboundSlot), total, targetEngine)
            }
            val inlineLimit = minOf(maxBytes, PortalCodec.MAX_PAYLOAD_BYTES.toLong()).toInt()
            if (prefixLen.toLong() > inlineLimit.toLong()) rejectInlineLimit(inlineLimit)
            val out = java.io.ByteArrayOutputStream(minOf(inlineLimit, maxOf(prefixLen * 2, READ_CHUNK_BYTES)))
            out.write(prefix, 0, prefixLen)
            val buf = ByteArray(READ_CHUNK_BYTES)
            var total = prefixLen.toLong()
            while (true) {
                val read = source.read(buf)
                if (read < 0) break
                total += read.toLong()
                if (total > maxBytes) rejectOverflow(maxBytes)
                if (total > inlineLimit.toLong()) rejectInlineLimit(inlineLimit)
                out.write(buf, 0, read)
            }
            val bytes = out.toByteArray()
            return PortalBlob(Backing.InlineBytes(bytes), bytes.size.toLong(), engine)
        }

        private fun rejectInlineLimit(limit: Int): Nothing {
            throw PortalCallException("portal blob exceeds inline wire payload limit of $limit bytes", PortalInvocationEvidence.NOT_STARTED)
        }

        internal fun fromPrefixAndStream(
            prefix: ByteArray,
            prefixLength: Int,
            source: InputStream,
            maxBytes: Long,
            engine: NativeEngine = LinuxNative,
        ): PortalBlob {
            require(maxBytes >= 0L) { "portal blob maxBytes must not be negative" }
            require(prefixLength in 0..prefix.size) { "invalid prefix length $prefixLength for buffer size ${prefix.size}" }
            if (prefixLength.toLong() > maxBytes) rejectOverflow(maxBytes)
            return createSealed(engine) { targetEngine, fd ->
                val writtenPrefix = writePrefixBytes(targetEngine, fd, prefix, prefixLength)
                val remaining = maxBytes - writtenPrefix
                writtenPrefix + copyStreamBounded(targetEngine, fd, source, remaining, reportedMaxBytes = maxBytes)
            }
        }

        /**
         * Mints an unallocated sealable anonymous `memfd` for broker-to-worker outbound bulk return.
         *
         * The broker retains ownership of the returned master descriptor, sends a duplicate inbound
         * via `SCM_RIGHTS`, and calls [sealOutboundMemfd] before mapping or reading any byte.
         */
        @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Returns newly created memfd owned by the caller until sealOutboundMemfd or close().
        internal fun createOutboundMemfd(engine: NativeEngine = LinuxNative): FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned> =
            engine.fileSystem
                .memfdCreate(MEMFD_NAME, CREATE_FLAGS)
                .getFdOrThrow("memfd_create($MEMFD_NAME)", FileDescriptorRole.Memfd)

        /**
         * Seals a worker-populated outbound `memfd` with [REQUIRED_SEALS] **before** verifying
         * `fstat(2)` size or exposing any mapping/read view.
         *
         * Fails closed with [PortalMalformedPayloadException] if [bytesWritten] is outside
         * `0..maxBulkOutputBytes`, if `F_ADD_SEALS` returns `EBUSY` (indicating a retained writable
         * shared mapping in the worker) or any other error, or if post-seal `fstat` disagrees.
         * Ownership of [masterFd] transfers to the returned [PortalBlob] only on success.
         */
        @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Transfers masterFd to PortalBlob only after sealing and fstat succeed; callers close on failure.
        internal fun sealOutboundMemfd(
            masterFd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
            bytesWritten: Long,
            maxBulkOutputBytes: Long,
            engine: NativeEngine = LinuxNative,
        ): PortalBlob {
            require(maxBulkOutputBytes >= 0L) { "maxBulkOutputBytes must not be negative: $maxBulkOutputBytes" }
            if (bytesWritten !in 0L..maxBulkOutputBytes) {
                throw PortalMalformedPayloadException("outbound portal blob bytesWritten $bytesWritten outside 0..$maxBulkOutputBytes")
            }
            applyRequiredOutboundSeals(engine, masterFd)
            verifyMemfdStat(engine, masterFd, bytesWritten)
            return PortalBlob(masterFd, bytesWritten, engine)
        }

        private fun applyRequiredOutboundSeals(
            engine: NativeEngine,
            fd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership>,
        ) {
            val sealResult = engine.fileSystem.fcntlAddSeals(fd, REQUIRED_SEALS)
            if (sealResult is LinuxNative.SyscallResult.Error) {
                val detail =
                    if (sealResult.errno == EBUSY_ERRNO) {
                        "outbound portal blob F_SEAL_WRITE failed with EBUSY: worker may retain a writable mapping"
                    } else {
                        "outbound portal blob sealing failed (errno=${sealResult.errno})"
                    }
                throw PortalMalformedPayloadException(detail)
            }
        }

        internal fun fromAdoptedReadFd(
            readFd: Capability.ReadFd,
            expectedSizeBytes: Long,
            engine: NativeEngine = LinuxNative,
        ): PortalBlob {
            require(expectedSizeBytes >= 0L) { "portal blob sizeBytes must not be negative: $expectedSizeBytes" }
            readFd.borrow { fd -> verifySealedMemfd(engine, fd, expectedSizeBytes) }
            return PortalBlob(Backing.BorrowedReadFd(readFd), expectedSizeBytes, engine)
        }

        private fun verifySealedMemfd(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            expectedSizeBytes: Long,
        ) {
            val sealsResult = engine.fileSystem.fcntlGetSeals(fd)
            if (sealsResult is LinuxNative.SyscallResult.Error) {
                throw PortalMalformedPayloadException("portal auxiliary descriptor is not a sealed memfd (errno=${sealsResult.errno})")
            }
            val seals = (sealsResult as LinuxNative.SyscallResult.Success).value.toInt()
            if ((seals and REQUIRED_SEALS) != REQUIRED_SEALS) {
                throw PortalMalformedPayloadException("portal auxiliary memfd is missing required immutability seals")
            }
            verifyMemfdStat(engine, fd, expectedSizeBytes)
        }

        private fun verifyMemfdStat(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            expectedSizeBytes: Long,
        ) {
            NativeArena.ofConfined().use { arena ->
                val statBuf = arena.allocate(Layouts.STAT_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
                val statResult = engine.fileSystem.fstat(fd, statBuf)
                val error =
                    when (statResult) {
                        is LinuxNative.SyscallResult.Error ->
                            "fstat failed on portal auxiliary memfd (errno=${statResult.errno})"
                        is LinuxNative.SyscallResult.Success ->
                            when {
                                (statBuf.readInt(Layouts.STAT_MODE_OFFSET) and NativeConstants.S_IFMT) != NativeConstants.S_IFREG ->
                                    "portal auxiliary memfd is not a regular file"
                                statBuf.readLong(Layouts.STAT_SIZE_OFFSET) != expectedSizeBytes ->
                                    "portal auxiliary memfd size mismatch: expected $expectedSizeBytes, got ${statBuf.readLong(Layouts.STAT_SIZE_OFFSET)}"
                                else -> null
                            }
                    }
                if (error != null) throw PortalMalformedPayloadException(error)
            }
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Transfers the sealed memfd to the caller-owned PortalBlob; rollback closes fd on any failure.
        @Suppress("MissingUseCall")
        private fun createSealed(
            engine: NativeEngine,
            populate: (NativeEngine, FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership>) -> Long,
        ): PortalBlob {
            val fd =
                engine.fileSystem
                    .memfdCreate(MEMFD_NAME, CREATE_FLAGS)
                    .getFdOrThrow("memfd_create($MEMFD_NAME)", FileDescriptorRole.Memfd)
            return ResourceRetirement.runWithRollback(
                action = {
                    val size = populate(engine, fd)
                    engine.fileSystem
                        .fcntlAddSeals(fd, REQUIRED_SEALS)
                        .getOrThrow("fcntl(F_ADD_SEALS) on portal blob")
                    PortalBlob(fd, size, engine)
                },
                rollback = { fd.close(engine.fileSystem) },
            )
        }

        private fun writeAllBytes(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            bytes: ByteArray,
        ): Long = writePrefixBytes(engine, fd, bytes, bytes.size)

        private fun writePrefixBytes(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            bytes: ByteArray,
            length: Int,
        ): Long {
            if (length == 0) return 0L
            NativeArena.ofConfined().use { arena ->
                val chunkCap = minOf(length, WRITE_CHUNK_BYTES)
                val scratch = arena.allocate(chunkCap.toLong())
                var offset = 0
                while (offset < length) {
                    val count = minOf(length - offset, chunkCap)
                    ManagedSegment.copy(bytes, offset, scratch, 0L, count)
                    writeSegmentFully(engine, fd, scratch, count)
                    offset += count
                }
            }
            return length.toLong()
        }

        private fun copyStreamBounded(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            source: InputStream,
            maxBytes: Long,
            reportedMaxBytes: Long = maxBytes,
        ): Long {
            if (maxBytes == 0L) {
                requireStreamEmpty(source, reportedMaxBytes)
                return 0L
            }
            val chunkCap = minOf(maxBytes, WRITE_CHUNK_BYTES.toLong()).toInt()
            val chunk = ByteArray(chunkCap)
            return NativeArena.ofConfined().use { arena ->
                val scratch = arena.allocate(chunkCap.toLong())
                copyNonEmptyStream(engine, fd, source, maxBytes, reportedMaxBytes, chunk, scratch)
            }
        }

        private fun requireStreamEmpty(
            source: InputStream,
            maxBytes: Long,
        ) {
            val probe = ByteArray(1)
            while (true) {
                val read = source.read(probe, 0, 1)
                if (read < 0) return
                if (read > 0) rejectOverflow(maxBytes)
            }
        }

        private fun copyNonEmptyStream(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            source: InputStream,
            maxBytes: Long,
            reportedMaxBytes: Long,
            chunk: ByteArray,
            scratch: ManagedSegment,
        ): Long {
            var total = 0L
            while (true) {
                val read = readNextChunk(source, chunk, maxBytes - total, reportedMaxBytes)
                if (read < 0) return total
                ManagedSegment.copy(chunk, 0, scratch, 0L, read)
                writeSegmentFully(engine, fd, scratch, read)
                total += read
            }
        }

        private fun readNextChunk(
            source: InputStream,
            chunk: ByteArray,
            remainingBudget: Long,
            maxBytes: Long,
        ): Int {
            val readLimit = if (remainingBudget >= chunk.size.toLong()) chunk.size else (remainingBudget + 1L).toInt()
            while (true) {
                val read = source.read(chunk, 0, readLimit)
                if (read == 0) continue
                if (read > 0 && read.toLong() > remainingBudget) rejectOverflow(maxBytes)
                return read
            }
        }

        private fun writeSegmentFully(
            engine: NativeEngine,
            fd: FileDescriptor<*, FdState.Open, FdOwnership>,
            scratch: ManagedSegment,
            totalBytes: Int,
        ) {
            var written = 0
            while (written < totalBytes) {
                val remaining = (totalBytes - written).toLong()
                val slice = if (written == 0) scratch else scratch.asSlice(written.toLong(), remaining)
                when (val result = engine.memory.write(fd, slice, remaining)) {
                    is LinuxNative.SyscallResult.Success -> {
                        val count = result.value.toInt()
                        check(count > 0 && count.toLong() <= remaining) { "memfd write returned unexpected count: $count" }
                        written += count
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        if (result.errno == NativeConstants.EINTR) continue
                        result.getOrThrow("write portal blob memfd")
                    }
                }
            }
        }

        private fun rejectOverflow(maxBytes: Long): Nothing =
            throw PortalCallException(
                "portal blob exceeds configured limit of $maxBytes bytes",
                PortalInvocationEvidence.NOT_STARTED,
            )
    }
}
