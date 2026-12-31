package dev.mazewall.portal

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.NativeMapping
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.engine.mapMemory
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.lifecycle.MmapFlags
import dev.mazewall.platform.lifecycle.MmapProt
import dev.mazewall.portal.spi.PortalAdmission
import dev.mazewall.portal.wire.PortalAuxiliaryDescriptors
import dev.mazewall.portal.wire.PortalCodec
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.util.Locale
import java.util.Objects
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Immutable byte payload for bulk inbound/outbound portal transport.
 *
 * On Linux with `LinuxKernelStrict` / `LinuxContainerSeccompOnly`, payloads above
 * [INLINE_THRESHOLD_BYTES] travel via a sealed anonymous `memfd` (`F_SEAL_SEAL | F_SEAL_SHRINK |
 * F_SEAL_GROW | F_SEAL_WRITE`, lazily materialized on `LinuxFfm` dispatch so host construction
 * never invokes Linux FFM under `--illegal-native-access=deny`). Under `CrossPlatformDevOnly`,
 * large payloads transfer through broker-owned `0600` temp files with zero Linux FFM calls.
 */
@MazewallExperimental
public class PortalBlob private constructor(
    initialBacking: Backing,
    public val sizeBytes: Long,
) : AutoCloseable {
    internal constructor(
        fd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
        sizeBytes: Long,
        engine: NativeEngine = LinuxNative,
    ) : this(Backing.OwnedMemfd(fd, engine), sizeBytes)

    private sealed interface Backing {
        class InlineBytes(
            val bytes: ByteArray,
        ) : Backing

        class OwnedTempFile(
            val path: Path,
            @Volatile var deleteOnClose: Boolean = true,
        ) : Backing

        class OwnedMemfd(
            val fd: FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned>,
            val engine: NativeEngine,
        ) : Backing

        class BorrowedReadFd(
            val readFd: Capability.ReadFd,
            val engine: NativeEngine,
        ) : Backing

        class OutboundWritten(
            val slot: Capability.ReadFd,
            val engine: NativeEngine,
        ) : Backing
    }

    init {
        require(sizeBytes >= 0L) { "portal blob sizeBytes must not be negative: $sizeBytes" }
    }

    private val lock = ReentrantLock()

    @Volatile
    private var backing: Backing = initialBacking
    private var closed = false
    private var retired = false
    private var readOnlyMapping: NativeMapping? = null

    internal val isInline: Boolean
        get() = backing is Backing.InlineBytes
    internal val lockOrder: Long
        get() =
            when (val current = backing) {
                is Backing.InlineBytes, is Backing.OwnedTempFile -> 0L
                is Backing.OwnedMemfd -> current.fd.generation
                is Backing.BorrowedReadFd -> current.readFd.lockOrder
                is Backing.OutboundWritten -> current.slot.lockOrder
            }
    internal val isClosed: Boolean
        get() = lock.withLock { closed }

    /**
     * Returns a read-only [ByteBuffer] view backed by memory or a `PROT_READ` [NativeMapping]
     * owned by this blob and unmapped cleanly before FD close. Zero-byte blobs return an empty
     * read-only buffer without calling `mmap(2)`. Buffers become invalid after [close].
     */
    @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Returned mapping is stored in readOnlyMapping and unmapped deterministically in close().
    public fun asReadOnlyByteBuffer(): ByteBuffer =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            if (sizeBytes == 0L) {
                return@withLock PortalBlobSupport.EMPTY_READ_ONLY_BUFFER.duplicate()
            }
            when (val current = backing) {
                is Backing.InlineBytes -> ByteBuffer.wrap(current.bytes).asReadOnlyBuffer()
                is Backing.OwnedTempFile -> PortalBlobSupport.readTempFileIntoBuffer(current.path, sizeBytes)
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
            is Backing.InlineBytes, is Backing.OwnedTempFile -> error("non-memfd portal blob does not require mmap")
            is Backing.OwnedMemfd -> mapReadOnly(current.engine, current.fd)
            is Backing.BorrowedReadFd -> current.readFd.borrow { fd -> mapReadOnly(current.engine, fd) }
            is Backing.OutboundWritten -> current.slot.borrow { fd -> mapReadOnly(current.engine, fd) }
        }
    }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Mapping ownership transfers directly to the caller's readOnlyMapping field.
    @Suppress("MissingUseCall")
    private fun mapReadOnly(
        targetEngine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
    ): NativeMapping =
        targetEngine.mapMemory(
            length = sizeBytes,
            prot = MmapProt(NativeConstants.PROT_READ),
            flags = MmapFlags(NativeConstants.MAP_PRIVATE),
            fd = fd,
        )

    /**
     * Returns a non-owning [InputStream] view with its own independent cursor.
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
                    is Backing.OwnedTempFile -> {
                        retired = true
                        if (current.deleteOnClose) {
                            retirement.attempt { val _ = Files.deleteIfExists(current.path) }
                        }
                    }
                    is Backing.OwnedMemfd -> {
                        val result = current.engine.fileSystem.close(current.fd)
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

    internal fun materializeForMemfdTransfer(targetEngine: NativeEngine = LinuxNative): Unit =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            when (val current = backing) {
                is Backing.OwnedMemfd, is Backing.BorrowedReadFd, is Backing.OutboundWritten -> Unit
                is Backing.InlineBytes -> {
                    val fd = createSealedFd(targetEngine) { eng, dst -> PortalBlobSupport.writeAllBytes(eng, dst, current.bytes) }
                    backing = Backing.OwnedMemfd(fd, targetEngine)
                }
                is Backing.OwnedTempFile -> {
                    val fd =
                        createSealedFd(targetEngine) { eng, dst ->
                            Files.newInputStream(current.path).use { input ->
                                PortalBlobSupport.copyStreamBounded(eng, dst, input, sizeBytes, reportedMaxBytes = sizeBytes)
                            }
                        }
                    backing = Backing.OwnedMemfd(fd, targetEngine)
                    if (current.deleteOnClose) {
                        PortalBlobSupport.deleteQuietly(current.path)
                    }
                }
            }
        }

    internal fun detachDevTempFileIn(dir: Path): Path? =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            val current = backing as? Backing.OwnedTempFile ?: return@withLock null
            if (!current.deleteOnClose || current.path.parent != dir) return@withLock null
            current.deleteOnClose = false
            current.path
        }

    internal fun isOutboundWrittenTo(slot: Capability.ReadFd): Boolean =
        when (val current = backing) {
            is Backing.OutboundWritten -> current.slot === slot
            is Backing.InlineBytes, is Backing.OwnedTempFile, is Backing.OwnedMemfd, is Backing.BorrowedReadFd -> false
        }

    internal fun writeToOutboundSlot(target: Capability.ReadFd): Long =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            val targetEngine =
                when (val current = backing) {
                    is Backing.OwnedMemfd -> current.engine
                    is Backing.BorrowedReadFd -> current.engine
                    is Backing.OutboundWritten -> current.engine
                    is Backing.InlineBytes, is Backing.OwnedTempFile -> LinuxNative
                }
            target.borrow { dstFd ->
                when (val current = backing) {
                    is Backing.InlineBytes -> PortalBlobSupport.writeAllBytes(targetEngine, dstFd, current.bytes)
                    is Backing.OwnedTempFile, is Backing.OwnedMemfd, is Backing.BorrowedReadFd ->
                        asInputStream().use { input ->
                            PortalBlobSupport.copyStreamBounded(targetEngine, dstFd, input, sizeBytes, reportedMaxBytes = sizeBytes)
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
                is Backing.OwnedTempFile, is Backing.OwnedMemfd, is Backing.BorrowedReadFd, is Backing.OutboundWritten -> copyNonInlineBytesLocked()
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
                is Backing.InlineBytes, is Backing.OwnedTempFile -> error("non-memfd portal blob does not own a file descriptor")
                is Backing.OwnedMemfd -> action(current.fd)
                is Backing.BorrowedReadFd -> current.readFd.borrowUntil(deadline, cancelled, action)
                is Backing.OutboundWritten -> current.slot.borrowUntil(deadline, cancelled, action)
            }
        } finally {
            lock.unlock()
        }
    }

    private fun <T> borrowWithEngine(action: (NativeEngine, FileDescriptor<*, FdState.Open, FdOwnership>) -> T): T =
        lock.withLock {
            check(!closed) { "portal blob is closed" }
            when (val current = backing) {
                is Backing.InlineBytes, is Backing.OwnedTempFile -> error("non-memfd portal blob does not own a file descriptor")
                is Backing.OwnedMemfd -> action(current.engine, current.fd)
                is Backing.BorrowedReadFd -> current.readFd.borrow { fd -> action(current.engine, fd) }
                is Backing.OutboundWritten -> current.slot.borrow { fd -> action(current.engine, fd) }
            }
        }

    // SUPPRESSION-RATIONALE: [ownership-transfer] Returned Capability.ReadFd owns the duplicated FD and is closed by the caller.
    @Suppress("MissingUseCall")
    internal fun duplicateAsGrantedReadFd(): Capability.ReadFd =
        borrowWithEngine { targetEngine, source ->
            val duplicate =
                targetEngine
                    .raw
                    .fcntl(source, NativeConstants.F_DUPFD_CLOEXEC, 0)
                    .getFdOrThrow("duplicate portal blob memfd", FileDescriptorRole.Granted)
            Capability.readFd(duplicate)
        }

    private class PortalBlobInputStream(
        private val owner: PortalBlob,
    ) : InputStream() {
        private val cursorLock = ReentrantLock()
        private var position = 0L
        private var streamClosed = false
        private var tempChannel: FileChannel? = null

        private fun ensureOpenLocked() {
            if (streamClosed) throw IOException("portal blob stream is closed")
        }

        private fun openOrReuseTempChannelLocked(path: Path): FileChannel = tempChannel ?: FileChannel.open(path, StandardOpenOption.READ).also { tempChannel = it }

        override fun read(): Int =
            cursorLock.withLock {
                ensureOpenLocked()
                if (position >= owner.sizeBytes) return@withLock -1
                val single = ByteArray(1)
                val count = readChunkLocked(single, 0, 1)
                if (count <= 0) -1 else single[0].toInt() and PortalBlobSupport.BYTE_MASK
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
                readChunkLocked(b, off, len)
            }
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Cached FileChannel is stored in tempChannel and closed deterministically in close().
        @Suppress("MissingUseCall")
        private fun readChunkLocked(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            val remaining = owner.sizeBytes - position
            val chunkSize = minOf(len.toLong(), remaining, PortalBlobSupport.READ_CHUNK_BYTES.toLong()).toInt()
            val count =
                owner.lock.withLock {
                    check(!owner.closed) { "portal blob is closed" }
                    when (val current = owner.backing) {
                        is Backing.InlineBytes -> {
                            System.arraycopy(current.bytes, position.toInt(), b, off, chunkSize)
                            chunkSize
                        }
                        is Backing.OwnedTempFile -> {
                            val channel = openOrReuseTempChannelLocked(current.path)
                            val read = channel.read(ByteBuffer.wrap(b, off, chunkSize), position)
                            if (read < 0) 0 else read
                        }
                        is Backing.OwnedMemfd -> readFromFdLocked(current.engine, current.fd, b, off, chunkSize)
                        is Backing.BorrowedReadFd -> current.readFd.borrow { fd -> readFromFdLocked(current.engine, fd, b, off, chunkSize) }
                        is Backing.OutboundWritten -> current.slot.borrow { fd -> readFromFdLocked(current.engine, fd, b, off, chunkSize) }
                    }
                }
            return if (count == 0) {
                -1
            } else {
                position += count
                count
            }
        }

        private fun readFromFdLocked(
            targetEngine: NativeEngine,
            source: FileDescriptor<*, FdState.Open, FdOwnership>,
            b: ByteArray,
            off: Int,
            chunkSize: Int,
        ): Int =
            NativeArena.ofConfined().use { arena ->
                val scratch = arena.allocate(chunkSize.toLong())
                val readCount = PortalBlobSupport.preadWithRetry(targetEngine, source, scratch, chunkSize.toLong(), position)
                if (readCount > 0) {
                    ManagedSegment.copy(scratch, 0L, b, off, readCount)
                }
                readCount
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
            cursorLock.withLock {
                streamClosed = true
                tempChannel?.let { channel ->
                    tempChannel = null
                    channel.close()
                }
            }
        }
    }

    public companion object {
        /** Byte-size threshold at or below which [PortalBlob] stays inline without `memfd_create`. */
        public const val INLINE_THRESHOLD_BYTES: Int = 256 * 1024

        private val isLinuxHost: Boolean =
            System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

        /**
         * Creates a blob containing a copy of [bytes]. On host construction this never calls
         * Linux FFM eagerly; payloads above [INLINE_THRESHOLD_BYTES] lazily materialize a sealed
         * `memfd` when dispatched over Linux containment or use a pure-JDK transfer file under
         * `CrossPlatformDevOnly`.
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
            if (engine == null || bytes.size <= INLINE_THRESHOLD_BYTES || !isLinux || PortalAuxiliaryDescriptors.isInsideWorkerScope()) {
                PortalBlob(Backing.InlineBytes(bytes.copyOf()), bytes.size.toLong())
            } else {
                createSealed(engine) { targetEngine, fd ->
                    PortalBlobSupport.writeAllBytes(targetEngine, fd, bytes)
                }
            }

        internal fun fromInlineBytes(bytes: ByteArray): PortalBlob = PortalBlob(Backing.InlineBytes(bytes), bytes.size.toLong())

        internal fun fromDevTransferFile(
            path: Path,
            sizeBytes: Long,
            deleteOnClose: Boolean,
        ): PortalBlob = PortalBlob(Backing.OwnedTempFile(path, deleteOnClose), sizeBytes)

        /**
         * Copies at most [maxBytes] from [source] into a blob without closing [source].
         * Probes up to [INLINE_THRESHOLD_BYTES] first so small payloads remain inline without
         * calling `memfd_create`; larger payloads spill to a sealed `memfd` when native access is
         * enabled or a pure-JDK `0600` temp file otherwise.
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
            val inlineCap = resolveStreamInlineCap(maxBytes, isLinux, workerScope)
            val (prefix, prefixLen) = PortalBlobSupport.readStreamPrefix(source, inlineCap + 1)
            if (prefixLen <= inlineCap) {
                val copy = if (prefixLen == prefix.size) prefix else prefix.copyOf(prefixLen)
                return PortalBlob(Backing.InlineBytes(copy), copy.size.toLong())
            }
            if (prefixLen.toLong() > maxBytes) PortalBlobSupport.rejectOverflow(maxBytes)
            if (workerScope != null) return fromStreamInsideWorker(workerScope, prefix, prefixLen, source, maxBytes, engine)
            return spillHostStream(prefix, prefixLen, source, maxBytes, engine, isLinux)
        }

        private fun resolveStreamInlineCap(
            maxBytes: Long,
            isLinux: Boolean,
            workerScope: PortalAuxiliaryDescriptors.WorkerScope?,
        ): Int {
            val canSpill =
                if (workerScope == null) {
                    true
                } else {
                    (isLinux && workerScope.supportsFdTransfer) || workerScope.devBlobDir != null
                }
            return if (canSpill) {
                minOf(maxBytes, INLINE_THRESHOLD_BYTES.toLong()).toInt()
            } else {
                minOf(maxBytes, PortalCodec.MAX_PAYLOAD_BYTES.toLong()).toInt()
            }
        }

        private fun spillHostStream(
            prefix: ByteArray,
            prefixLen: Int,
            source: InputStream,
            maxBytes: Long,
            engine: NativeEngine?,
            isLinux: Boolean,
        ): PortalBlob {
            if (engine != null) {
                return fromPrefixAndStream(prefix, prefixLen, source, maxBytes, engine)
            }
            if (isLinux && PortalBlobSupport.canUseNativeMemfd()) {
                return fromPrefixAndStream(prefix, prefixLen, source, maxBytes, LinuxNative)
            }
            val (tempFile, total) =
                PortalBlobSupport.writeStreamToPrivateTempFile(
                    dir = null,
                    prefix = PortalBlobSupport.DEV_HOST_SPILL_PREFIX,
                    prefixBytes = prefix,
                    prefixLen = prefixLen,
                    source = source,
                    maxBytes = maxBytes,
                )
            return PortalBlob(Backing.OwnedTempFile(tempFile, deleteOnClose = true), total)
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
                        val writtenPrefix = PortalBlobSupport.writePrefixBytes(targetEngine, dstFd, prefix, prefixLen)
                        val remaining = maxBytes - writtenPrefix
                        writtenPrefix + PortalBlobSupport.copyStreamBounded(targetEngine, dstFd, source, remaining, reportedMaxBytes = maxBytes)
                    }
                return PortalBlob(Backing.OutboundWritten(outboundSlot, targetEngine), total)
            }
            val devDir = workerScope.devBlobDir
            if (devDir != null) {
                val (tempFile, total) =
                    PortalBlobSupport.writeStreamToPrivateTempFile(
                        dir = devDir,
                        prefix = PortalBlobSupport.DEV_OUTBOUND_PREFIX,
                        prefixBytes = prefix,
                        prefixLen = prefixLen,
                        source = source,
                        maxBytes = maxBytes,
                    )
                return PortalBlob(Backing.OwnedTempFile(tempFile, deleteOnClose = true), total)
            }
            val inlineLimit = minOf(maxBytes, PortalCodec.MAX_PAYLOAD_BYTES.toLong()).toInt()
            if (prefixLen.toLong() > inlineLimit.toLong()) PortalBlobSupport.rejectInlineLimit(inlineLimit)
            val out = java.io.ByteArrayOutputStream(minOf(inlineLimit, maxOf(prefixLen * 2, PortalBlobSupport.READ_CHUNK_BYTES)))
            out.write(prefix, 0, prefixLen)
            val buf = ByteArray(PortalBlobSupport.READ_CHUNK_BYTES)
            var total = prefixLen.toLong()
            while (true) {
                val read = source.read(buf)
                if (read < 0) break
                total += read.toLong()
                if (total > maxBytes) PortalBlobSupport.rejectOverflow(maxBytes)
                if (total > inlineLimit.toLong()) PortalBlobSupport.rejectInlineLimit(inlineLimit)
                out.write(buf, 0, read)
            }
            val bytes = out.toByteArray()
            return PortalBlob(Backing.InlineBytes(bytes), bytes.size.toLong())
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
            if (prefixLength.toLong() > maxBytes) PortalBlobSupport.rejectOverflow(maxBytes)
            return createSealed(engine) { targetEngine, fd ->
                val writtenPrefix = PortalBlobSupport.writePrefixBytes(targetEngine, fd, prefix, prefixLength)
                val remaining = maxBytes - writtenPrefix
                writtenPrefix + PortalBlobSupport.copyStreamBounded(targetEngine, fd, source, remaining, reportedMaxBytes = maxBytes)
            }
        }

        @Suppress("MissingUseCall") // SUPPRESSION-RATIONALE: [ownership-transfer] Returns newly created memfd owned by the caller until sealOutboundMemfd or close().
        internal fun createOutboundMemfd(engine: NativeEngine = LinuxNative): FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned> =
            engine.fileSystem
                .memfdCreate(PortalBlobSupport.MEMFD_NAME, PortalBlobSupport.CREATE_FLAGS)
                .getFdOrThrow("memfd_create(${PortalBlobSupport.MEMFD_NAME})", FileDescriptorRole.Memfd)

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
            PortalBlobSupport.applyRequiredOutboundSeals(engine, masterFd)
            PortalBlobSupport.verifyMemfdStat(engine, masterFd, bytesWritten)
            return PortalBlob(masterFd, bytesWritten, engine)
        }

        internal fun fromAdoptedReadFd(
            readFd: Capability.ReadFd,
            expectedSizeBytes: Long,
            engine: NativeEngine = LinuxNative,
        ): PortalBlob {
            require(expectedSizeBytes >= 0L) { "portal blob sizeBytes must not be negative: $expectedSizeBytes" }
            readFd.borrow { fd -> PortalBlobSupport.verifySealedMemfd(engine, fd, expectedSizeBytes) }
            return PortalBlob(Backing.BorrowedReadFd(readFd, engine), expectedSizeBytes)
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Transfers the sealed memfd to the caller-owned PortalBlob; rollback closes fd on any failure.
        @Suppress("MissingUseCall")
        private fun createSealed(
            engine: NativeEngine,
            populate: (NativeEngine, FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership>) -> Long,
        ): PortalBlob {
            val fd =
                engine.fileSystem
                    .memfdCreate(PortalBlobSupport.MEMFD_NAME, PortalBlobSupport.CREATE_FLAGS)
                    .getFdOrThrow("memfd_create(${PortalBlobSupport.MEMFD_NAME})", FileDescriptorRole.Memfd)
            return ResourceRetirement.runWithRollback(
                action = {
                    val size = populate(engine, fd)
                    engine.fileSystem
                        .fcntlAddSeals(fd, PortalBlobSupport.REQUIRED_SEALS)
                        .getOrThrow("fcntl(F_ADD_SEALS) on portal blob")
                    PortalBlob(fd, size, engine)
                },
                rollback = { fd.close(engine.fileSystem) },
            )
        }

        // SUPPRESSION-RATIONALE: [ownership-transfer] Transfers the sealed memfd to Backing.OwnedMemfd; rollback closes fd on failure.
        @Suppress("MissingUseCall")
        private fun createSealedFd(
            engine: NativeEngine,
            populate: (NativeEngine, FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership>) -> Long,
        ): FileDescriptor<FileDescriptorRole.Memfd, FdState.Open, FdOwnership.Owned> {
            val fd =
                engine.fileSystem
                    .memfdCreate(PortalBlobSupport.MEMFD_NAME, PortalBlobSupport.CREATE_FLAGS)
                    .getFdOrThrow("memfd_create(${PortalBlobSupport.MEMFD_NAME})", FileDescriptorRole.Memfd)
            return ResourceRetirement.runWithRollback(
                action = {
                    val _ = populate(engine, fd)
                    engine.fileSystem
                        .fcntlAddSeals(fd, PortalBlobSupport.REQUIRED_SEALS)
                        .getOrThrow("fcntl(F_ADD_SEALS) on portal blob")
                    fd
                },
                rollback = { fd.close(engine.fileSystem) },
            )
        }
    }
}
