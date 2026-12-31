// @ref: docs/architecture/portals.md
@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class, dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.spi.PosixPathTrust
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * Internal native `memfd` and pure-JDK dev transfer file helpers extracted from [PortalBlob]
 * so each file stays cleanly below the 800-line budget.
 */
@MazewallInternal
internal object PortalBlobSupport {
    const val MEMFD_NAME: String = "mazewall-portal-blob"
    const val CREATE_FLAGS: Int =
        NativeConstants.MFD_CLOEXEC or NativeConstants.MFD_ALLOW_SEALING or NativeConstants.MFD_NOEXEC_SEAL
    const val REQUIRED_SEALS: Int =
        NativeConstants.F_SEAL_SEAL or
            NativeConstants.F_SEAL_SHRINK or
            NativeConstants.F_SEAL_GROW or
            NativeConstants.F_SEAL_WRITE
    const val WRITE_CHUNK_BYTES: Int = 256 * 1024
    const val READ_CHUNK_BYTES: Int = 64 * 1024
    const val BYTE_MASK: Int = 0xFF
    const val EBUSY_ERRNO: Int = 16
    const val DEV_INBOUND_PREFIX: String = "mzw-dev-in-"
    const val DEV_OUTBOUND_PREFIX: String = "dev-out-"
    const val DEV_ADOPTED_PREFIX: String = "mzw-dev-adopted-"
    const val DEV_HOST_SPILL_PREFIX: String = "mzw-blob-"
    const val DEV_BLOB_SUFFIX: String = ".blob"

    val EMPTY_READ_ONLY_BUFFER: ByteBuffer = ByteBuffer.allocate(0).asReadOnlyBuffer()

    fun canUseNativeMemfd(): Boolean = LinuxNative::class.java.module.isNativeAccessEnabled

    fun supportsPosix(): Boolean =
        FileSystems
            .getDefault()
            .supportedFileAttributeViews()
            .contains("posix")

    fun readStreamPrefix(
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

    fun createPrivateTempFile(
        dir: Path?,
        prefix: String,
    ): Path {
        val created =
            if (supportsPosix()) {
                val attrs = PosixPathTrust.privateFileAttributes()
                if (dir != null) Files.createTempFile(dir, prefix, DEV_BLOB_SUFFIX, attrs) else Files.createTempFile(prefix, DEV_BLOB_SUFFIX, attrs)
            } else {
                if (dir != null) Files.createTempFile(dir, prefix, DEV_BLOB_SUFFIX) else Files.createTempFile(prefix, DEV_BLOB_SUFFIX)
            }
        return created.toRealPath()
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Unlinks partially written temp file on any Throwable without masking it.
    fun writeStreamToPrivateTempFile(
        dir: Path?,
        prefix: String,
        prefixBytes: ByteArray,
        prefixLen: Int,
        source: InputStream,
        maxBytes: Long,
    ): Pair<Path, Long> {
        val file = createPrivateTempFile(dir, prefix)
        var committed = false
        try {
            if (prefixLen.toLong() > maxBytes) rejectOverflow(maxBytes)
            val total =
                Files.newOutputStream(file, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { out ->
                    if (prefixLen > 0) out.write(prefixBytes, 0, prefixLen)
                    copyStreamBoundedToOutput(source, out, prefixLen.toLong(), maxBytes)
                }
            committed = true
            return file to total
        } finally {
            if (!committed) deleteQuietly(file)
        }
    }

    private fun copyStreamBoundedToOutput(
        source: InputStream,
        out: java.io.OutputStream,
        initialBytes: Long,
        maxBytes: Long,
    ): Long {
        var total = initialBytes
        val chunk = ByteArray(READ_CHUNK_BYTES)
        while (true) {
            val read = readNextChunk(source, chunk, maxBytes - total, maxBytes)
            if (read < 0) return total
            out.write(chunk, 0, read)
            total += read.toLong()
        }
    }

    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Unlinks temp file on any failure without masking primary Throwable.
    fun writeBlobToDevTransferFile(
        blob: PortalBlob,
        dir: Path?,
        prefix: String,
    ): Path {
        val file = createPrivateTempFile(dir, prefix)
        var committed = false
        try {
            copyBlobToFile(blob, file)
            committed = true
            return file
        } finally {
            if (!committed) deleteQuietly(file)
        }
    }

    private fun copyBlobToFile(
        blob: PortalBlob,
        file: Path,
    ) {
        blob.asInputStream().use { input ->
            Files.newOutputStream(file, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, NOFOLLOW_LINKS).use { out ->
                val chunk = ByteArray(READ_CHUNK_BYTES)
                while (true) {
                    val read = input.read(chunk)
                    if (read < 0) break
                    if (read > 0) out.write(chunk, 0, read)
                }
            }
        }
    }

    fun readTempFileIntoBuffer(
        path: Path,
        sizeBytes: Long,
    ): ByteBuffer {
        require(sizeBytes <= Int.MAX_VALUE.toLong()) {
            "portal blob size $sizeBytes exceeds ByteBuffer limit (${Int.MAX_VALUE})"
        }
        val length = sizeBytes.toInt()
        if (length == 0) return EMPTY_READ_ONLY_BUFFER.duplicate()
        val bytes = ByteArray(length)
        FileChannel.open(path, StandardOpenOption.READ).use { channel ->
            val target = ByteBuffer.wrap(bytes)
            while (target.hasRemaining()) {
                val read = channel.read(target)
                if (read < 0) throw IOException("unexpected EOF reading portal blob file: $path")
            }
        }
        return ByteBuffer.wrap(bytes).asReadOnlyBuffer()
    }

    fun validateInboundDevBlobFile(
        rawPath: String,
        expectedSizeBytes: Long,
        expectedParentDir: Path,
    ): Path {
        val path = parseSafeDevBlobPath(rawPath, DEV_INBOUND_PREFIX)
        if (path.parent != expectedParentDir) {
            malformed("dev inbound portal blob path outside expected dev root: $rawPath")
        }
        verifyDevBlobFileMetadata(path, expectedSizeBytes)
        return path
    }

    fun adoptOutboundDevBlobFile(
        rawPath: String,
        expectedSizeBytes: Long,
        maxBulkOutputBytes: Long,
        isActiveDevDir: (Path) -> Boolean,
    ): Path {
        val path = parseSafeDevBlobPath(rawPath, DEV_OUTBOUND_PREFIX)
        val parent = path.parent
        if (parent == null || !isActiveDevDir(parent)) {
            malformed("dev outbound portal blob path outside active broker dev dir: $rawPath")
        }
        if (expectedSizeBytes !in 0L..maxBulkOutputBytes) {
            deleteQuietly(path)
            malformed("outbound portal blob size $expectedSizeBytes exceeds maxBulkOutputBytes $maxBulkOutputBytes")
        }
        return try {
            verifyDevBlobFileMetadata(path, expectedSizeBytes)
            moveAdoptedDevBlob(path)
        } catch (malformed: PortalMalformedPayloadException) {
            deleteQuietly(path)
            throw malformed
        }
    }

    private fun moveAdoptedDevBlob(path: Path): Path {
        val adopted = createPrivateTempFile(dir = null, prefix = DEV_ADOPTED_PREFIX)
        return try {
            val _ = Files.move(path, adopted, StandardCopyOption.REPLACE_EXISTING)
            adopted
        } catch (io: IOException) {
            deleteQuietly(adopted)
            malformed("failed to adopt dev outbound portal blob: ${io.message.orEmpty()}", io)
        }
    }

    private fun parseSafeDevBlobPath(
        rawPath: String,
        requiredPrefix: String,
    ): Path {
        if (rawPath.isEmpty() || '\u0000' in rawPath || '\r' in rawPath || '\n' in rawPath) {
            malformed("invalid dev portal blob path")
        }
        val path =
            try {
                Path.of(rawPath)
            } catch (invalid: IllegalArgumentException) {
                malformed("invalid dev portal blob path: $rawPath", invalid)
            }
        val fileName = path.fileName?.toString().orEmpty()
        if (!path.isAbsolute || path.normalize() != path || !fileName.startsWith(requiredPrefix) || !fileName.endsWith(DEV_BLOB_SUFFIX)) {
            malformed("unexpected dev portal blob filename: $rawPath")
        }
        return path
    }

    private fun verifyDevBlobFileMetadata(
        path: Path,
        expectedSizeBytes: Long,
    ) {
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, NOFOLLOW_LINKS)) {
            malformed("dev portal blob must be a regular non-symlink file: $path")
        }
        val actualSize =
            try {
                Files.size(path)
            } catch (io: IOException) {
                malformed("cannot stat dev portal blob: $path", io)
            }
        if (actualSize != expectedSizeBytes) {
            malformed("dev portal blob size mismatch: expected $expectedSizeBytes, got $actualSize")
        }
        verifyDevBlobPosixOwner(path)
    }

    private fun verifyDevBlobPosixOwner(path: Path) {
        if (!supportsPosix()) return
        val currentUid =
            try {
                PosixPathTrust.currentUid()
            } catch (_: IOException) {
                null
            } catch (_: UnsupportedOperationException) {
                null
            }
        val snap = PosixPathTrust.readSnapshot(path)
        if (snap == null || snap.isSymbolicLink || snap.isDirectory) {
            malformed("dev portal blob metadata check failed: $path")
        }
        if (currentUid != null && snap.uid != currentUid) {
            malformed("dev portal blob owned by unexpected uid ${snap.uid}: $path")
        }
    }

    private fun malformed(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw PortalMalformedPayloadException(message, cause = cause)

    fun deleteQuietly(path: Path) {
        try {
            val _ = Files.deleteIfExists(path)
        } catch (_: IOException) {
            // Best-effort rollback cleanup.
        }
    }

    fun preadWithRetry(
        engine: NativeEngine,
        source: FileDescriptor<*, FdState.Open, FdOwnership>,
        scratch: ManagedSegment,
        length: Long,
        offset: Long,
    ): Int {
        while (true) {
            when (val result = engine.memory.pread(source, scratch, length, offset)) {
                is LinuxNative.SyscallResult.Success -> return result.value.toInt()
                is LinuxNative.SyscallResult.Error -> {
                    if (result.errno == NativeConstants.EINTR) continue
                    result.getOrThrow("pread portal blob memfd")
                }
            }
        }
    }

    fun applyRequiredOutboundSeals(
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

    fun verifySealedMemfd(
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

    fun verifyMemfdStat(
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

    fun writeAllBytes(
        engine: NativeEngine,
        fd: FileDescriptor<*, FdState.Open, FdOwnership>,
        bytes: ByteArray,
    ): Long = writePrefixBytes(engine, fd, bytes, bytes.size)

    fun writePrefixBytes(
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

    fun copyStreamBounded(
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

    fun rejectInlineLimit(limit: Int): Nothing {
        throw PortalCallException("portal blob exceeds inline wire payload limit of $limit bytes", PortalInvocationEvidence.NOT_STARTED)
    }

    fun rejectOverflow(maxBytes: Long): Nothing =
        throw PortalCallException(
            "portal blob exceeds configured limit of $maxBytes bytes",
            PortalInvocationEvidence.NOT_STARTED,
        )
}
