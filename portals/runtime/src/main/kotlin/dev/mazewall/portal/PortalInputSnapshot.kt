package dev.mazewall.portal

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean

/** Explicit, bounded copy of a caller-owned input stream for worker-local reconstruction. */
public class PortalInputSnapshot private constructor(
    private val backing: Backing,
    public val size: Int,
) : AutoCloseable {
    private val closed: AtomicBoolean = AtomicBoolean(false)

    private sealed interface Backing {
        class InMemory(
            val contents: ByteArray,
        ) : Backing

        class Spilled(
            val path: Path,
        ) : Backing
    }

    /**
     * Returns a fresh worker-local view; this never exposes or closes the caller stream.
     * The caller owns the returned stream and must close it, or use [useStream].
     */
    public fun openStream(): InputStream {
        check(!closed.get()) { "portal input snapshot is closed" }
        return when (val current = backing) {
            is Backing.InMemory -> current.contents.inputStream()
            is Backing.Spilled -> Files.newInputStream(current.path)
        }
    }

    public inline fun <T> useStream(block: (InputStream) -> T): T = openStream().use(block)

    public fun bytes(): ByteArray = useStream(InputStream::readBytes)

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        when (val current = backing) {
            is Backing.InMemory -> Unit
            is Backing.Spilled -> Files.deleteIfExists(current.path)
        }
    }

    /**
     * Configuration for [PortalInputSnapshot.capture].
     *
     * Disk spilling via [spillDirectory] is deprecated; prefer [PortalBlob] or
     * `@PortalInputSnapshotAdapter` streams (which target sealed `memfd` transport on Linux).
     */
    public data class Options(
        val maximumBytes: Int,
        val inMemoryThreshold: Int = maximumBytes,
        @property:Deprecated(
            message = "Disk-spilling PortalInputSnapshot options are deprecated; prefer PortalBlob or sealed memfd-backed transport.",
        )
        val spillDirectory: Path? = null,
    ) {
        init {
            require(maximumBytes >= 0) { "portal input snapshot maximumBytes must not be negative" }
            require(inMemoryThreshold in 0..maximumBytes) {
                "portal input snapshot inMemoryThreshold must be between zero and maximumBytes"
            }
        }
    }

    public companion object {
        @JvmStatic
        public fun capture(
            source: InputStream,
            maximumBytes: Int,
        ): PortalInputSnapshot = capture(source, Options(maximumBytes))

        @JvmStatic
        public fun capture(
            source: InputStream,
            options: Options,
        ): PortalInputSnapshot = capture(source, options) { Files.newOutputStream(it) }

        internal fun capture(
            source: InputStream,
            options: Options,
            openSpill: (Path) -> OutputStream,
        ): PortalInputSnapshot {
            val memory = ByteArrayOutputStream(minOf(options.inMemoryThreshold, 8_192))
            var output: OutputStream? = null
            var spill: Path? = null
            var size = 0
            return dev.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    val buffer = ByteArray(8_192)
                    while (true) {
                        val read = source.read(buffer, 0, nextReadLimit(buffer.size, size, options.maximumBytes))
                        if (read < 0) break
                        if (read == 0) continue
                        checkSnapshotLimit(size, read, options.maximumBytes)
                        val spillDirectory = spillDirectoryIfNeeded(output, options, size, read)
                        if (spillDirectory != null) {
                            Files.createDirectories(spillDirectory)
                            spill = Files.createTempFile(spillDirectory, "portal-input-", ".spill")
                            output = openSpill(spill)
                            memory.writeTo(output)
                        }
                        (output ?: memory).write(buffer, 0, read)
                        size += read
                    }
                    val completedSpill = output
                    output = null
                    completedSpill?.close()
                    finishSnapshot(memory, spill, size)
                },
                rollback = {
                    attempt { output?.close() }
                    attempt { spill?.let(Files::deleteIfExists) }
                },
            )
        }

        private fun nextReadLimit(
            bufferSize: Int,
            written: Int,
            maximumBytes: Int,
        ): Int = minOf(bufferSize.toLong(), maximumBytes.toLong() - written.toLong() + 1L).toInt()

        private fun checkSnapshotLimit(
            size: Int,
            read: Int,
            maximumBytes: Int,
        ) {
            if (size > maximumBytes - read) {
                throw PortalCallException(
                    "portal input snapshot exceeds configured limit of $maximumBytes bytes",
                    PortalInvocationEvidence.NOT_STARTED,
                )
            }
        }

        @Suppress("DEPRECATION") // SUPPRESSION-RATIONALE: [legacy-compat] Preserves deprecated disk-spilling option behavior for binary compatibility.
        private fun spillDirectoryIfNeeded(
            output: OutputStream?,
            options: Options,
            size: Int,
            read: Int,
        ): Path? = options.spillDirectory?.takeIf { output == null && size + read > options.inMemoryThreshold }

        private fun finishSnapshot(
            memory: ByteArrayOutputStream,
            spillPath: Path?,
            size: Int,
        ): PortalInputSnapshot =
            if (spillPath == null) {
                PortalInputSnapshot(Backing.InMemory(memory.toByteArray()), size)
            } else {
                PortalInputSnapshot(Backing.Spilled(spillPath), size)
            }
    }
}
