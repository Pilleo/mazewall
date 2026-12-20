package io.mazewall.portal

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Path

/** Explicit, bounded copy of a caller-owned input stream for worker-local reconstruction. */
public class PortalInputSnapshot private constructor(
    private val backing: Backing,
    public val size: Int,
) : AutoCloseable {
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
    public fun openStream(): InputStream =
        when (val current = backing) {
            is Backing.InMemory -> current.contents.inputStream()
            is Backing.Spilled -> Files.newInputStream(current.path)
        }

    public inline fun <T> useStream(block: (InputStream) -> T): T = openStream().use(block)

    public fun bytes(): ByteArray = useStream(InputStream::readBytes)

    override fun close() {
        when (val current = backing) {
            is Backing.InMemory -> Unit
            is Backing.Spilled -> Files.deleteIfExists(current.path)
        }
    }

    public data class Options(
        val maximumBytes: Int,
        val inMemoryThreshold: Int = maximumBytes,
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
            return io.mazewall.platform.fd.ResourceRetirement.runWithFailureRollback(
                action = {
                    val buffer = ByteArray(8_192)
                    while (true) {
                        val read = source.read(buffer)
                        if (read < 0) break
                        if (read == 0) continue
                        require(size <= options.maximumBytes - read) {
                            "portal input snapshot exceeds configured limit of ${options.maximumBytes} bytes"
                        }
                        if (output == null && options.spillDirectory != null && size + read > options.inMemoryThreshold) {
                            Files.createDirectories(options.spillDirectory)
                            spill = Files.createTempFile(options.spillDirectory, "portal-input-", ".spill")
                            output = openSpill(spill)
                            memory.writeTo(output)
                        }
                        (output ?: memory).write(buffer, 0, read)
                        size += read
                    }
                    val completedSpill = output
                    output = null
                    completedSpill?.close()
                    val completedSpillPath = spill
                    if (completedSpillPath == null) {
                        PortalInputSnapshot(Backing.InMemory(memory.toByteArray()), size)
                    } else {
                        PortalInputSnapshot(Backing.Spilled(completedSpillPath), size)
                    }
                },
                rollback = {
                    attempt { output?.close() }
                    attempt { spill?.let(Files::deleteIfExists) }
                },
            )
        }
    }
}
