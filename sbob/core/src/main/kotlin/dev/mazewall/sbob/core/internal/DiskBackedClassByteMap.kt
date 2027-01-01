package dev.mazewall.sbob.core.internal

import java.nio.file.Path
import java.util.Collections
import java.util.NavigableMap

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Stateless disk-backed `Map<String, ByteArray>` over verified ZIP `.class` slices.
 * Re-opens the archive via positional [DiskZipHygieneStreamer.readVerifiedSliceBytes] on every
 * read and re-verifies exact length, DEFLATE trailer, and CRC-32 so disk TOCTOU mutations fail closed.
 */
internal class DiskBackedClassByteMap(
    private val archivePath: Path,
    private val slices: NavigableMap<String, DiskZipHygieneStreamer.VerifiedZipSlice>,
    private val sourceLabel: String = archivePath.toString(),
) : AbstractMap<String, ByteArray>() {
    override val size: Int
        get() = slices.size

    override val keys: Set<String>
        get() = Collections.unmodifiableSet(slices.keys)

    override fun containsKey(key: String): Boolean = slices.containsKey(key)

    override fun get(key: String): ByteArray? =
        slices[key]?.let { slice ->
            DiskZipHygieneStreamer.readVerifiedSliceBytes(archivePath, slice, sourceLabel, chunkSize = SINGLE_CLASS_CHUNK_BYTES)
        }

    override val entries: Set<Map.Entry<String, ByteArray>>
        get() =
            object : AbstractSet<Map.Entry<String, ByteArray>>() {
                override val size: Int
                    get() = slices.size

                override fun iterator(): Iterator<Map.Entry<String, ByteArray>> {
                    val delegate = slices.entries.iterator()
                    return object : Iterator<Map.Entry<String, ByteArray>> {
                        override fun hasNext(): Boolean = delegate.hasNext()

                        override fun next(): Map.Entry<String, ByteArray> {
                            if (!delegate.hasNext()) {
                                throw NoSuchElementException("No more verified slices in $sourceLabel")
                            }
                            val entry = delegate.next()
                            val bytes =
                                DiskZipHygieneStreamer.readVerifiedSliceBytes(
                                    archivePath,
                                    entry.value,
                                    sourceLabel,
                                    chunkSize = SINGLE_CLASS_CHUNK_BYTES,
                                )
                            return java.util.AbstractMap.SimpleImmutableEntry(entry.key, bytes)
                        }
                    }
                }
            }

    companion object {
        internal const val INLINE_CLASS_BYTES_THRESHOLD: Long = 32L * 1024L * 1024L
        internal const val AGGREGATE_INLINE_CLASS_BYTES_THRESHOLD: Long = 32L * 1024L * 1024L
        internal const val SINGLE_CLASS_CHUNK_BYTES: Int = 8 * 1024
    }
}
