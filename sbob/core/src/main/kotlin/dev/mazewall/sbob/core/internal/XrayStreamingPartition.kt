package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.schema.Sha256
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.Locale
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Streaming entry classification, metadata-only resource retention, native library SHA-256
 * hashing, and `.class` slice spill support shared by strict disk and fallback X-Ray loaders.
 *
 * Scoped strictly to Dependency X-Ray (`XrayArtifactLoader`): its metadata retention filter is
 * intentionally NOT used by `QuarkusFastJarFrameworkAdapter` or `LibrarySbobGenerator`.
 */
internal object XrayStreamingPartition {
    internal const val MAX_METADATA_RESOURCE_BYTES: Long = LoggingConfigAnalyzer.MAX_CONFIG_BYTES.toLong()
    internal const val MANIFEST_PATH = "META-INF/MANIFEST.MF"

    internal class EntryPartition {
        val classBytes = TreeMap<String, ByteArray>()
        val classSlices = TreeMap<String, DiskZipHygieneStreamer.VerifiedZipSlice>()
        val versionedClasses = TreeMap<String, MutableMap<Int, ByteArray>>()
        val resources = TreeMap<String, MutableList<ByteArray>>()
        val nativeLibs = mutableListOf<ClasspathUniverse.NativeLibraryEntry>()
        val mrVersions = TreeSet<Int>()
        val badClassWitnesses = mutableListOf<String>()
        val oversizedMetadataPaths = mutableListOf<String>()
        var manifestOversized: Boolean = false
        var rootModuleInfo: Pair<String?, String?>? = null
        val versionedModuleInfos = TreeMap<Int, Pair<String?, String?>>()
        var inlineClassBytes: Long = 0L
        var spilledClasses: Boolean = false
        var hasNonMetaRootClass: Boolean = false
        var hasMrClass: Boolean = false
    }

    internal fun isRetainedMetadataPath(entryPath: String): Boolean {
        val fileName = entryPath.substringAfterLast('/').lowercase(Locale.ROOT)
        return entryPath.startsWith("META-INF/") ||
            fileName.startsWith("logback") ||
            fileName.startsWith("log4j2") ||
            fileName == "logging.properties" ||
            fileName.endsWith(".properties") ||
            fileName.endsWith(".xml") ||
            fileName.endsWith(".yaml") ||
            fileName.endsWith(".yml") ||
            fileName.endsWith(".json")
    }

    internal fun isRetainedMetadataResource(
        entryPath: String,
        uncompressedSize: Long,
    ): Boolean = uncompressedSize <= MAX_METADATA_RESOURCE_BYTES && isRetainedMetadataPath(entryPath)

    internal fun recordRootClass(
        rawName: String,
        bytes: ByteArray,
        slice: DiskZipHygieneStreamer.VerifiedZipSlice?,
        effectiveOuterPrefixes: List<String>,
        ctx: XrayArtifactLoader.LoadContext,
        partition: EntryPartition,
    ) {
        val stripped = effectiveOuterPrefixes.firstOrNull { rawName.startsWith(it) }?.let { rawName.removePrefix(it) } ?: rawName
        val internal = stripped.dropLast(".class".length)
        if (!XrayClassfileValidator.validateClassfile(bytes, internal, ctx.hostJdkFeature, partition.badClassWitnesses, rawName)) {
            return
        }
        partition.hasNonMetaRootClass = true
        if (slice != null) {
            partition.classSlices[internal] = slice
        }
        if (partition.spilledClasses) {
            return
        }
        val entrySize = bytes.size.toLong()
        val exceedsPerUnit = partition.inlineClassBytes + entrySize > DiskBackedClassByteMap.INLINE_CLASS_BYTES_THRESHOLD
        val exceedsAggregate = ctx.totalInlineClassBytes + partition.inlineClassBytes + entrySize > ctx.budgets.maxAggregateInlineClassBytes
        if (slice != null && (exceedsPerUnit || exceedsAggregate)) {
            partition.spilledClasses = true
            partition.classBytes.clear()
            partition.inlineClassBytes = 0L
        } else {
            partition.classBytes[internal] = bytes
            partition.inlineClassBytes += entrySize
        }
    }

    internal fun ingestNonClassStream(
        rawName: String,
        stream: InputStream,
        knownSize: Long,
        partition: EntryPartition,
    ): Long {
        val probe = readHeaderProbe(stream, knownSize)
        val header = probe.bytes
        val effectiveTotal: Long? =
            when {
                knownSize >= 0L -> knownSize
                probe.eof -> header.size.toLong()
                else -> null
            }
        return when {
            NativeLibraryClassifier.isXrayNativeLibraryHeader(rawName, header, effectiveTotal) -> {
                val digest = MessageDigest.getInstance("SHA-256")
                digest.update(header)
                val tail = if (probe.eof) 0L else hashRemaining(stream, digest)
                partition.nativeLibs.add(ClasspathUniverse.NativeLibraryEntry(rawName, Sha256.encodeHex(digest.digest())))
                header.size.toLong() + tail
            }
            isRetainedMetadataPath(rawName) && (knownSize < 0L || knownSize <= MAX_METADATA_RESOURCE_BYTES) ->
                ingestMetadataRemainder(rawName, header, probe.eof, stream, partition)
            isRetainedMetadataPath(rawName) -> {
                recordOversizedMetadata(rawName, partition)
                header.size.toLong() + if (probe.eof) 0L else drainRemaining(stream)
            }
            else -> header.size.toLong() + if (probe.eof) 0L else drainRemaining(stream)
        }
    }

    internal fun ingestNonClassBytes(
        rawName: String,
        bytes: ByteArray,
        partition: EntryPartition,
    ) {
        when {
            NativeLibraryClassifier.isXrayNativeLibraryEntry(rawName, bytes) ->
                partition.nativeLibs.add(ClasspathUniverse.NativeLibraryEntry(rawName, Sha256.hex(bytes)))
            isRetainedMetadataResource(rawName, bytes.size.toLong()) ->
                partition.resources.computeIfAbsent(rawName) { mutableListOf() }.add(bytes)
            isRetainedMetadataPath(rawName) -> recordOversizedMetadata(rawName, partition)
        }
    }

    internal fun readStreamBounded(
        stream: InputStream,
        maxBytes: Long,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(DiskZipHygieneStreamer.STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            total += read
            if (total > maxBytes) {
                ZipHygieneScanner.failBudget("Streamed ZIP entry exceeded limit ($maxBytes bytes)")
            }
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    private fun recordOversizedMetadata(
        rawName: String,
        partition: EntryPartition,
    ) {
        partition.oversizedMetadataPaths.add(rawName)
        if (rawName == MANIFEST_PATH) {
            partition.manifestOversized = true
        }
    }

    private data class ProbeResult(
        val bytes: ByteArray,
        val eof: Boolean,
    )

    private fun readHeaderProbe(
        stream: InputStream,
        knownSize: Long,
    ): ProbeResult {
        val cap =
            if (knownSize >= 0L) {
                minOf(knownSize, NativeLibraryClassifier.HEADER_PROBE_BYTES.toLong()).toInt()
            } else {
                NativeLibraryClassifier.HEADER_PROBE_BYTES
            }
        if (cap == 0) {
            if (knownSize == 0L && stream.read() != -1) {
                ZipHygieneScanner.failIntegrity("Streamed ZIP entry exceeded declared size (0 bytes)")
            }
            return ProbeResult(ByteArray(0), eof = knownSize == 0L)
        }
        val buf = ByteArray(cap)
        var offset = 0
        var hitEof = false
        while (offset < cap) {
            val read = stream.read(buf, offset, cap - offset)
            if (read < 0) {
                hitEof = true
                break
            }
            offset += read
        }
        val header = if (offset == buf.size) buf else buf.copyOf(offset)
        val confirmedEof = confirmProbeEof(stream, knownSize, offset, hitEof)
        return ProbeResult(header, confirmedEof)
    }

    private fun confirmProbeEof(
        stream: InputStream,
        knownSize: Long,
        offset: Int,
        hitEof: Boolean,
    ): Boolean =
        when {
            hitEof -> true
            knownSize >= 0L && offset.toLong() == knownSize -> {
                // Issue one trailing read so strict verified streams finalize CRC-32 on pass 1.
                if (stream.read() != -1) {
                    ZipHygieneScanner.failIntegrity("Streamed ZIP entry exceeded declared size ($knownSize bytes)")
                }
                true
            }
            else -> false
        }

    private fun ingestMetadataRemainder(
        rawName: String,
        header: ByteArray,
        eof: Boolean,
        stream: InputStream,
        partition: EntryPartition,
    ): Long {
        if (eof) {
            partition.resources.computeIfAbsent(rawName) { mutableListOf() }.add(header)
            return header.size.toLong()
        }
        var baos: ByteArrayOutputStream? = ByteArrayOutputStream(header.size)
        baos?.write(header)
        val buf = ByteArray(DiskZipHygieneStreamer.STREAM_BUFFER_BYTES)
        var total = header.size.toLong()
        var dropped = false
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            total += read
            if (!dropped && total <= MAX_METADATA_RESOURCE_BYTES) {
                baos?.write(buf, 0, read)
            } else if (!dropped) {
                dropped = true
                baos?.reset()
                baos = null
            }
        }
        if (dropped || baos == null) {
            recordOversizedMetadata(rawName, partition)
        } else {
            partition.resources.computeIfAbsent(rawName) { mutableListOf() }.add(baos.toByteArray())
        }
        return total
    }

    private fun hashRemaining(
        stream: InputStream,
        digest: MessageDigest,
    ): Long {
        val buf = ByteArray(DiskZipHygieneStreamer.STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            if (read > 0) {
                digest.update(buf, 0, read)
                total += read
            }
        }
        return total
    }

    private fun drainRemaining(stream: InputStream): Long {
        val buf = ByteArray(DiskZipHygieneStreamer.STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            total += read
        }
        return total
    }
}
