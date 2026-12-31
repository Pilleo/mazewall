package dev.mazewall.sbob.core.internal

import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object OciLayerApplier {
    private class CountingInputStream(
        private val delegate: InputStream,
        private val maxBytes: Long,
        private val label: String,
    ) : InputStream() {
        var bytesRead: Long = 0L
            private set

        private fun addBytes(count: Long) {
            if (count > maxBytes - bytesRead) {
                throw OciImageReader.failPackaging("Decompressed layer exceeded aggregate budget ($maxBytes bytes) while reading $label")
            }
            bytesRead += count
        }

        override fun read(): Int {
            val b = delegate.read()
            if (b >= 0) addBytes(1L)
            return b
        }

        override fun read(
            b: ByteArray,
            off: Int,
            len: Int,
        ): Int {
            val n = delegate.read(b, off, len)
            if (n > 0) addBytes(n.toLong())
            return n
        }
    }

    fun applyAllLayers(
        selected: OciManifestSelector.SelectedManifest,
        source: OciManifestSelector.ArchiveBlobSource,
        imagePath: Path,
        budgets: OciImageReader.StagingBudgets,
        rootfs: OciImageReader.VirtualRootfs,
    ) {
        val lastOccurrence = selected.layerPaths.withIndex().associate { (i, path) -> path to i }
        val verifiedDigests = HashSet<String>()
        var totalDecompressedBytes = 0L
        for ((idx, layerPath) in selected.layerPaths.withIndex()) {
            if (!source.exists(layerPath)) {
                throw OciImageReader.failPackaging("Missing image layer '$layerPath' referenced by manifest in $imagePath")
            }
            val expectedDigest = selected.layerDigests.getOrNull(idx)
            if (expectedDigest != null && verifiedDigests.add("$layerPath=$expectedDigest")) {
                OciManifestSelector.verifyStreamBlobDigest(source, layerPath, expectedDigest, budgets.outerMaxEntryBytes, imagePath.toString())
            }
            val remainingTotal = (budgets.maxTotalLayerDecompressedBytes - totalDecompressedBytes).coerceAtLeast(0L)
            val perLayerLimit = minOf(budgets.maxLayerDecompressedBytes, remainingTotal)
            val layerLabel = "$imagePath:$layerPath"
            source.openStream(layerPath).use { raw ->
                PosixTarReader.openTarStream(raw, layerLabel).use { tarStream ->
                    // SUPPRESSION-RATIONALE: [ownership] CountingInputStream wraps tarStream which is closed by the enclosing use block.
                    @Suppress("MissingUseCall")
                    val counting = CountingInputStream(tarStream, perLayerLimit, layerLabel)
                    applyLayer(counting, layerLabel, rootfs, budgets.innerMaxEntryBytes, perLayerLimit)
                    totalDecompressedBytes += counting.bytesRead
                }
            }
            if (idx == lastOccurrence[layerPath]) {
                source.deleteIfStaged(layerPath)
            }
        }
    }

    private class LayerTracker {
        val paths = HashSet<String>()
    }

    private fun applyLayer(
        tarStream: InputStream,
        layerLabel: String,
        rootfs: OciImageReader.VirtualRootfs,
        maxEntryBytes: Long,
        maxTotalStreamBytes: Long,
    ) {
        val tracker = LayerTracker()
        PosixTarReader.readEntries(tarStream, layerLabel, maxEntryBytes, maxTotalStreamBytes = maxTotalStreamBytes) { header, entryStream ->
            applyLayerEntry(header, entryStream, layerLabel, rootfs, tracker)
        }
    }

    private fun applyLayerEntry(
        header: PosixTarReader.TarEntryHeader,
        entryStream: InputStream,
        layerLabel: String,
        rootfs: OciImageReader.VirtualRootfs,
        tracker: LayerTracker,
    ) {
        val rawPath = header.path
        if (rawPath.isEmpty()) return
        val path = resolveLayerEntryParent(rootfs, rawPath) ?: return
        val dirPrefix = path.substringBeforeLast('/', "")
        val fileName = path.substringAfterLast('/')
        when {
            fileName == OciImageReader.OPAQUE_WHITEOUT -> rootfs.applyWhiteout(dirPrefix, targetName = null, tracker.paths)
            fileName.startsWith(OciImageReader.WHITEOUT_PREFIX) -> rootfs.applyWhiteout(dirPrefix, fileName.removePrefix(OciImageReader.WHITEOUT_PREFIX), tracker.paths)
            header.typeFlag == PosixTarReader.TYPE_DIR -> {
                rootfs.removeAt(path)
                tracker.paths.add(path)
            }
            header.isSymlink -> {
                rootfs.removeAtAndDescendants(path)
                rootfs.ensureTrackedPathBudget(path)
                header.linkName?.let { rootfs.virtualSymlinks[path] = it }
                tracker.paths.add(path)
            }
            header.isHardlink -> {
                applyHardlink(rootfs, path, header.linkName, layerLabel)
                tracker.paths.add(path)
            }
            header.isRegularFile -> applyLayerRegularFile(rootfs, path, fileName, header.size, entryStream, layerLabel, tracker)
        }
    }

    private fun resolveLayerEntryParent(
        rootfs: OciImageReader.VirtualRootfs,
        rawPath: String,
    ): String? {
        val parent = rawPath.substringBeforeLast('/', "")
        if (parent.isEmpty()) return rawPath
        val fileName = rawPath.substringAfterLast('/')
        return when (val res = OciPathResolver.resolveVirtualPath(rootfs, "/$parent")) {
            is OciImageReader.SymlinkResult.Resolved -> if (res.virtualPath.isEmpty()) fileName else "${res.virtualPath}/$fileName"
            is OciImageReader.SymlinkResult.Broken -> {
                if (OciImageConfigParser.isJvmArtifactPath(rawPath)) {
                    rootfs.layerGapsByPath[rawPath] = OciImageConfigParser.brokenJvmSymlinkGap("/$rawPath", res.reason)
                }
                null
            }
            is OciImageReader.SymlinkResult.Escaped -> {
                if (OciImageConfigParser.isJvmArtifactPath(rawPath)) {
                    rootfs.layerGapsByPath[rawPath] =
                        OciImageConfigParser.brokenJvmSymlinkGap("/$rawPath", "Parent symlink escapes image root to '${res.target}'")
                }
                null
            }
        }
    }

    private fun applyHardlink(
        rootfs: OciImageReader.VirtualRootfs,
        path: String,
        linkName: String?,
        layerLabel: String,
    ) {
        rootfs.removeAtAndDescendants(path)
        val rawTarget = linkName?.let { PosixTarReader.normalizeVirtualPath(it, layerLabel) }
        val target = rawTarget?.let { resolveLayerEntryParent(rootfs, it) }
        rootfs.ensureTrackedPathBudget(path)
        when {
            target != null && target in rootfs.virtualFiles -> rootfs.virtualFiles[path] = rootfs.virtualFiles.getValue(target)
            target != null && target in rootfs.virtualMarkers -> rootfs.virtualMarkers.add(path)
            target != null && target in rootfs.nonJvmPaths -> {
                rootfs.nonJvmPaths.add(path)
                if (OciImageConfigParser.isJvmArtifactPath(path)) {
                    rootfs.layerGapsByPath[path] = OciImageConfigParser.brokenJvmSymlinkGap("/$path", "Hardlink target '/$target' is non-JVM or un-staged")
                }
            }
            OciImageConfigParser.isJvmArtifactPath(path) ->
                rootfs.layerGapsByPath[path] = OciImageConfigParser.brokenJvmSymlinkGap("/$path", "Hardlink target '${linkName.orEmpty()}' does not exist in image")
        }
    }

    private fun applyLayerRegularFile(
        rootfs: OciImageReader.VirtualRootfs,
        path: String,
        fileName: String,
        entrySize: Long,
        entryStream: InputStream,
        layerLabel: String,
        tracker: LayerTracker,
    ) {
        rootfs.removeAtAndDescendants(path)
        rootfs.ensureTrackedPathBudget(path)
        tracker.paths.add(path)
        when {
            path == "lib/modules" || path.endsWith("/lib/modules") ->
                if (hasJimageMagic(entryStream)) rootfs.virtualMarkers.add(path) else rootfs.nonJvmPaths.add(path)
            (path.contains("/jmods/") || path.startsWith("jmods/")) && path.endsWith(".jmod", ignoreCase = true) -> {
                rootfs.jmodFiles.add(path)
                rootfs.nonJvmPaths.add(path)
            }
            OciImageConfigParser.isJvmArtifactPath(path) || (fileName == "release" && entrySize <= OciImageReader.MAX_RELEASE_FILE_BYTES) -> {
                val dest = rootfs.allocateStageFile()
                val remaining = rootfs.budgets.maxStagedJvmBytes - rootfs.stagedJvmBytes
                val written = copyBounded(entryStream, dest, remaining, "$layerLabel:$path")
                rootfs.recordStagedBytes(written, "$layerLabel:$path")
                rootfs.virtualFiles[path] = dest
            }
            else -> rootfs.nonJvmPaths.add(path)
        }
    }

    fun hasJimageMagic(file: Path): Boolean =
        try {
            Files.newInputStream(file).use(::hasJimageMagic)
        } catch (_: IOException) {
            false
        }

    private fun hasJimageMagic(stream: InputStream): Boolean {
        val header = ByteArray(OciImageReader.JIMAGE_MAGIC_LEN)
        var read = 0
        while (read < OciImageReader.JIMAGE_MAGIC_LEN) {
            val n = stream.read(header, read, OciImageReader.JIMAGE_MAGIC_LEN - read)
            if (n < 0) return false
            read += n
        }
        return header.contentEquals(OciImageReader.jimageMagicBe) || header.contentEquals(OciImageReader.jimageMagicLe)
    }

    fun copyBounded(
        input: InputStream,
        dest: Path,
        maxBytes: Long,
        label: String,
    ): Long {
        if (maxBytes < 0L) throw OciImageReader.failPackaging("Staging budget exceeded while copying $label")
        var total = 0L
        val buf = ByteArray(OciImageReader.STREAM_BUFFER_BYTES)
        Files.newOutputStream(dest).use { out ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    Files.deleteIfExists(dest)
                    throw OciImageReader.failPackaging("Staging budget exceeded while copying $label (limit $maxBytes bytes)")
                }
                out.write(buf, 0, n)
            }
        }
        return total
    }
}
