package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayImageContext
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Pure-JDK reader for Docker archives (`docker save`), OCI Image Layout directories/tarballs,
 * and unpacked container root filesystems with whiteout handling, JDK 8/9-25 root skipping,
 * chroot-relative symlink resolution, and strict staging budgets.
 */
internal object OciImageReader {
    const val OUTER_MAX_ENTRY_BYTES: Long = 4L * 1024L * 1024L * 1024L
    const val INNER_MAX_ENTRY_BYTES: Long = 512L * 1024L * 1024L
    const val MAX_METADATA_BYTES: Long = 16L * 1024L * 1024L
    const val MAX_IMAGE_STAGING_BYTES: Long = 2L * 1024L * 1024L * 1024L
    const val MAX_STAGED_JVM_BYTES: Long = 1L * 1024L * 1024L * 1024L
    const val MAX_LAYER_DECOMPRESSED_BYTES: Long = 2L * 1024L * 1024L * 1024L
    const val MAX_IMAGE_LAYERS: Int = 512
    const val MAX_TOTAL_LAYER_DECOMPRESSED_BYTES: Long = 4L * 1024L * 1024L * 1024L
    const val MAX_TOTAL_TRACKED_PATHS: Int = 500_000
    internal const val MAX_RELEASE_FILE_BYTES: Long = 64L * 1024L
    internal const val OPAQUE_WHITEOUT = ".wh..wh..opq"
    internal const val WHITEOUT_PREFIX = ".wh."
    internal const val STREAM_BUFFER_BYTES = 8192
    internal const val JIMAGE_MAGIC_LEN = 4
    internal val jimageMagicBe = byteArrayOf(0xCA.toByte(), 0xFE.toByte(), 0xDA.toByte(), 0xDA.toByte())
    internal val jimageMagicLe = byteArrayOf(0xDA.toByte(), 0xDA.toByte(), 0xFE.toByte(), 0xCA.toByte())
    private val javaVersionRegex = Regex("""JAVA_VERSION\s*=\s*"?(\d+)(?:\.(\d+))?""")
    private val jdk8RuntimeRelPaths =
        setOf(
            "jre/lib/rt.jar",
            "jre/lib/resources.jar",
            "jre/lib/jsse.jar",
            "jre/lib/jce.jar",
            "jre/lib/charsets.jar",
            "jre/lib/jfr.jar",
            "lib/rt.jar",
            "lib/resources.jar",
            "lib/jsse.jar",
            "lib/jce.jar",
            "lib/charsets.jar",
            "lib/jfr.jar",
            "lib/tools.jar",
        )

    private data class FinalizedScanData(
        val imageContext: XrayImageContext,
        val jvmArtifacts: List<StagedJvmFile>,
        val launchJarLocation: String?,
        val guaranteeGaps: List<XrayGuaranteeGap>,
    )

    internal data class StagedJvmFile(
        val virtualPath: String,
        val hostFile: Path,
        val forceIncluded: Boolean = false,
    )

    internal class StagedImageScan(
        val imageContext: XrayImageContext,
        val jvmArtifacts: List<StagedJvmFile>,
        val launchJarLocation: String?,
        val guaranteeGaps: List<XrayGuaranteeGap>,
        private val tempDir: Path?,
    ) : AutoCloseable {
        override fun close() {
            if (tempDir != null && Files.exists(tempDir)) deleteRecursivelyQuietly(tempDir)
        }
    }

    internal data class StagingBudgets(
        val outerMaxEntryBytes: Long = OUTER_MAX_ENTRY_BYTES,
        val innerMaxEntryBytes: Long = INNER_MAX_ENTRY_BYTES,
        val maxImageStagingBytes: Long = MAX_IMAGE_STAGING_BYTES,
        val maxStagedJvmBytes: Long = MAX_STAGED_JVM_BYTES,
        val maxMetadataBytes: Long = MAX_METADATA_BYTES,
        val maxLayerDecompressedBytes: Long = MAX_LAYER_DECOMPRESSED_BYTES,
        val maxImageLayers: Int = MAX_IMAGE_LAYERS,
        val maxTotalLayerDecompressedBytes: Long = MAX_TOTAL_LAYER_DECOMPRESSED_BYTES,
        val maxTotalTrackedPaths: Int = MAX_TOTAL_TRACKED_PATHS,
    )

    internal sealed interface SymlinkResult {
        data class Resolved(
            val virtualPath: String,
        ) : SymlinkResult

        data class Broken(
            val reason: String,
        ) : SymlinkResult

        data class Escaped(
            val target: String,
        ) : SymlinkResult
    }

    internal class VirtualRootfs(
        val tempDir: Path?,
        val budgets: StagingBudgets,
    ) {
        val virtualFiles = TreeMap<String, Path>()
        val virtualMarkers = TreeSet<String>()
        val virtualSymlinks = TreeMap<String, String>()
        val nonJvmPaths = HashSet<String>()
        val jmodFiles = TreeSet<String>()
        val layerGapsByPath = LinkedHashMap<String, XrayGuaranteeGap>()
        var stagedJvmBytes: Long = 0L
        private var nextId = 0L

        fun trackedPathCount(): Int = virtualFiles.size + virtualMarkers.size + virtualSymlinks.size + nonJvmPaths.size

        fun ensureTrackedPathBudget(path: String) {
            if (path in virtualFiles || path in virtualMarkers || path in virtualSymlinks || path in nonJvmPaths) return
            if (trackedPathCount() >= budgets.maxTotalTrackedPaths) {
                throw failPackaging("Tracked image path count exceeded budget (${budgets.maxTotalTrackedPaths}) at '$path'")
            }
        }

        fun applyWhiteout(
            dirPrefix: String,
            targetName: String?,
            excludePaths: Set<String>,
        ) {
            val predicate = buildWhiteoutPredicate(dirPrefix, targetName, excludePaths)
            removeMatching(virtualFiles.keys, predicate)
            removeMatching(virtualMarkers, predicate)
            removeMatching(virtualSymlinks.keys, predicate)
            removeMatching(nonJvmPaths, predicate)
            removeMatching(jmodFiles, predicate)
            removeMatching(layerGapsByPath.keys, predicate)
        }

        private fun buildWhiteoutPredicate(
            dirPrefix: String,
            targetName: String?,
            excludePaths: Set<String>,
        ): (String) -> Boolean {
            if (targetName == null) {
                val prefix = if (dirPrefix.isEmpty()) "" else "$dirPrefix/"
                return { key -> (prefix.isEmpty() || key.startsWith(prefix)) && key !in excludePaths }
            }
            val target = if (dirPrefix.isEmpty()) targetName else "$dirPrefix/$targetName"
            val subPrefix = "$target/"
            return { key -> (key == target || key.startsWith(subPrefix)) && key !in excludePaths }
        }

        fun removeAt(path: String) {
            virtualFiles.remove(path)
            virtualMarkers.remove(path)
            virtualSymlinks.remove(path)
            nonJvmPaths.remove(path)
            jmodFiles.remove(path)
            layerGapsByPath.remove(path)
        }

        fun removeAtAndDescendants(path: String) {
            val subPrefix = "$path/"
            val predicate: (String) -> Boolean = { key -> key == path || key.startsWith(subPrefix) }
            removeMatching(virtualFiles.keys, predicate)
            removeMatching(virtualMarkers, predicate)
            removeMatching(virtualSymlinks.keys, predicate)
            removeMatching(nonJvmPaths, predicate)
            removeMatching(jmodFiles, predicate)
            removeMatching(layerGapsByPath.keys, predicate)
        }

        fun allocateStageFile(): Path {
            val dir = requireNotNull(tempDir) { "Temp dir required for tar layer staging" }
            nextId++
            return dir.resolve("jvm-$nextId.bin")
        }

        fun recordStagedBytes(
            added: Long,
            label: String,
        ) {
            if (added < 0L || added > budgets.maxStagedJvmBytes - stagedJvmBytes) {
                throw failPackaging("Staged JVM artifacts exceeded budget (${budgets.maxStagedJvmBytes} bytes) while reading $label")
            }
            stagedJvmBytes += added
        }

        private fun removeMatching(
            keys: MutableCollection<String>,
            predicate: (String) -> Boolean,
        ) {
            val iter = keys.iterator()
            while (iter.hasNext()) {
                if (predicate(iter.next())) iter.remove()
            }
        }
    }

    /** Reads a Docker archive, OCI layout tar/tar.gz, or OCI layout directory into a scoped [StagedImageScan]. */
    fun readImage(
        imagePath: Path,
        platform: String? = null,
        imageTag: String? = null,
        budgets: StagingBudgets = StagingBudgets(),
    ): StagedImageScan {
        if (!Files.exists(imagePath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Image path does not exist: $imagePath")
        }
        val tempDir = Files.createTempDirectory("sbob-xray-")
        var ready: FinalizedScanData? = null
        try {
            ready = readImageIntoTemp(imagePath, platform, imageTag, budgets, tempDir)
        } catch (ex: IOException) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Failed to read image '$imagePath': ${ex.message.orEmpty()}",
                cause = ex,
            )
        } finally {
            if (ready == null) deleteRecursivelyQuietly(tempDir)
        }
        return StagedImageScan(ready.imageContext, ready.jvmArtifacts, ready.launchJarLocation, ready.guaranteeGaps, tempDir)
    }

    private fun readImageIntoTemp(
        imagePath: Path,
        platform: String?,
        imageTag: String?,
        budgets: StagingBudgets,
        tempDir: Path,
    ): FinalizedScanData {
        val source =
            if (Files.isDirectory(imagePath)) {
                openOciDirectorySource(imagePath)
            } else {
                stageArchiveTar(imagePath, tempDir, budgets)
            }
        val selected = OciManifestSelector.selectManifest(source, platform, imageTag, budgets.maxMetadataBytes, imagePath.toString())
        if (selected.layerPaths.size > budgets.maxImageLayers) {
            throw failPackaging("Image layer count (${selected.layerPaths.size}) exceeds limit (${budgets.maxImageLayers}) in $imagePath")
        }
        val parsedConfig =
            OciImageConfigParser.parse(
                jsonText = selected.configJson,
                imageFormat = selected.imageFormat,
                platform = selected.platform,
                imageDigest = selected.digest,
            )
        val rootfs = VirtualRootfs(tempDir = tempDir, budgets = budgets)
        OciLayerApplier.applyAllLayers(selected, source, imagePath, budgets, rootfs)
        return finalizeScan(rootfs, parsedConfig)
    }

    /** Reads an already-unpacked container root filesystem directory without following host-escaping symlinks. */
    fun readRootfsDir(
        rootfsDir: Path,
        budgets: StagingBudgets = StagingBudgets(),
    ): StagedImageScan {
        if (!Files.isDirectory(rootfsDir)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Rootfs directory does not exist: $rootfsDir")
        }
        val rootAbs = rootfsDir.toAbsolutePath().normalize()
        val rootfs = VirtualRootfs(tempDir = null, budgets = budgets)
        Files.walkFileTree(
            rootAbs,
            object : SimpleFileVisitor<Path>() {
                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    val rel = rootAbs.relativize(file).toString().replace('\\', '/')
                    if (rel.isNotEmpty()) {
                        when {
                            attrs.isSymbolicLink -> recordRootfsSymlink(rootfs, rel, file)
                            attrs.isRegularFile -> recordRootfsFile(rootfs, rel, file)
                        }
                    }
                    return FileVisitResult.CONTINUE
                }

                override fun visitFileFailed(
                    file: Path,
                    exc: IOException,
                ): FileVisitResult {
                    val rel = rootAbs.relativize(file).toString().replace('\\', '/')
                    rootfs.layerGapsByPath[rel] =
                        OciImageConfigParser.brokenJvmSymlinkGap("/$rel", "Unreadable path during rootfs scan: ${exc.javaClass.simpleName}")
                    return FileVisitResult.CONTINUE
                }
            },
        )
        val context = XrayImageContext(imageFormat = "rootfs-dir", runsAsRoot = false)
        val emptyConfig = OciImageConfigParser.ParsedImageConfig(context, emptyList(), emptyList(), emptyList(), null)
        val data = finalizeScan(rootfs, emptyConfig)
        return StagedImageScan(data.imageContext, data.jvmArtifacts, data.launchJarLocation, data.guaranteeGaps, tempDir = null)
    }

    private fun recordRootfsSymlink(
        rootfs: VirtualRootfs,
        rel: String,
        file: Path,
    ) {
        try {
            rootfs.ensureTrackedPathBudget(rel)
            rootfs.virtualSymlinks[rel] = Files.readSymbolicLink(file).toString()
        } catch (ex: IOException) {
            rootfs.layerGapsByPath[rel] = OciImageConfigParser.brokenJvmSymlinkGap("/$rel", "Unreadable symlink: ${ex.javaClass.simpleName}")
        }
    }

    private fun recordRootfsFile(
        rootfs: VirtualRootfs,
        rel: String,
        hostFile: Path,
    ) {
        val fileName = rel.substringAfterLast('/')
        rootfs.ensureTrackedPathBudget(rel)
        when {
            rel == "lib/modules" || rel.endsWith("/lib/modules") ->
                if (OciLayerApplier.hasJimageMagic(hostFile)) rootfs.virtualMarkers.add(rel) else rootfs.nonJvmPaths.add(rel)
            (rel.contains("/jmods/") || rel.startsWith("jmods/")) && rel.endsWith(".jmod", ignoreCase = true) -> {
                rootfs.jmodFiles.add(rel)
                rootfs.nonJvmPaths.add(rel)
            }
            OciImageConfigParser.isJvmArtifactPath(rel) || fileName == "release" -> rootfs.virtualFiles[rel] = hostFile
            else -> rootfs.nonJvmPaths.add(rel)
        }
    }

    private fun openOciDirectorySource(ociDir: Path): OciManifestSelector.ArchiveBlobSource {
        val rootAbs = ociDir.toAbsolutePath().normalize()
        val realRoot = ociDir.toRealPath()
        val resolveSafe: (String) -> Path = { path ->
            val normalized = PosixTarReader.normalizeVirtualPath(path, ociDir.toString())
            val resolved = rootAbs.resolve(normalized).normalize()
            if (!resolved.startsWith(rootAbs)) throw failPackaging("Path escapes OCI layout directory: $path")
            verifyNoSymlinkEscape(rootAbs, realRoot, normalized, path)
            resolved
        }
        val ociLayout = resolveSafe("oci-layout")
        val indexJson = resolveSafe("index.json")
        if (!Files.isRegularFile(ociLayout, LinkOption.NOFOLLOW_LINKS) || !Files.isRegularFile(indexJson, LinkOption.NOFOLLOW_LINKS)) {
            throw failPackaging("Directory '$ociDir' is not an OCI Image Layout (missing oci-layout or index.json)")
        }
        return object : OciManifestSelector.ArchiveBlobSource {
            override fun exists(normalizedPath: String): Boolean = Files.isRegularFile(resolveSafe(normalizedPath), LinkOption.NOFOLLOW_LINKS)

            override fun readText(
                normalizedPath: String,
                maxBytes: Long,
            ): String? {
                val target = resolveSafe(normalizedPath)
                if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) return null
                if (Files.size(target) > maxBytes) throw failPackaging("Image metadata entry '$normalizedPath' exceeds $maxBytes bytes")
                return Files.newInputStream(target, LinkOption.NOFOLLOW_LINKS).use { String(it.readAllBytes(), StandardCharsets.UTF_8) }
            }

            override fun openStream(normalizedPath: String): InputStream = Files.newInputStream(resolveSafe(normalizedPath), LinkOption.NOFOLLOW_LINKS)

            override fun deleteIfStaged(normalizedPath: String) = Unit
        }
    }

    private fun verifyNoSymlinkEscape(
        rootAbs: Path,
        realRoot: Path,
        normalized: String,
        rawPath: String,
    ) {
        if (normalized.isEmpty()) return
        var cur = rootAbs
        for (segment in normalized.split('/')) {
            if (segment.isEmpty()) continue
            cur = cur.resolve(segment)
            if (Files.isSymbolicLink(cur)) throw failPackaging("Symlink rejected inside OCI layout directory: $rawPath")
        }
        if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS) && !cur.toRealPath().startsWith(realRoot)) {
            throw failPackaging("Path escapes OCI layout directory: $rawPath")
        }
    }

    private fun stageArchiveTar(
        imagePath: Path,
        tempDir: Path,
        budgets: StagingBudgets,
    ): OciManifestSelector.ArchiveBlobSource {
        val stagedFiles = HashMap<String, Path>()
        var totalStaged = 0L
        var fileSeq = 0L
        val blobDir = Files.createDirectories(tempDir.resolve("blobs"))
        val allowance = budgets.maxImageStagingBytes / 2L
        val combined = if (allowance > Long.MAX_VALUE - budgets.maxImageStagingBytes) Long.MAX_VALUE else budgets.maxImageStagingBytes + allowance
        val maxOuterStreamBytes = minOf(PosixTarReader.DEFAULT_MAX_STREAM_BYTES, combined)
        Files.newInputStream(imagePath).use { raw ->
            PosixTarReader.openTarStream(raw, imagePath.toString()).use { tarStream ->
                PosixTarReader.readEntries(tarStream, imagePath.toString(), budgets.outerMaxEntryBytes, maxTotalStreamBytes = maxOuterStreamBytes) { header, entryStream ->
                    if (!header.isRegularFile || header.path.isEmpty()) return@readEntries
                    val isMeta = header.path == "oci-layout" || header.path == "index.json" || header.path == "manifest.json" || header.path.endsWith(".json")
                    if (isMeta && header.size > budgets.maxMetadataBytes) {
                        throw failPackaging("Image metadata '${header.path}' exceeds ${budgets.maxMetadataBytes} bytes")
                    }
                    fileSeq++
                    val dest = blobDir.resolve("blob-$fileSeq.bin")
                    totalStaged += OciLayerApplier.copyBounded(entryStream, dest, budgets.maxImageStagingBytes - totalStaged, header.path)
                    stagedFiles[header.path] = dest
                }
            }
        }
        return object : OciManifestSelector.ArchiveBlobSource {
            override fun exists(normalizedPath: String): Boolean = normalizedPath in stagedFiles

            override fun readText(
                normalizedPath: String,
                maxBytes: Long,
            ): String? {
                val staged = stagedFiles[normalizedPath] ?: return null
                if (Files.size(staged) > maxBytes) throw failPackaging("Image metadata '$normalizedPath' exceeds $maxBytes bytes")
                return Files.readString(staged, StandardCharsets.UTF_8)
            }

            override fun openStream(normalizedPath: String): InputStream = Files.newInputStream(stagedFiles[normalizedPath] ?: throw failPackaging("Missing staged blob '$normalizedPath'"))

            override fun deleteIfStaged(normalizedPath: String) {
                stagedFiles.remove(normalizedPath)?.let { Files.deleteIfExists(it) }
            }
        }
    }

    private fun finalizeScan(
        rootfs: VirtualRootfs,
        parsedConfig: OciImageConfigParser.ParsedImageConfig,
    ): FinalizedScanData {
        val (jdkRoots, detectedFeature) = detectJdkRoots(rootfs)
        val excludedRuntimeFiles = buildExcludedJdkRuntimeFiles(rootfs, jdkRoots)
        val gaps = rootfs.layerGapsByPath.values.toMutableList()
        val forceIncluded = TreeSet<String>()
        val reportedSymlinkPaths = HashSet<String>()
        val resolvedLaunchJar = OciImageConfigParser.resolveConfigPaths(rootfs, parsedConfig, forceIncluded, reportedSymlinkPaths, gaps)
        val activeFiles = LinkedHashMap<String, StagedJvmFile>()
        for ((path, hostFile) in rootfs.virtualFiles) {
            val isForced = path in forceIncluded
            if (!isForced && !OciImageConfigParser.isJvmArtifactPath(path)) continue
            if (isForced || path !in excludedRuntimeFiles) {
                activeFiles[path] = StagedJvmFile(virtualPath = "/$path", hostFile = hostFile, forceIncluded = isForced)
            }
        }
        OciImageConfigParser.checkJvmSymlinks(rootfs, excludedRuntimeFiles, forceIncluded, reportedSymlinkPaths, gaps)
        val updatedContext =
            parsedConfig.context.copy(
                detectedJdkFeature = detectedFeature,
                skippedJdkRoots = jdkRoots.map { if (it.isEmpty()) "/" else "/$it" }.sorted(),
                nonJvmFileCount = rootfs.nonJvmPaths.size,
            )
        return FinalizedScanData(updatedContext, activeFiles.values.sortedBy { it.virtualPath }, resolvedLaunchJar?.let { "/$it" }, gaps)
    }

    private fun detectJdkRoots(rootfs: VirtualRootfs): Pair<List<String>, Int?> {
        val jmodRoots = resolveJmodRoots(rootfs.jmodFiles)
        val roots = TreeSet<String>()
        val features = mutableListOf<Int>()
        for ((path, file) in rootfs.virtualFiles) {
            if (path != "release" && !path.endsWith("/release")) continue
            val feature = parseJavaFeatureFromRelease(file) ?: continue
            val root = if (path == "release") "" else path.removeSuffix("/release")
            val prefix = if (root.isEmpty()) "" else "$root/"
            val isModern = "${prefix}lib/modules" in rootfs.virtualMarkers || root in jmodRoots
            val isLegacy8 = "${prefix}jre/lib/rt.jar" in rootfs.virtualFiles || "${prefix}lib/rt.jar" in rootfs.virtualFiles
            if (isModern || isLegacy8) {
                roots.add(root)
                features.add(feature)
            }
        }
        return roots.toList() to features.maxOrNull()
    }

    private fun resolveJmodRoots(jmodFiles: Set<String>): Set<String> = jmodFiles.mapTo(HashSet()) { p -> if (p.contains("/jmods/")) p.substringBefore("/jmods/") else "" }

    private fun buildExcludedJdkRuntimeFiles(
        rootfs: VirtualRootfs,
        jdkRoots: List<String>,
    ): Set<String> {
        val excluded = HashSet<String>()
        for (root in jdkRoots) {
            val prefix = if (root.isEmpty()) "" else "$root/"
            excluded.add("${prefix}lib/jrt-fs.jar")
            excluded.add("${prefix}lib/modules")
            jdk8RuntimeRelPaths.filter { "$prefix$it" in rootfs.virtualFiles }.forEach { excluded.add("$prefix$it") }
        }
        return excluded
    }

    private fun parseJavaFeatureFromRelease(file: Path): Int? {
        val text =
            try {
                if (Files.size(file) > MAX_RELEASE_FILE_BYTES) null else Files.readString(file, StandardCharsets.UTF_8)
            } catch (_: IOException) {
                null
            } ?: return null
        val match = javaVersionRegex.find(text) ?: return null
        val major = match.groupValues[1].toIntOrNull()
        val minor = match.groupValues[2].toIntOrNull()
        return (if (major == 1) minor else major)?.takeIf { it > 0 }
    }

    internal fun failPackaging(message: String): SbobFailureException = SbobFailureException(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, message)

    private fun deleteRecursivelyQuietly(root: Path) {
        try {
            Files.walkFileTree(
                root,
                object : SimpleFileVisitor<Path>() {
                    override fun visitFile(
                        file: Path,
                        attrs: BasicFileAttributes,
                    ): FileVisitResult {
                        Files.deleteIfExists(file)
                        return FileVisitResult.CONTINUE
                    }

                    override fun postVisitDirectory(
                        dir: Path,
                        exc: IOException?,
                    ): FileVisitResult {
                        Files.deleteIfExists(dir)
                        return FileVisitResult.CONTINUE
                    }
                },
            )
        } catch (_: IOException) {
            // Best-effort temp cleanup.
        }
    }
}
