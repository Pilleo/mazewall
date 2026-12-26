package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.XrayGuaranteeGap
import io.mazewall.sbob.core.XrayGuaranteeGapCode
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.core.XrayImageContext
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.FileVisitResult
import java.nio.file.Files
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
    private const val MAX_RELEASE_FILE_BYTES: Long = 64L * 1024L
    private const val OPAQUE_WHITEOUT = ".wh..wh..opq"
    private const val WHITEOUT_PREFIX = ".wh."
    private const val STREAM_BUFFER_BYTES = 8192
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
        val jmodDirs = TreeSet<String>()
        val layerGaps = mutableListOf<XrayGuaranteeGap>()
        var stagedJvmBytes: Long = 0L
        private var nextId = 0L

        fun applyWhiteout(
            dirPrefix: String,
            targetName: String?,
            excludePaths: Set<String>,
            excludeJmodDirs: Set<String>,
        ) {
            val predicate: (String) -> Boolean =
                if (targetName == null) {
                    val prefix = if (dirPrefix.isEmpty()) "" else "$dirPrefix/"
                    { key -> (prefix.isEmpty() || key.startsWith(prefix)) && key !in excludePaths }
                } else {
                    val target = if (dirPrefix.isEmpty()) targetName else "$dirPrefix/$targetName"
                    val subPrefix = "$target/"
                    { key -> (key == target || key.startsWith(subPrefix)) && key !in excludePaths }
                }
            removeMatching(virtualFiles.keys, predicate)
            removeMatching(virtualMarkers, predicate)
            removeMatching(virtualSymlinks.keys, predicate)
            removeMatching(nonJvmPaths, predicate)
            removeMatching(jmodDirs) { dir -> predicate(dir) && dir !in excludeJmodDirs }
        }

        fun removeAt(path: String) {
            virtualFiles.remove(path)
            virtualMarkers.remove(path)
            virtualSymlinks.remove(path)
            nonJvmPaths.remove(path)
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
            stagedJvmBytes += added
            if (stagedJvmBytes > budgets.maxStagedJvmBytes) {
                throw failPackaging("Staged JVM artifacts exceeded budget (${budgets.maxStagedJvmBytes} bytes) while reading $label")
            }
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
        requireImageExists(imagePath)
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

    private fun requireImageExists(imagePath: Path) {
        if (!Files.exists(imagePath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, "Image path does not exist: $imagePath")
        }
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
        val parsedConfig =
            OciImageConfigParser.parse(
                jsonText = selected.configJson,
                imageFormat = selected.imageFormat,
                platform = selected.platform,
                imageDigest = selected.digest,
            )
        val rootfs = VirtualRootfs(tempDir = tempDir, budgets = budgets)
        val lastOccurrence = selected.layerPaths.withIndex().associate { (i, path) -> path to i }
        for ((idx, layerPath) in selected.layerPaths.withIndex()) {
            if (!source.exists(layerPath)) {
                throw failPackaging("Missing image layer '$layerPath' referenced by manifest in $imagePath")
            }
            source.openStream(layerPath).use { raw ->
                PosixTarReader.openTarStream(raw, "$imagePath:$layerPath").use { tarStream ->
                    applyLayer(tarStream, "$imagePath:$layerPath", rootfs, budgets.innerMaxEntryBytes, budgets.maxLayerDecompressedBytes)
                }
            }
            if (idx == lastOccurrence[layerPath]) {
                source.deleteIfStaged(layerPath)
            }
        }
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
                    val rel = "/${rootAbs.relativize(file).toString().replace('\\', '/')}"
                    rootfs.layerGaps.add(brokenJvmSymlinkGap(rel, "Unreadable path during rootfs scan: ${exc.javaClass.simpleName}"))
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
            rootfs.virtualSymlinks[rel] = Files.readSymbolicLink(file).toString()
        } catch (ex: IOException) {
            rootfs.layerGaps.add(brokenJvmSymlinkGap("/$rel", "Unreadable symlink: ${ex.javaClass.simpleName}"))
        }
    }

    private fun recordRootfsFile(
        rootfs: VirtualRootfs,
        rel: String,
        hostFile: Path,
    ) {
        val fileName = rel.substringAfterLast('/')
        when {
            rel.endsWith("/lib/modules") || rel == "lib/modules" -> rootfs.virtualMarkers.add(rel)
            rel.contains("/jmods/") || rel.startsWith("jmods/") -> {
                rootfs.jmodDirs.add(if (rel.contains("/jmods/")) rel.substringBefore("/jmods/") else "")
                rootfs.nonJvmPaths.add(rel)
            }
            isJvmArtifactPath(rel) || fileName == "release" -> rootfs.virtualFiles[rel] = hostFile
            else -> rootfs.nonJvmPaths.add(rel)
        }
    }

    private fun openOciDirectorySource(ociDir: Path): OciManifestSelector.ArchiveBlobSource {
        val rootAbs = ociDir.toAbsolutePath().normalize()
        if (!Files.isRegularFile(rootAbs.resolve("oci-layout")) || !Files.isRegularFile(rootAbs.resolve("index.json"))) {
            throw failPackaging("Directory '$ociDir' is not an OCI Image Layout (missing oci-layout or index.json)")
        }
        return object : OciManifestSelector.ArchiveBlobSource {
            private fun resolveSafe(path: String): Path {
                val normalized = PosixTarReader.normalizeVirtualPath(path, ociDir.toString())
                val resolved = rootAbs.resolve(normalized).normalize()
                if (!resolved.startsWith(rootAbs)) throw failPackaging("Path escapes OCI layout directory: $path")
                return resolved
            }

            override fun exists(normalizedPath: String): Boolean = Files.isRegularFile(resolveSafe(normalizedPath))

            override fun readText(
                normalizedPath: String,
                maxBytes: Long,
            ): String? {
                val target = resolveSafe(normalizedPath)
                if (!Files.isRegularFile(target)) return null
                if (Files.size(target) > maxBytes) throw failPackaging("Image metadata entry '$normalizedPath' exceeds $maxBytes bytes")
                return Files.readString(target, StandardCharsets.UTF_8)
            }

            override fun openStream(normalizedPath: String): InputStream = Files.newInputStream(resolveSafe(normalizedPath))

            override fun deleteIfStaged(normalizedPath: String) = Unit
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
        Files.newInputStream(imagePath).use { raw ->
            PosixTarReader.openTarStream(raw, imagePath.toString()).use { tarStream ->
                PosixTarReader.readEntries(tarStream, imagePath.toString(), budgets.outerMaxEntryBytes) { header, entryStream ->
                    if (!header.isRegularFile || header.path.isEmpty()) return@readEntries
                    if (isSmallMetadataName(header.path) && header.size > budgets.maxMetadataBytes) {
                        throw failPackaging("Image metadata '${header.path}' exceeds ${budgets.maxMetadataBytes} bytes")
                    }
                    fileSeq++
                    val dest = blobDir.resolve("blob-$fileSeq.bin")
                    totalStaged += copyBounded(entryStream, dest, budgets.maxImageStagingBytes - totalStaged, header.path)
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

            override fun openStream(normalizedPath: String): InputStream {
                val staged = stagedFiles[normalizedPath] ?: throw failPackaging("Missing staged blob '$normalizedPath'")
                return Files.newInputStream(staged)
            }

            override fun deleteIfStaged(normalizedPath: String) {
                stagedFiles.remove(normalizedPath)?.let { Files.deleteIfExists(it) }
            }
        }
    }

    private fun isSmallMetadataName(path: String): Boolean = path == "oci-layout" || path == "index.json" || path == "manifest.json" || path.endsWith(".json")

    private class LayerTracker {
        val paths = HashSet<String>()
        val jmodDirs = HashSet<String>()
    }

    private fun applyLayer(
        tarStream: InputStream,
        layerLabel: String,
        rootfs: VirtualRootfs,
        maxEntryBytes: Long,
        maxTotalStreamBytes: Long,
    ) {
        val tracker = LayerTracker()
        PosixTarReader.readEntries(
            tarStream,
            layerLabel,
            maxEntryBytes,
            maxTotalStreamBytes = maxTotalStreamBytes,
        ) { header, entryStream ->
            applyLayerEntry(header, entryStream, layerLabel, rootfs, tracker)
        }
    }

    private fun applyLayerEntry(
        header: PosixTarReader.TarEntryHeader,
        entryStream: InputStream,
        layerLabel: String,
        rootfs: VirtualRootfs,
        tracker: LayerTracker,
    ) {
        val path = header.path
        if (path.isEmpty()) return
        val dirPrefix = path.substringBeforeLast('/', "")
        val fileName = path.substringAfterLast('/')
        when {
            fileName == OPAQUE_WHITEOUT -> rootfs.applyWhiteout(dirPrefix, targetName = null, tracker.paths, tracker.jmodDirs)
            fileName.startsWith(WHITEOUT_PREFIX) -> rootfs.applyWhiteout(dirPrefix, fileName.removePrefix(WHITEOUT_PREFIX), tracker.paths, tracker.jmodDirs)
            header.isSymlink -> {
                rootfs.removeAt(path)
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

    private fun applyHardlink(
        rootfs: VirtualRootfs,
        path: String,
        linkName: String?,
        layerLabel: String,
    ) {
        rootfs.removeAt(path)
        val target = linkName?.let { PosixTarReader.normalizeVirtualPath(it, layerLabel) }
        when {
            target != null && target in rootfs.virtualFiles -> rootfs.virtualFiles[path] = rootfs.virtualFiles.getValue(target)
            target != null && target in rootfs.virtualMarkers -> rootfs.virtualMarkers.add(path)
            target != null && target in rootfs.nonJvmPaths -> {
                rootfs.nonJvmPaths.add(path)
                if (isJvmArtifactPath(path)) {
                    rootfs.layerGaps.add(brokenJvmSymlinkGap("/$path", "Hardlink target '/$target' is non-JVM or un-staged"))
                }
            }
            isJvmArtifactPath(path) ->
                rootfs.layerGaps.add(brokenJvmSymlinkGap("/$path", "Hardlink target '${linkName.orEmpty()}' does not exist in image"))
        }
    }

    private fun applyLayerRegularFile(
        rootfs: VirtualRootfs,
        path: String,
        fileName: String,
        entrySize: Long,
        entryStream: InputStream,
        layerLabel: String,
        tracker: LayerTracker,
    ) {
        rootfs.removeAt(path)
        tracker.paths.add(path)
        when {
            path.endsWith("/lib/modules") || path == "lib/modules" -> rootfs.virtualMarkers.add(path)
            path.contains("/jmods/") || path.startsWith("jmods/") -> {
                val jmodRoot = if (path.contains("/jmods/")) path.substringBefore("/jmods/") else ""
                rootfs.jmodDirs.add(jmodRoot)
                tracker.jmodDirs.add(jmodRoot)
                rootfs.nonJvmPaths.add(path)
            }
            isJvmArtifactPath(path) || (fileName == "release" && entrySize <= MAX_RELEASE_FILE_BYTES) -> {
                val dest = rootfs.allocateStageFile()
                val remaining = rootfs.budgets.maxStagedJvmBytes - rootfs.stagedJvmBytes
                val written = copyBounded(entryStream, dest, remaining, "$layerLabel:$path")
                rootfs.recordStagedBytes(written, "$layerLabel:$path")
                rootfs.virtualFiles[path] = dest
            }
            else -> rootfs.nonJvmPaths.add(path)
        }
    }

    private fun finalizeScan(
        rootfs: VirtualRootfs,
        parsedConfig: OciImageConfigParser.ParsedImageConfig,
    ): FinalizedScanData {
        val (jdkRoots, detectedFeature) = detectJdkRoots(rootfs)
        val excludedRuntimeFiles = buildExcludedJdkRuntimeFiles(rootfs, jdkRoots)
        val gaps = rootfs.layerGaps.toMutableList()
        val forceIncluded = TreeSet<String>()
        val reportedSymlinkPaths = HashSet<String>()
        val resolvedLaunchJar = resolveConfigPaths(rootfs, parsedConfig, forceIncluded, reportedSymlinkPaths, gaps)
        val activeFiles = LinkedHashMap<String, StagedJvmFile>()
        for ((path, hostFile) in rootfs.virtualFiles) {
            if (!isJvmArtifactPath(path)) continue
            val isForced = path in forceIncluded
            if (isForced || (path !in excludedRuntimeFiles && !isInsideJmods(path, jdkRoots))) {
                activeFiles[path] = StagedJvmFile(virtualPath = "/$path", hostFile = hostFile, forceIncluded = isForced)
            }
        }
        checkJvmSymlinks(rootfs, excludedRuntimeFiles, forceIncluded, reportedSymlinkPaths, gaps)
        val updatedContext =
            parsedConfig.context.copy(
                detectedJdkFeature = detectedFeature,
                skippedJdkRoots = jdkRoots.map { if (it.isEmpty()) "/" else "/$it" }.sorted(),
                nonJvmFileCount = rootfs.nonJvmPaths.size,
            )
        return FinalizedScanData(updatedContext, activeFiles.values.sortedBy { it.virtualPath }, resolvedLaunchJar?.let { "/$it" }, gaps)
    }

    private fun detectJdkRoots(rootfs: VirtualRootfs): Pair<List<String>, Int?> {
        val roots = TreeSet<String>()
        val features = mutableListOf<Int>()
        for ((path, file) in rootfs.virtualFiles) {
            if (path != "release" && !path.endsWith("/release")) continue
            val root = if (path == "release") "" else path.removeSuffix("/release")
            val prefix = if (root.isEmpty()) "" else "$root/"
            val isModern = "${prefix}lib/modules" in rootfs.virtualMarkers || root in rootfs.jmodDirs
            val isLegacy8 = "${prefix}jre/lib/rt.jar" in rootfs.virtualFiles || "${prefix}lib/rt.jar" in rootfs.virtualFiles
            if (isModern || isLegacy8) {
                roots.add(root)
                parseJavaFeatureFromRelease(file)?.let { features.add(it) }
            }
        }
        return roots.toList() to features.maxOrNull()
    }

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

    private fun isInsideJmods(
        path: String,
        jdkRoots: List<String>,
    ): Boolean = jdkRoots.any { root -> path.startsWith(if (root.isEmpty()) "jmods/" else "$root/jmods/") }

    private fun resolveConfigPaths(
        rootfs: VirtualRootfs,
        parsedConfig: OciImageConfigParser.ParsedImageConfig,
        forceIncluded: MutableSet<String>,
        reportedSymlinkPaths: MutableSet<String>,
        gaps: MutableList<XrayGuaranteeGap>,
    ): String? {
        val baseDir = parsedConfig.workingDir?.let { OciPathResolver.normalizeBaseDir(it) }.orEmpty()
        parsedConfig.javaAgentPaths.forEach { resolveExplicitConfigPath(rootfs, "-javaagent:$it", it, baseDir, forceIncluded, reportedSymlinkPaths, gaps) }
        parsedConfig.bootClasspathPaths.forEach { resolveExplicitConfigPath(rootfs, "-Xbootclasspath:$it", it, baseDir, forceIncluded, reportedSymlinkPaths, gaps) }
        parsedConfig.agentLibNames.forEach { agentLib -> gaps.add(nativeAgentGap("-agentlib:$agentLib", agentLib)) }
        parsedConfig.agentPaths.forEach { agentPath -> gaps.add(nativeAgentGap("-agentpath:$agentPath", agentPath)) }
        val launchJar = parsedConfig.launchJarPath ?: return null
        return when (val res = OciPathResolver.resolveVirtualPath(rootfs, launchJar, baseDir)) {
            is SymlinkResult.Resolved ->
                res.virtualPath.takeIf { it in rootfs.virtualFiles }?.also { forceIncluded.add(it) }
            is SymlinkResult.Broken, is SymlinkResult.Escaped -> null
        }
    }

    private fun nativeAgentGap(
        subject: String,
        label: String,
    ): XrayGuaranteeGap =
        XrayGuaranteeGap(
            code = XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
            severity = XrayGuaranteeGapSeverity.WARNING,
            subject = subject,
            why = "Container JVM options attach native agent '$label'.",
            whatCannotBeGuaranteed = "Native agent libraries run machine code outside JVM bytecode visibility.",
        )

    private fun resolveExplicitConfigPath(
        rootfs: VirtualRootfs,
        flagLabel: String,
        rawPath: String,
        baseDir: String,
        forceIncluded: MutableSet<String>,
        reportedSymlinkPaths: MutableSet<String>,
        gaps: MutableList<XrayGuaranteeGap>,
    ) {
        val initialNorm = OciPathResolver.normalizeInitialPath(rawPath, baseDir)
        when (val res = OciPathResolver.resolveVirtualPath(rootfs, rawPath, baseDir)) {
            is SymlinkResult.Resolved -> {
                if (res.virtualPath in rootfs.virtualFiles && isJvmArtifactPath(res.virtualPath)) {
                    forceIncluded.add(res.virtualPath)
                } else {
                    gaps.add(unresolvedImagePathGap(flagLabel, "Path '$rawPath' did not resolve to a JAR/class artifact inside the image."))
                }
            }
            is SymlinkResult.Broken -> {
                initialNorm?.let(reportedSymlinkPaths::add)
                gaps.add(brokenJvmSymlinkGap(flagLabel, res.reason))
                gaps.add(unresolvedImagePathGap(flagLabel, "Path '$rawPath' could not be resolved: ${res.reason}"))
            }
            is SymlinkResult.Escaped -> {
                initialNorm?.let(reportedSymlinkPaths::add)
                gaps.add(brokenJvmSymlinkGap(flagLabel, "Symlink escapes image root to '${res.target}'"))
                gaps.add(unresolvedImagePathGap(flagLabel, "Path '$rawPath' escapes the image rootfs."))
            }
        }
    }

    private fun checkJvmSymlinks(
        rootfs: VirtualRootfs,
        excludedRuntimeFiles: Set<String>,
        forceIncluded: Set<String>,
        reportedSymlinkPaths: Set<String>,
        gaps: MutableList<XrayGuaranteeGap>,
    ) {
        for ((linkPath, _) in rootfs.virtualSymlinks) {
            if (!isJvmArtifactPath(linkPath) || linkPath in reportedSymlinkPaths) continue
            when (val res = OciPathResolver.resolveVirtualPath(rootfs, "/$linkPath")) {
                is SymlinkResult.Resolved -> {
                    val target = res.virtualPath
                    if (target !in rootfs.virtualFiles && target !in excludedRuntimeFiles && target !in forceIncluded) {
                        gaps.add(brokenJvmSymlinkGap("/$linkPath", "Target '/$target' does not exist inside the image"))
                    }
                }
                is SymlinkResult.Broken -> gaps.add(brokenJvmSymlinkGap("/$linkPath", res.reason))
                is SymlinkResult.Escaped -> gaps.add(brokenJvmSymlinkGap("/$linkPath", "Symlink escapes image root to '${res.target}'"))
            }
        }
    }

    private fun parseJavaFeatureFromRelease(file: Path): Int? {
        val text =
            try {
                if (Files.size(file) > MAX_RELEASE_FILE_BYTES) {
                    null
                } else {
                    Files.readString(file, StandardCharsets.UTF_8)
                }
            } catch (_: IOException) {
                null
            } ?: return null
        val match = javaVersionRegex.find(text) ?: return null
        val major = match.groupValues[1].toIntOrNull()
        val minor = match.groupValues[2].toIntOrNull()
        return if (major == 1) minor else major
    }

    private fun isJvmArtifactPath(path: String): Boolean = path.endsWith(".jar") || path.endsWith(".war") || path.endsWith(".class")

    private fun copyBounded(
        input: InputStream,
        dest: Path,
        maxBytes: Long,
        label: String,
    ): Long {
        if (maxBytes < 0L) throw failPackaging("Staging budget exceeded while copying $label")
        var total = 0L
        val buf = ByteArray(STREAM_BUFFER_BYTES)
        Files.newOutputStream(dest).use { out ->
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                total += n
                if (total > maxBytes) {
                    Files.deleteIfExists(dest)
                    throw failPackaging("Staging budget exceeded while copying $label (limit $maxBytes bytes)")
                }
                out.write(buf, 0, n)
            }
        }
        return total
    }

    private fun unresolvedImagePathGap(
        subject: String,
        why: String,
    ): XrayGuaranteeGap =
        XrayGuaranteeGap(
            code = XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
            severity = XrayGuaranteeGapSeverity.WARNING,
            subject = subject,
            why = why,
            whatCannotBeGuaranteed = "Code loaded via this JVM flag was not analyzed statically.",
        )

    private fun brokenJvmSymlinkGap(
        subject: String,
        reason: String,
    ): XrayGuaranteeGap =
        XrayGuaranteeGap(
            code = XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
            severity = XrayGuaranteeGapSeverity.INCOMPLETE,
            subject = subject,
            why = "JVM symlink or referenced artifact could not be resolved: $reason",
            whatCannotBeGuaranteed = "Target artifact bytecode was not scanned.",
        )

    private fun failPackaging(message: String): SbobFailureException = SbobFailureException(ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT, message)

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
