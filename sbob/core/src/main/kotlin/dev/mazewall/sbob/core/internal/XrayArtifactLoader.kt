package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.UniverseIdentity
import dev.mazewall.sbob.core.UniverseIndex
import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Discovers, decomposes, validates, and classifies JVM artifacts (JAR/WAR, nested fat-JAR libs,
 * loose class trees, and staged container image files) without aborting on corrupt third-party items.
 */
internal object XrayArtifactLoader {
    private const val MAX_ZIP_ENTRY_BYTES: Long = 512L * 1024L * 1024L
    private const val MAX_FALLBACK_ARCHIVE_BYTES: Long = 512L * 1024L * 1024L
    private const val MAX_FALLBACK_ENTRIES = 50_000
    private const val MAX_NESTED_JAR_DEPTH = 3
    private const val MAX_TOTAL_UNPACKED_BYTES: Long = 1024L * 1024L * 1024L
    private const val MAX_LOOSE_CLASS_BYTES: Long = 16L * 1024L * 1024L
    private const val MAX_CLASS_PATH_ENTRIES = 512
    private const val MIN_MR_VERSION = 9
    private const val START_CLASS_HEADER = "Start-Class"
    internal const val MAX_SAMPLE_WITNESSES = 5
    internal val trailingVersionRegex = Regex("-[0-9].*$")
    private val nestedLibPrefixes = listOf("BOOT-INF/lib/", "WEB-INF/lib/", "lib/")
    internal val outerClassPrefixes = listOf("BOOT-INF/classes/", "WEB-INF/classes/")

    internal data class LoaderBudgets(
        val maxEntryBytes: Long = MAX_ZIP_ENTRY_BYTES,
        val maxFallbackArchiveBytes: Long = MAX_FALLBACK_ARCHIVE_BYTES,
        val maxFallbackEntries: Int = MAX_FALLBACK_ENTRIES,
        val maxNestedJarDepth: Int = MAX_NESTED_JAR_DEPTH,
        val maxTotalUnpackedBytes: Long = MAX_TOTAL_UNPACKED_BYTES,
        val maxLooseClassBytes: Long = MAX_LOOSE_CLASS_BYTES,
        val maxClassPathEntries: Int = MAX_CLASS_PATH_ENTRIES,
        val maxAggregateInlineClassBytes: Long = DiskBackedClassByteMap.AGGREGATE_INLINE_CLASS_BYTES_THRESHOLD,
    )

    internal data class LoadedArtifactUnit(
        val id: String,
        val version: String?,
        val sha256: String,
        val location: String,
        val embeddedCoordinates: List<String>,
        val roles: Set<XrayArtifactRole>,
        val universe: SnapshotUniverse,
        val isMultiRelease: Boolean,
        val applicableMrVersions: List<Int>,
        val initialGaps: List<XrayGuaranteeGap>,
        val startClass: String? = null,
        val isAutoAppRootCandidate: Boolean = false,
    )

    internal data class LoadResult(
        val units: List<LoadedArtifactUnit>,
        val globalGaps: List<XrayGuaranteeGap>,
    )

    internal class LoadContext(
        val hostJdkFeature: Int,
        val pinnedJdkFeature: Int?,
        val launchJarLocation: String?,
        val budgets: LoaderBudgets = LoaderBudgets(),
        var totalUnpackedBytes: Long = 0L,
        var totalInlineClassBytes: Long = 0L,
        val units: MutableList<LoadedArtifactUnit> = mutableListOf(),
        val globalGaps: MutableList<XrayGuaranteeGap> = mutableListOf(),
        val visitedClassPathFiles: MutableSet<Path> = HashSet(),
    )

    private data class UnpackedEntries(
        val entries: TreeMap<String, ByteArray>,
        val fallbackWarning: String?,
    )

    fun loadFromJar(
        jarPath: Path,
        hostJdkFeature: Int,
        pinnedJdkFeature: Int? = null,
        budgets: LoaderBudgets = LoaderBudgets(),
    ): LoadResult {
        val ctx = LoadContext(hostJdkFeature, pinnedJdkFeature, launchJarLocation = null, budgets = budgets)
        val normalizedJar = jarPath.toAbsolutePath().normalize()
        ctx.visitedClassPathFiles.add(XrayArtifactDiscovery.canonicalPathOrSelf(normalizedJar))
        val location = jarPath.fileName?.toString() ?: jarPath.toString()
        loadArchiveFromPath(jarPath, location, isLaunchJar = false, ctx = ctx, depth = 0, classPathBaseDir = normalizedJar.parent)
        return finalizeWithQuarkusRoles(ctx)
    }

    fun loadFromDirectory(
        dirPath: Path,
        hostJdkFeature: Int,
        pinnedJdkFeature: Int? = null,
        budgets: LoaderBudgets = LoaderBudgets(),
    ): LoadResult {
        val rootAbs = dirPath.toAbsolutePath().normalize()
        val ctx = LoadContext(hostJdkFeature, pinnedJdkFeature, launchJarLocation = null, budgets = budgets)
        val archives = mutableListOf<Pair<String, Path>>()
        val looseClasses = mutableListOf<Pair<String, Path>>()
        XrayArtifactDiscovery.walkDirectoryInto(rootAbs, locationPrefix = null, seenCanonicalFiles = HashSet(), archives = archives, looseClasses = looseClasses, ctx = ctx)
        archives.sortedBy { it.first }.forEach { (rel, file) ->
            loadArchiveFromPath(file, rel, isLaunchJar = false, ctx = ctx, depth = 0)
        }
        loadLooseClassTreesAsAppRoots(looseClasses.sortedBy { it.first }, ctx)
        return finalizeWithQuarkusRoles(ctx)
    }

    fun loadFromPaths(
        files: Collection<Path>,
        subjectName: String,
        hostJdkFeature: Int,
        pinnedJdkFeature: Int? = null,
        budgets: LoaderBudgets = LoaderBudgets(),
    ): LoadResult {
        val ctx = LoadContext(hostJdkFeature, pinnedJdkFeature, launchJarLocation = null, budgets = budgets)
        val normalizedUnique = XrayArtifactDiscovery.deduplicatePaths(files, subjectName, ctx)
        val nameCounts = normalizedUnique.groupingBy { XrayArtifactDiscovery.pathDisplayName(it.second, subjectName) }.eachCount()
        val archives = mutableListOf<Pair<String, Path>>()
        val looseClasses = mutableListOf<Pair<String, Path>>()
        val seenCanonicalFiles = HashSet<Path>()
        for ((canonical, path) in normalizedUnique) {
            XrayArtifactDiscovery.classifyExplicitPath(canonical, path, nameCounts, subjectName, seenCanonicalFiles, archives, looseClasses, ctx)
        }
        archives.sortedBy { it.first }.forEach { (label, file) ->
            loadArchiveFromPath(file, label, isLaunchJar = false, ctx = ctx, depth = 0)
        }
        loadLooseClassTreesAsAppRoots(looseClasses.sortedBy { it.first }, ctx)
        return finalizeWithQuarkusRoles(ctx)
    }

    fun loadFromStagedImage(
        staged: OciImageReader.StagedImageScan,
        hostJdkFeature: Int,
        pinnedJdkFeature: Int? = staged.imageContext.detectedJdkFeature,
        budgets: LoaderBudgets = LoaderBudgets(),
    ): LoadResult {
        val ctx = LoadContext(hostJdkFeature, pinnedJdkFeature, staged.launchJarLocation, budgets = budgets)
        ctx.globalGaps.addAll(staged.guaranteeGaps)
        val looseClasses = mutableListOf<Pair<String, Path>>()
        for (item in staged.jvmArtifacts.sortedBy { it.virtualPath }) {
            val isArchive = item.virtualPath.endsWith(".jar", ignoreCase = true) || item.virtualPath.endsWith(".war", ignoreCase = true)
            val isClass = item.virtualPath.endsWith(".class", ignoreCase = true)
            when {
                isArchive || (item.forceIncluded && !isClass) -> {
                    val isLaunch = staged.launchJarLocation != null && item.virtualPath == staged.launchJarLocation
                    loadArchiveFromPath(item.hostFile, item.virtualPath, isLaunchJar = isLaunch, ctx = ctx, depth = 0)
                }
                isClass -> looseClasses.add(item.virtualPath to item.hostFile)
            }
        }
        loadLooseClassTreesAsAppRoots(looseClasses, ctx)
        return finalizeWithQuarkusRoles(ctx)
    }

    private fun loadArchiveFromPath(
        path: Path,
        location: String,
        isLaunchJar: Boolean,
        ctx: LoadContext,
        depth: Int,
        classPathBaseDir: Path? = null,
    ) {
        if (depth > ctx.budgets.maxNestedJarDepth) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Nested archive depth exceeded limit (${ctx.budgets.maxNestedJarDepth})"))
            return
        }
        val fileSize =
            try {
                Files.size(path)
            } catch (ex: IOException) {
                ctx.globalGaps.add(unanalyzedArtifactGap(location, "Failed to read archive bytes: ${ex.message.orEmpty()}"))
                return
            }
        if (fileSize > ctx.budgets.maxEntryBytes) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Archive size ($fileSize bytes) exceeds limit (${ctx.budgets.maxEntryBytes} bytes)"))
            return
        }
        val remainingBudget = (ctx.budgets.maxTotalUnpackedBytes - ctx.totalUnpackedBytes).coerceAtLeast(0L)
        val state = XrayStreamingArchiveReader.StreamedArchiveState()
        when (val outcome = XrayStreamingArchiveReader.runStrictDiskStream(path, location, remainingBudget, ctx, state)) {
            is XrayStreamingArchiveReader.StrictStreamOutcome.Success ->
                finalizeStreamedArchive(path, location, isLaunchJar, fallbackWarning = null, ctx, depth, classPathBaseDir, state)
            is XrayStreamingArchiveReader.StrictStreamOutcome.IoFailure ->
                ctx.globalGaps.add(unanalyzedArtifactGap(location, "Failed to read archive bytes: ${outcome.message}"))
            is XrayStreamingArchiveReader.StrictStreamOutcome.BudgetExceeded -> {
                val why =
                    if (outcome.isMetadataLimit) {
                        outcome.message
                    } else {
                        "Aggregate unpacked bytecode budget exceeded (${ctx.budgets.maxTotalUnpackedBytes} bytes): ${outcome.message}"
                    }
                ctx.globalGaps.add(unanalyzedArtifactGap(location, why))
            }
            is XrayStreamingArchiveReader.StrictStreamOutcome.HygieneFailure ->
                XrayStreamingArchiveReader
                    .readFallbackArchive(path, location, outcome.message, remainingBudget, ctx)
                    ?.let { fbState ->
                        finalizeStreamedArchive(path, location, isLaunchJar, fallbackWarning = outcome.message, ctx, depth, classPathBaseDir, fbState)
                    }
        }
    }

    private fun finalizeStreamedArchive(
        archivePath: Path,
        location: String,
        isLaunchJar: Boolean,
        fallbackWarning: String?,
        ctx: LoadContext,
        depth: Int,
        classPathBaseDir: Path?,
        state: XrayStreamingArchiveReader.StreamedArchiveState,
    ) {
        val sha256 = state.archiveSha256
        if (state.outerUnpackedBytes > ctx.budgets.maxTotalUnpackedBytes - ctx.totalUnpackedBytes) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Aggregate unpacked bytecode budget exceeded (${ctx.budgets.maxTotalUnpackedBytes} bytes)"))
            return
        }
        ctx.totalUnpackedBytes += state.outerUnpackedBytes
        if (state.hasNestedJars) {
            emitDecomposedStreamedArchive(archivePath, location, sha256, fallbackWarning, ctx, depth, state)
        } else {
            buildUnitFromPartition(state.partition, state.manifestAttrs, location, sha256, isLaunchJar, fallbackWarning, ctx, archivePath = archivePath)
            if (depth == 0 && classPathBaseDir != null) {
                XrayManifestClassPathSupport.expandManifestClassPath(state.manifestAttrs["Class-Path"], classPathBaseDir, ctx, depth + 1) { realFile, relLabel, nextDepth ->
                    loadArchiveFromPath(realFile, relLabel, isLaunchJar = false, ctx = ctx, depth = nextDepth, classPathBaseDir = null)
                }
            }
        }
    }

    private fun emitDecomposedStreamedArchive(
        archivePath: Path,
        location: String,
        sha256: String,
        fallbackWarning: String?,
        ctx: LoadContext,
        depth: Int,
        state: XrayStreamingArchiveReader.StreamedArchiveState,
    ) {
        state.nestedJars.forEach { (nestedName, nestedBytes) ->
            loadArchiveBytes(nestedBytes, "$location!/$nestedName", isLaunchJar = false, ctx = ctx, depth = depth + 1)
        }
        if (state.skippedLoaderCount > 0) {
            ctx.globalGaps.add(springLoaderGap(location, state.skippedLoaderCount, state.mainClass.orEmpty()))
        }
        val hasOuterContent =
            state.outerClassPrefix != null ||
                state.partition.hasNonMetaRootClass ||
                (state.isMultiRelease && state.partition.hasMrClass) ||
                state.partition.nativeLibs.isNotEmpty()
        if (hasOuterContent) {
            val outerLoc = state.outerClassPrefix?.let { "$location!/${it.removeSuffix("/")}" } ?: "$location!/classes"
            buildUnitFromPartition(
                partition = state.partition,
                mainAttrs = state.manifestAttrs,
                location = outerLoc,
                sha256 = sha256,
                isAppOverride = true,
                fallbackWarning = fallbackWarning,
                ctx = ctx,
                archivePath = archivePath,
                isAutoAppRootCandidate = state.outerClassPrefix != null,
            )
        } else {
            if (fallbackWarning != null) ctx.globalGaps.add(zipHygieneFallbackGap(location, fallbackWarning))
            if (state.partition.oversizedMetadataPaths.isNotEmpty()) {
                ctx.globalGaps.add(oversizedMetadataGap(location, state.partition.oversizedMetadataPaths))
            }
        }
    }

    private fun loadArchiveBytes(
        rawBytes: ByteArray,
        location: String,
        isLaunchJar: Boolean,
        ctx: LoadContext,
        depth: Int,
    ) {
        if (depth > ctx.budgets.maxNestedJarDepth) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Nested archive depth exceeded limit (${ctx.budgets.maxNestedJarDepth})"))
            return
        }
        val unpacked = unpackArchive(rawBytes, location, ctx) ?: return
        val manifestBytes = unpacked.entries[XrayStreamingPartition.MANIFEST_PATH]
        if (manifestBytes != null && manifestBytes.size.toLong() > XrayStreamingPartition.MAX_METADATA_RESOURCE_BYTES) {
            ctx.globalGaps.add(
                unanalyzedArtifactGap(
                    location,
                    "META-INF/MANIFEST.MF exceeds metadata limit (${XrayStreamingPartition.MAX_METADATA_RESOURCE_BYTES} bytes)",
                ),
            )
        } else {
            val sha256 = Sha256.hex(rawBytes)
            val manifestAttrs = XrayClassfileValidator.parseManifestAttrs(manifestBytes)
            val customLibPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(manifestAttrs[XrayStreamingArchiveReader.SPRING_BOOT_LIB_HEADER])
            val customClassesPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(manifestAttrs[XrayStreamingArchiveReader.SPRING_BOOT_CLASSES_HEADER])
            val nestedJars =
                unpacked.entries.entries
                    .filter { (name, _) -> isDirectNestedJar(name, customLibPrefix) }
                    .sortedBy { it.key }
            if (nestedJars.isNotEmpty()) {
                decomposeNestedBytes(nestedJars, unpacked, manifestAttrs, location, sha256, customLibPrefix, customClassesPrefix, ctx, depth)
            } else if (recordUnpackedBudget(unpacked.entries, location, ctx)) {
                val partition = partitionEntries(unpacked.entries, manifestAttrs, outerClassPrefixes, ctx)
                buildUnitFromPartition(partition, manifestAttrs, location, sha256, isLaunchJar, unpacked.fallbackWarning, ctx, archivePath = null)
            }
        }
    }

    internal fun recordUnpackedBudget(
        entries: Map<String, ByteArray>,
        location: String,
        ctx: LoadContext,
    ): Boolean {
        var added = 0L
        for (bytes in entries.values) {
            val sz = bytes.size.toLong()
            if (sz > ctx.budgets.maxTotalUnpackedBytes - ctx.totalUnpackedBytes - added) {
                ctx.globalGaps.add(unanalyzedArtifactGap(location, "Aggregate unpacked bytecode budget exceeded (${ctx.budgets.maxTotalUnpackedBytes} bytes)"))
                return false
            }
            added += sz
        }
        ctx.totalUnpackedBytes += added
        return true
    }

    private fun unpackArchive(
        rawBytes: ByteArray,
        location: String,
        ctx: LoadContext,
    ): UnpackedEntries? {
        val remainingBudget = (ctx.budgets.maxTotalUnpackedBytes - ctx.totalUnpackedBytes).coerceAtLeast(0L)
        var strictErr = ""
        var budgetCause: ZipHygieneScanner.ArchiveBudgetExceededException? = null
        val strict =
            try {
                ZipHygieneScanner.readVerifiedEntries(rawBytes, location, maxTotalUncompressedBytes = remainingBudget).second
            } catch (ex: SbobFailureException) {
                strictErr = ex.message.orEmpty()
                budgetCause = ex.cause as? ZipHygieneScanner.ArchiveBudgetExceededException
                null
            }
        return when {
            strict != null -> UnpackedEntries(strict, fallbackWarning = null)
            budgetCause != null -> {
                val why =
                    if (budgetCause.isMetadataLimit) {
                        budgetCause.message.orEmpty()
                    } else {
                        "Aggregate unpacked bytecode budget exceeded (${ctx.budgets.maxTotalUnpackedBytes} bytes): $strictErr"
                    }
                ctx.globalGaps.add(unanalyzedArtifactGap(location, why))
                null
            }
            else -> {
                val fallback = XrayZipFallbackReader.readBoundedZipFallback(rawBytes, location, ctx.budgets, remainingBudget)
                if (fallback == null) {
                    ctx.globalGaps.add(unanalyzedArtifactGap(location, "Archive failed strict ZIP hygiene ($strictErr) and bounded fallback parsing failed"))
                    null
                } else {
                    UnpackedEntries(fallback, fallbackWarning = strictErr)
                }
            }
        }
    }

    private fun decomposeNestedBytes(
        nestedJars: List<Map.Entry<String, ByteArray>>,
        unpacked: UnpackedEntries,
        mainAttrs: Map<String, String>,
        location: String,
        sha256: String,
        customLibPrefix: String?,
        customClassesPrefix: String?,
        ctx: LoadContext,
        depth: Int,
    ) {
        val outerEntries = TreeMap<String, ByteArray>()
        unpacked.entries.forEach { (name, bytes) -> if (!isDirectNestedJar(name, customLibPrefix)) outerEntries[name] = bytes }
        if (!recordUnpackedBudget(outerEntries, location, ctx)) return
        nestedJars.forEach { (nestedName, nestedBytes) -> loadArchiveBytes(nestedBytes, "$location!/$nestedName", isLaunchJar = false, ctx = ctx, depth = depth + 1) }
        val effectiveOuterPrefixes = listOfNotNull(customClassesPrefix) + outerClassPrefixes
        val outerClassPrefix = effectiveOuterPrefixes.firstOrNull { p -> outerEntries.keys.any { it.startsWith(p) && it.endsWith(".class", ignoreCase = true) } }
        val isMultiRelease = mainAttrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        val mainClass = if (outerClassPrefix != null) mainAttrs["Main-Class"] else null
        val (filteredOuter, skippedLoaderCount) = filterKnownSpringLoaderClasses(outerEntries, outerClassPrefix, mainClass)
        if (skippedLoaderCount > 0) ctx.globalGaps.add(springLoaderGap(location, skippedLoaderCount, mainClass.orEmpty()))
        val partition = partitionEntries(filteredOuter, mainAttrs, effectiveOuterPrefixes, ctx)
        val hasOuterContent = outerClassPrefix != null || partition.hasNonMetaRootClass || (isMultiRelease && partition.hasMrClass) || partition.nativeLibs.isNotEmpty()
        if (hasOuterContent) {
            val outerLoc = if (outerClassPrefix != null) "$location!/${outerClassPrefix.removeSuffix("/")}" else "$location!/classes"
            buildUnitFromPartition(partition, mainAttrs, outerLoc, sha256, isAppOverride = true, unpacked.fallbackWarning, ctx, archivePath = null, isAutoAppRootCandidate = outerClassPrefix != null)
        } else {
            emitEmptyOuterGaps(location, unpacked.fallbackWarning, partition.oversizedMetadataPaths, ctx)
        }
    }

    private fun emitEmptyOuterGaps(
        location: String,
        fallbackWarning: String?,
        oversizedMetadataPaths: List<String>,
        ctx: LoadContext,
    ) {
        if (fallbackWarning != null) ctx.globalGaps.add(zipHygieneFallbackGap(location, fallbackWarning))
        if (oversizedMetadataPaths.isNotEmpty()) {
            ctx.globalGaps.add(oversizedMetadataGap(location, oversizedMetadataPaths))
        }
    }

    private fun partitionEntries(
        entries: Map<String, ByteArray>,
        mainAttrs: Map<String, String>,
        effectiveOuterPrefixes: List<String>,
        ctx: LoadContext,
    ): XrayStreamingPartition.EntryPartition {
        val isMultiRelease = mainAttrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        val partition = XrayStreamingPartition.EntryPartition()
        entries.forEach { (rawName, bytes) ->
            val isRootMod = isRootModuleInfo(rawName, effectiveOuterPrefixes)
            val isClass = rawName.endsWith(".class", ignoreCase = true)
            when {
                isRootMod -> if (partition.rootModuleInfo == null) partition.rootModuleInfo = XrayClassfileValidator.parseModuleInfo(bytes)
                isMultiRelease && rawName.startsWith("META-INF/versions/") && isClass -> handleVersionedClass(rawName, bytes, effectiveOuterPrefixes, ctx, partition)
                isClass && !rawName.startsWith("META-INF/") -> XrayStreamingPartition.recordRootClass(rawName, bytes, slice = null, effectiveOuterPrefixes, ctx, partition)
                else -> XrayStreamingPartition.ingestNonClassBytes(rawName, bytes, partition)
            }
        }
        return partition
    }

    private fun buildUnitFromPartition(
        partition: XrayStreamingPartition.EntryPartition,
        mainAttrs: Map<String, String>,
        location: String,
        sha256: String,
        isAppOverride: Boolean,
        fallbackWarning: String?,
        ctx: LoadContext,
        archivePath: Path?,
        isAutoAppRootCandidate: Boolean = false,
    ) {
        val mainClass = mainAttrs["Main-Class"]?.trim()
        val effectiveIsAppOverride = isAppOverride && mainClass != XrayManifestClassPathSupport.QUARKUS_ENTRY_POINT
        val startClass = mainAttrs[START_CLASS_HEADER]?.trim()?.takeIf { it.isNotEmpty() }
        val isMultiRelease = mainAttrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        val moduleNameFromInfo =
            partition.rootModuleInfo?.first
                ?: partition.versionedModuleInfos.entries
                    .firstOrNull { it.value.first != null }
                    ?.value
                    ?.first
        val moduleVersionFromInfo =
            partition.versionedModuleInfos
                .descendingMap()
                .values
                .firstNotNullOfOrNull { XrayArtifactIdentityLoader.normalizeVersionValue(it.second) }
                ?: XrayArtifactIdentityLoader.normalizeVersionValue(partition.rootModuleInfo?.second)
        val metadataEntries = partition.resources.mapValues { (_, list) -> list.first() }
        val (coords, moduleName) = XrayArtifactIdentityLoader.extractCoordinates(metadataEntries, mainAttrs, moduleNameFromInfo)
        val fallbackVersion = XrayArtifactIdentityLoader.extractFallbackVersion(mainAttrs, moduleVersionFromInfo)
        val useDiskMap = partition.spilledClasses && archivePath != null
        if (!useDiskMap) {
            ctx.totalInlineClassBytes += partition.inlineClassBytes
        }
        val rootClassKeys = if (useDiskMap) partition.classSlices.keys.toSortedSet() else partition.classBytes.keys.toSortedSet()
        val classBytesMap: Map<String, ByteArray> = if (useDiskMap) DiskBackedClassByteMap(archivePath, partition.classSlices, location) else partition.classBytes
        val classNames = (rootClassKeys + partition.versionedClasses.keys).filterNot { it == "package-info" || it.endsWith("/package-info") }.toSet()
        val roles = XrayArtifactIdentityLoader.detectRoles(metadataEntries, mainAttrs, coords, effectiveIsAppOverride)
        val unitGaps = mutableListOf<XrayGuaranteeGap>()
        val (id, version, embedded) = XrayArtifactIdentityLoader.resolveIdentity(location, coords, moduleName, roles, unitGaps, classNames, fallbackVersion)
        appendUnitWarnings(id, fallbackWarning, partition.badClassWitnesses, partition.oversizedMetadataPaths, unitGaps)
        val index = UniverseIndex(rootClassKeys, emptySet(), emptySet(), classBytesMap, partition.resources, partition.nativeLibs.sortedBy { it.entryPath }, partition.versionedClasses)
        val identity = UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.FAT_JAR, location.substringAfterLast('/'), mainAttrs, sha256, sha256, false)
        ctx.units.add(
            LoadedArtifactUnit(
                id = id,
                version = version,
                sha256 = sha256,
                location = location,
                embeddedCoordinates = embedded,
                roles = roles,
                universe = SnapshotUniverse(identity, index),
                isMultiRelease = isMultiRelease,
                applicableMrVersions = partition.mrVersions.toList(),
                initialGaps = unitGaps,
                startClass = startClass,
                isAutoAppRootCandidate = isAutoAppRootCandidate && effectiveIsAppOverride,
            ),
        )
    }

    internal fun handleVersionedClass(
        rawName: String,
        bytes: ByteArray,
        effectiveOuterPrefixes: List<String>,
        ctx: LoadContext,
        partition: XrayStreamingPartition.EntryPartition,
    ) {
        val rest = rawName.removePrefix("META-INF/versions/")
        val slash = rest.indexOf('/')
        val ver = if (slash > 0) rest.substring(0, slash).toIntOrNull()?.takeIf { it >= MIN_MR_VERSION } else null
        val relPath = if (slash > 0) rest.substring(slash + 1) else ""
        val pinned = ctx.pinnedJdkFeature
        when {
            ver == null || (pinned != null && ver > pinned) -> Unit
            relPath == "module-info.class" -> if (ver <= ctx.hostJdkFeature) partition.versionedModuleInfos[ver] = XrayClassfileValidator.parseModuleInfo(bytes)
            ver > ctx.hostJdkFeature -> partition.badClassWitnesses.add("$rawName (MR v$ver > host JDK ${ctx.hostJdkFeature})")
            else -> {
                val stripped = effectiveOuterPrefixes.firstOrNull { relPath.startsWith(it) }?.let { relPath.removePrefix(it) } ?: relPath
                val internal = if (stripped.endsWith(".class", ignoreCase = true)) stripped.dropLast(".class".length) else stripped
                if (XrayClassfileValidator.validateClassfile(bytes, internal, ctx.hostJdkFeature, partition.badClassWitnesses, rawName)) {
                    partition.versionedClasses.computeIfAbsent(internal) { TreeMap() }[ver] = bytes
                    partition.mrVersions.add(ver)
                    partition.hasMrClass = true
                }
            }
        }
    }

    private fun filterKnownSpringLoaderClasses(
        outerEntries: Map<String, ByteArray>,
        outerClassPrefix: String?,
        mainClass: String?,
    ): Pair<Map<String, ByteArray>, Int> {
        if (outerClassPrefix == null || mainClass == null || !mainClass.trim().startsWith(XrayStreamingArchiveReader.SPRING_LOADER_PREFIX)) return outerEntries to 0
        var skipped = 0
        val kept =
            outerEntries.filterKeys { path ->
                val drop = UniverseScanner.isNestedLoaderClassPath(path, mainClass)
                if (drop) skipped++
                !drop
            }
        return kept to skipped
    }

    private fun appendUnitWarnings(
        id: String,
        fallbackWarning: String?,
        badClassWitnesses: List<String>,
        oversizedMetadataPaths: List<String>,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ) {
        if (fallbackWarning != null) unitGaps.add(zipHygieneFallbackGap(id, fallbackWarning))
        if (oversizedMetadataPaths.isNotEmpty()) unitGaps.add(oversizedMetadataGap(id, oversizedMetadataPaths))
        if (badClassWitnesses.isNotEmpty()) {
            unitGaps.add(
                XrayGuaranteeGap(
                    XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
                    XrayGuaranteeGapSeverity.INCOMPLETE,
                    id,
                    "${badClassWitnesses.size} classfile(s) could not be parsed (corrupt bytecode or unsupported classfile version).",
                    "Effects, reflection, and hooks inside unparsed classfiles are missing from this report.",
                    badClassWitnesses.take(MAX_SAMPLE_WITNESSES),
                ),
            )
        }
    }

    private fun loadLooseClassTreesAsAppRoots(
        looseClasses: List<Pair<String, Path>>,
        ctx: LoadContext,
    ) {
        val startIndex = ctx.units.size
        XrayArtifactIdentityLoader.loadLooseClassTrees(looseClasses, ctx)
        for (i in startIndex until ctx.units.size) ctx.units[i] = ctx.units[i].copy(isAutoAppRootCandidate = true)
    }

    private fun finalizeWithQuarkusRoles(ctx: LoadContext): LoadResult {
        XrayManifestClassPathSupport.applyQuarkusFastJarRoles(ctx)
        return XrayArtifactIdentityLoader.finalizeUnits(ctx)
    }

    internal fun isRootModuleInfo(
        rawName: String,
        effectiveOuterPrefixes: List<String>,
    ): Boolean = rawName == "module-info.class" || effectiveOuterPrefixes.any { rawName.equals("${it}module-info.class", ignoreCase = true) }

    internal fun isDirectNestedJar(
        name: String,
        customLibPrefix: String? = null,
    ): Boolean {
        if (!name.endsWith(".jar", ignoreCase = true)) return false
        val prefixes = if (customLibPrefix != null) listOf(customLibPrefix) + nestedLibPrefixes else nestedLibPrefixes
        return prefixes.any { prefix -> name.startsWith(prefix) && !name.removePrefix(prefix).contains('/') }
    }

    internal fun unanalyzedArtifactGap(
        subject: String,
        why: String,
    ): XrayGuaranteeGap =
        XrayGuaranteeGap(
            XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
            XrayGuaranteeGapSeverity.INCOMPLETE,
            subject,
            why,
            "No bytecode from this artifact could be analyzed.",
        )
}

private fun oversizedMetadataGap(
    subject: String,
    paths: List<String>,
): XrayGuaranteeGap =
    XrayGuaranteeGap(
        XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
        XrayGuaranteeGapSeverity.INCOMPLETE,
        subject,
        "${paths.size} metadata resource(s) exceeded ${XrayStreamingPartition.MAX_METADATA_RESOURCE_BYTES} bytes and were not retained.",
        "Coordinates, service registrations, logging config, or reflection metadata in oversized files may be incomplete.",
        paths.take(XrayArtifactLoader.MAX_SAMPLE_WITNESSES),
    )

private fun springLoaderGap(
    location: String,
    skippedLoaderCount: Int,
    mainClass: String,
): XrayGuaranteeGap =
    XrayGuaranteeGap(
        XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
        XrayGuaranteeGapSeverity.LIMITATION,
        location,
        "Excluded $skippedLoaderCount Spring Boot loader classfile(s) for '$mainClass' from nested app unit.",
        "Spring Boot launcher bootstrap bytecode was not included in the nested application unit.",
    )

private fun zipHygieneFallbackGap(
    subject: String,
    fallbackWarning: String,
): XrayGuaranteeGap =
    XrayGuaranteeGap(
        XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK,
        XrayGuaranteeGapSeverity.WARNING,
        subject,
        "Strict ZIP Central Directory hygiene rejected archive ($fallbackWarning); bounded ZipInputStream fallback succeeded.",
        "Parser-differential duplicate or hidden archive entries cannot be ruled out.",
    )
