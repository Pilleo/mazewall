package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.core.UniverseIdentity
import io.mazewall.sbob.core.UniverseIndex
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayGuaranteeGap
import io.mazewall.sbob.core.XrayGuaranteeGapCode
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.TreeMap
import java.util.TreeSet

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
    private const val SPRING_BOOT_CLASSES_HEADER = "Spring-Boot-Classes"
    private const val SPRING_BOOT_LIB_HEADER = "Spring-Boot-Lib"
    private const val START_CLASS_HEADER = "Start-Class"
    internal const val MAX_SAMPLE_WITNESSES = 5
    internal val trailingVersionRegex = Regex("-[0-9].*$")
    private val nestedLibPrefixes = listOf("BOOT-INF/lib/", "WEB-INF/lib/", "lib/")
    private val outerClassPrefixes = listOf("BOOT-INF/classes/", "WEB-INF/classes/")

    internal data class LoaderBudgets(
        val maxEntryBytes: Long = MAX_ZIP_ENTRY_BYTES,
        val maxFallbackArchiveBytes: Long = MAX_FALLBACK_ARCHIVE_BYTES,
        val maxFallbackEntries: Int = MAX_FALLBACK_ENTRIES,
        val maxNestedJarDepth: Int = MAX_NESTED_JAR_DEPTH,
        val maxTotalUnpackedBytes: Long = MAX_TOTAL_UNPACKED_BYTES,
        val maxLooseClassBytes: Long = MAX_LOOSE_CLASS_BYTES,
        val maxClassPathEntries: Int = MAX_CLASS_PATH_ENTRIES,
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
        val units: MutableList<LoadedArtifactUnit> = mutableListOf(),
        val globalGaps: MutableList<XrayGuaranteeGap> = mutableListOf(),
        val visitedClassPathFiles: MutableSet<Path> = HashSet(),
    )

    private data class UnpackedEntries(
        val entries: TreeMap<String, ByteArray>,
        val fallbackWarning: String?,
    )

    private class EntryPartition {
        val classBytes = TreeMap<String, ByteArray>()
        val versionedClasses = TreeMap<String, MutableMap<Int, ByteArray>>()
        val resources = TreeMap<String, MutableList<ByteArray>>()
        val nativeLibs = mutableListOf<ClasspathUniverse.NativeLibraryEntry>()
        val mrVersions = TreeSet<Int>()
        val badClassWitnesses = mutableListOf<String>()
        var rootModuleInfo: Pair<String?, String?>? = null
        val versionedModuleInfos = TreeMap<Int, Pair<String?, String?>>()
    }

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
        val bytes = readRegularFileBounded(jarPath, location, ctx) ?: return finalizeWithQuarkusRoles(ctx)
        loadArchiveBytes(bytes, location, isLaunchJar = false, ctx = ctx, depth = 0, classPathBaseDir = normalizedJar.parent)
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
            readRegularFileBounded(file, rel, ctx)?.let { loadArchiveBytes(it, rel, isLaunchJar = false, ctx = ctx, depth = 0) }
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
            readRegularFileBounded(file, label, ctx)?.let { loadArchiveBytes(it, label, isLaunchJar = false, ctx = ctx, depth = 0) }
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
                    val bytes = readRegularFileBounded(item.hostFile, item.virtualPath, ctx) ?: continue
                    val isLaunch = staged.launchJarLocation != null && item.virtualPath == staged.launchJarLocation
                    loadArchiveBytes(bytes, item.virtualPath, isLaunchJar = isLaunch, ctx = ctx, depth = 0)
                }
                isClass -> looseClasses.add(item.virtualPath to item.hostFile)
            }
        }
        loadLooseClassTreesAsAppRoots(looseClasses, ctx)
        return finalizeWithQuarkusRoles(ctx)
    }

    internal fun readRegularFileBounded(
        path: Path,
        location: String,
        ctx: LoadContext,
    ): ByteArray? =
        try {
            val size = Files.size(path)
            if (size > ctx.budgets.maxEntryBytes) {
                ctx.globalGaps.add(unanalyzedArtifactGap(location, "Archive size ($size bytes) exceeds limit (${ctx.budgets.maxEntryBytes} bytes)"))
                null
            } else {
                Files.readAllBytes(path)
            }
        } catch (ex: IOException) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Failed to read archive bytes: ${ex.message.orEmpty()}"))
            null
        }

    private fun loadArchiveBytes(
        rawBytes: ByteArray,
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
        val unpacked = unpackArchive(rawBytes, location, ctx) ?: return
        val sha256 = Sha256.hex(rawBytes)
        val manifestAttrs = XrayClassfileValidator.parseManifestAttrs(unpacked.entries["META-INF/MANIFEST.MF"])
        val customLibPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(manifestAttrs[SPRING_BOOT_LIB_HEADER])
        val customClassesPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(manifestAttrs[SPRING_BOOT_CLASSES_HEADER])
        val nestedJars = unpacked.entries.entries
            .filter { (name, _) -> isDirectNestedJar(name, customLibPrefix) }
            .sortedBy { it.key }
        if (nestedJars.isNotEmpty()) {
            decomposeNestedArchive(nestedJars, unpacked, location, sha256, customLibPrefix, customClassesPrefix, ctx, depth)
        } else {
            if (!recordUnpackedBudget(unpacked.entries, location, ctx)) return
            buildUnitFromEntries(unpacked.entries, location, sha256, isLaunchJar, unpacked.fallbackWarning, ctx)
            if (depth == 0 && classPathBaseDir != null) {
                XrayManifestClassPathSupport.expandManifestClassPath(
                    manifestAttrs["Class-Path"],
                    classPathBaseDir,
                    ctx,
                    depth + 1,
                ) { bytes, relLabel, nextDepth ->
                    loadArchiveBytes(bytes, relLabel, isLaunchJar = false, ctx = ctx, depth = nextDepth, classPathBaseDir = null)
                }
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
        val strict =
            try {
                ZipHygieneScanner
                    .readVerifiedEntries(
                        bytes = rawBytes,
                        sourceLabel = location,
                        maxTotalUncompressedBytes = remainingBudget,
                    ).second
            } catch (ex: SbobFailureException) {
                strictErr = ex.message.orEmpty()
                null
            }
        val isBudgetErr =
            strictErr.contains("aggregate", ignoreCase = true) ||
                strictErr.contains("total uncompressed", ignoreCase = true) ||
                strictErr.contains("uncompressed byte", ignoreCase = true)
        return when {
            strict != null -> UnpackedEntries(strict, fallbackWarning = null)
            isBudgetErr -> {
                ctx.globalGaps.add(
                    unanalyzedArtifactGap(location, "Aggregate unpacked bytecode budget exceeded (${ctx.budgets.maxTotalUnpackedBytes} bytes): $strictErr"),
                )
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

    private fun decomposeNestedArchive(
        nestedJars: List<Map.Entry<String, ByteArray>>,
        unpacked: UnpackedEntries,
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
        nestedJars.forEach { (nestedName, nestedBytes) ->
            loadArchiveBytes(nestedBytes, "$location!/$nestedName", isLaunchJar = false, ctx = ctx, depth = depth + 1)
        }
        val effectiveOuterPrefixes = listOfNotNull(customClassesPrefix) + outerClassPrefixes
        val outerClassPrefix =
            effectiveOuterPrefixes.firstOrNull { p ->
                outerEntries.keys.any { it.startsWith(p) && it.endsWith(".class", ignoreCase = true) }
            }
        val mainAttrs = XrayClassfileValidator.parseManifestAttrs(outerEntries["META-INF/MANIFEST.MF"])
        val isMultiRelease = mainAttrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        val mainClass = if (outerClassPrefix != null) mainAttrs["Main-Class"] else null
        val (filteredOuter, skippedLoaderCount) = filterKnownSpringLoaderClasses(outerEntries, outerClassPrefix, mainClass)
        if (skippedLoaderCount > 0) {
            ctx.globalGaps.add(
                XrayGuaranteeGap(
                    XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
                    XrayGuaranteeGapSeverity.LIMITATION,
                    location,
                    "Excluded $skippedLoaderCount Spring Boot loader classfile(s) for '${mainClass.orEmpty()}' from nested app unit.",
                    "Spring Boot launcher bootstrap bytecode was not included in the nested application unit.",
                ),
            )
        }
        val hasOuterContent = hasEmittableOuterContent(outerClassPrefix, filteredOuter, isMultiRelease)
        if (hasOuterContent) {
            val outerLoc = if (outerClassPrefix != null) "$location!/${outerClassPrefix.removeSuffix("/")}" else "$location!/classes"
            buildUnitFromEntries(
                entries = filteredOuter,
                location = outerLoc,
                sha256 = sha256,
                isAppOverride = true,
                fallbackWarning = unpacked.fallbackWarning,
                ctx = ctx,
                effectiveOuterPrefixes = effectiveOuterPrefixes,
                isAutoAppRootCandidate = outerClassPrefix != null,
            )
        } else if (unpacked.fallbackWarning != null) {
            ctx.globalGaps.add(zipHygieneFallbackGap(location, unpacked.fallbackWarning))
        }
    }

    private fun filterKnownSpringLoaderClasses(
        outerEntries: Map<String, ByteArray>,
        outerClassPrefix: String?,
        mainClass: String?,
    ): Pair<Map<String, ByteArray>, Int> {
        if (outerClassPrefix == null || mainClass == null || !mainClass.trim().startsWith("org.springframework.boot.loader.")) {
            return outerEntries to 0
        }
        var skipped = 0
        val kept =
            outerEntries.filterKeys { path ->
                val drop = UniverseScanner.isNestedLoaderClassPath(path, mainClass)
                if (drop) skipped++
                !drop
            }
        return kept to skipped
    }

    private fun hasEmittableOuterContent(
        outerClassPrefix: String?,
        entries: Map<String, ByteArray>,
        isMultiRelease: Boolean,
    ): Boolean =
        outerClassPrefix != null ||
            entries.any { (name, bytes) ->
                val isClass = name.endsWith(".class", ignoreCase = true)
                (isClass && !name.startsWith("META-INF/") && name != "module-info.class") ||
                    (isMultiRelease && name.startsWith("META-INF/versions/") && isClass) ||
                    NativeLibraryClassifier.isXrayNativeLibraryEntry(name, bytes)
            }

    private fun buildUnitFromEntries(
        entries: Map<String, ByteArray>,
        location: String,
        sha256: String,
        isAppOverride: Boolean,
        fallbackWarning: String?,
        ctx: LoadContext,
        effectiveOuterPrefixes: List<String> = outerClassPrefixes,
        isAutoAppRootCandidate: Boolean = false,
    ) {
        val mainAttrs = XrayClassfileValidator.parseManifestAttrs(entries["META-INF/MANIFEST.MF"])
        val mainClass = mainAttrs["Main-Class"]?.trim()
        val effectiveIsAppOverride = isAppOverride && mainClass != XrayManifestClassPathSupport.QUARKUS_ENTRY_POINT
        val startClass = mainAttrs[START_CLASS_HEADER]?.trim()?.takeIf { it.isNotEmpty() }
        val isMultiRelease = mainAttrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        val partition = EntryPartition()
        entries.forEach { (rawName, bytes) -> classifyEntry(rawName, bytes, isMultiRelease, effectiveOuterPrefixes, ctx, partition) }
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
        val (coords, moduleName) = XrayArtifactIdentityLoader.extractCoordinates(entries, mainAttrs, moduleNameFromInfo)
        val fallbackVersion = XrayArtifactIdentityLoader.extractFallbackVersion(mainAttrs, moduleVersionFromInfo)
        val classNames =
            (partition.classBytes.keys + partition.versionedClasses.keys)
                .filterNot { it == "package-info" || it.endsWith("/package-info") }
                .toSet()
        val roles = XrayArtifactIdentityLoader.detectRoles(entries, mainAttrs, coords, effectiveIsAppOverride)
        val unitGaps = mutableListOf<XrayGuaranteeGap>()
        val (id, version, embedded) =
            XrayArtifactIdentityLoader.resolveIdentity(location, coords, moduleName, roles, unitGaps, classNames, fallbackVersion)
        appendUnitWarnings(id, fallbackWarning, partition.badClassWitnesses, unitGaps)
        val index =
            UniverseIndex(
                partition.classBytes.keys.toSortedSet(),
                emptySet(),
                emptySet(),
                partition.classBytes,
                partition.resources,
                partition.nativeLibs.sortedBy { it.entryPath },
                partition.versionedClasses,
            )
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

    private fun classifyEntry(
        rawName: String,
        bytes: ByteArray,
        isMultiRelease: Boolean,
        effectiveOuterPrefixes: List<String>,
        ctx: LoadContext,
        partition: EntryPartition,
    ) {
        val isRootMod = rawName == "module-info.class" || effectiveOuterPrefixes.any { rawName.equals("${it}module-info.class", ignoreCase = true) }
        val isClass = rawName.endsWith(".class", ignoreCase = true)
        when {
            isRootMod ->
                if (partition.rootModuleInfo == null) {
                    partition.rootModuleInfo = XrayClassfileValidator.parseModuleInfo(bytes)
                }
            isMultiRelease && rawName.startsWith("META-INF/versions/") && isClass ->
                handleVersionedClass(rawName, bytes, effectiveOuterPrefixes, ctx, partition)
            isClass && !rawName.startsWith("META-INF/") -> {
                val stripped = effectiveOuterPrefixes.firstOrNull { rawName.startsWith(it) }?.let { rawName.removePrefix(it) } ?: rawName
                val internal = stripped.dropLast(".class".length)
                if (XrayClassfileValidator.validateClassfile(bytes, internal, ctx.hostJdkFeature, partition.badClassWitnesses, rawName)) {
                    partition.classBytes[internal] = bytes
                }
            }
            NativeLibraryClassifier.isXrayNativeLibraryEntry(rawName, bytes) ->
                partition.nativeLibs.add(ClasspathUniverse.NativeLibraryEntry(rawName, Sha256.hex(bytes)))
            else -> partition.resources.computeIfAbsent(rawName) { mutableListOf() }.add(bytes)
        }
    }

    private fun appendUnitWarnings(
        id: String,
        fallbackWarning: String?,
        badClassWitnesses: List<String>,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ) {
        if (fallbackWarning != null) {
            unitGaps.add(zipHygieneFallbackGap(id, fallbackWarning))
        }
        if (badClassWitnesses.isNotEmpty()) {
            unitGaps
                .add(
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

    private fun handleVersionedClass(
        rawName: String,
        bytes: ByteArray,
        effectiveOuterPrefixes: List<String>,
        ctx: LoadContext,
        partition: EntryPartition,
    ) {
        val rest = rawName.removePrefix("META-INF/versions/")
        val slash = rest.indexOf('/')
        val ver = if (slash > 0) rest.substring(0, slash).toIntOrNull()?.takeIf { it >= MIN_MR_VERSION } else null
        val relPath = if (slash > 0) rest.substring(slash + 1) else ""
        val pinned = ctx.pinnedJdkFeature
        when {
            ver == null || (pinned != null && ver > pinned) -> Unit
            relPath == "module-info.class" -> {
                if (ver <= ctx.hostJdkFeature) {
                    partition.versionedModuleInfos[ver] = XrayClassfileValidator.parseModuleInfo(bytes)
                }
            }
            ver > ctx.hostJdkFeature -> partition.badClassWitnesses.add("$rawName (MR v$ver > host JDK ${ctx.hostJdkFeature})")
            else -> {
                val stripped = effectiveOuterPrefixes.firstOrNull { relPath.startsWith(it) }?.let { relPath.removePrefix(it) } ?: relPath
                val internal = if (stripped.endsWith(".class", ignoreCase = true)) stripped.dropLast(".class".length) else stripped
                if (XrayClassfileValidator.validateClassfile(bytes, internal, ctx.hostJdkFeature, partition.badClassWitnesses, rawName)) {
                    partition.versionedClasses.computeIfAbsent(internal) { TreeMap() }[ver] = bytes
                    partition.mrVersions.add(ver)
                }
            }
        }
    }

    private fun loadLooseClassTreesAsAppRoots(
        looseClasses: List<Pair<String, Path>>,
        ctx: LoadContext,
    ) {
        val startIndex = ctx.units.size
        XrayArtifactIdentityLoader.loadLooseClassTrees(looseClasses, ctx)
        for (i in startIndex until ctx.units.size) {
            ctx.units[i] = ctx.units[i].copy(isAutoAppRootCandidate = true)
        }
    }

    private fun finalizeWithQuarkusRoles(ctx: LoadContext): LoadResult {
        XrayManifestClassPathSupport.applyQuarkusFastJarRoles(ctx)
        return XrayArtifactIdentityLoader.finalizeUnits(ctx)
    }

    private fun isDirectNestedJar(
        name: String,
        customLibPrefix: String? = null,
    ): Boolean {
        if (!name.endsWith(".jar", ignoreCase = true)) return false
        val prefixes = if (customLibPrefix != null) listOf(customLibPrefix) + nestedLibPrefixes else nestedLibPrefixes
        return prefixes.any { prefix -> name.startsWith(prefix) && !name.removePrefix(prefix).contains('/') }
    }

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
