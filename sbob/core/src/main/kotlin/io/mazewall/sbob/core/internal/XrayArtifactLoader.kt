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
import java.lang.classfile.ClassFile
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
    private const val MIN_MR_VERSION = 9
    private const val MAX_SAMPLE_WITNESSES = 5
    private val trailingVersionRegex = Regex("-[0-9].*$")
    private val nativeLibRegex = Regex(""".*\.(?:so(?:\.\d+)*|dll|dylib)""", RegexOption.IGNORE_CASE)
    private val nestedLibPrefixes = listOf("BOOT-INF/lib/", "WEB-INF/lib/", "lib/")
    private val outerClassPrefixes = listOf("BOOT-INF/classes/", "WEB-INF/classes/")

    internal data class LoaderBudgets(
        val maxEntryBytes: Long = MAX_ZIP_ENTRY_BYTES,
        val maxFallbackArchiveBytes: Long = MAX_FALLBACK_ARCHIVE_BYTES,
        val maxFallbackEntries: Int = MAX_FALLBACK_ENTRIES,
        val maxNestedJarDepth: Int = MAX_NESTED_JAR_DEPTH,
        val maxTotalUnpackedBytes: Long = MAX_TOTAL_UNPACKED_BYTES,
        val maxLooseClassBytes: Long = MAX_LOOSE_CLASS_BYTES,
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
    )

    internal data class LoadResult(
        val units: List<LoadedArtifactUnit>,
        val globalGaps: List<XrayGuaranteeGap>,
    )

    private class LoadContext(
        val hostJdkFeature: Int,
        val pinnedJdkFeature: Int?,
        val launchJarLocation: String?,
        val budgets: LoaderBudgets = LoaderBudgets(),
        var totalUnpackedBytes: Long = 0L,
        val units: MutableList<LoadedArtifactUnit> = mutableListOf(),
        val globalGaps: MutableList<XrayGuaranteeGap> = mutableListOf(),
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
        var moduleNameFromInfo: String? = null
    }

    fun loadFromJar(
        jarPath: Path,
        hostJdkFeature: Int,
        pinnedJdkFeature: Int? = null,
        budgets: LoaderBudgets = LoaderBudgets(),
    ): LoadResult {
        val ctx = LoadContext(hostJdkFeature, pinnedJdkFeature, launchJarLocation = null, budgets = budgets)
        val location = jarPath.fileName?.toString() ?: jarPath.toString()
        val bytes = readRegularFileBounded(jarPath, location, ctx) ?: return finalizeUnits(ctx)
        loadArchiveBytes(bytes, location, isLaunchJar = false, ctx = ctx, depth = 0)
        return finalizeUnits(ctx)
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
        Files.walkFileTree(
            rootAbs,
            object : SimpleFileVisitor<Path>() {
                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    val rel = rootAbs.relativize(file).toString().replace('\\', '/')
                    recordDirectoryEntry(rel, file, attrs, archives, looseClasses, ctx)
                    return FileVisitResult.CONTINUE
                }

                override fun visitFileFailed(
                    file: Path,
                    exc: IOException,
                ): FileVisitResult {
                    val rel = rootAbs.relativize(file).toString().replace('\\', '/')
                    ctx.globalGaps.add(unanalyzedArtifactGap(rel, "Unreadable path during directory scan: ${exc.javaClass.simpleName}"))
                    return FileVisitResult.CONTINUE
                }
            },
        )
        archives.sortedBy { it.first }.forEach { (rel, file) ->
            readRegularFileBounded(file, rel, ctx)?.let { loadArchiveBytes(it, rel, isLaunchJar = false, ctx = ctx, depth = 0) }
        }
        loadLooseClassTrees(looseClasses.sortedBy { it.first }, ctx)
        return finalizeUnits(ctx)
    }

    private fun recordDirectoryEntry(
        rel: String,
        file: Path,
        attrs: BasicFileAttributes,
        archives: MutableList<Pair<String, Path>>,
        looseClasses: MutableList<Pair<String, Path>>,
        ctx: LoadContext,
    ) {
        val isArchive = rel.endsWith(".jar") || rel.endsWith(".war")
        val isClass = rel.endsWith(".class")
        if (!isArchive && !isClass) return
        when {
            attrs.isRegularFile -> {
                if (isArchive) archives.add(rel to file) else looseClasses.add(rel to file)
            }
            attrs.isSymbolicLink -> {
                if (Files.isRegularFile(file)) {
                    if (isArchive) archives.add(rel to file) else looseClasses.add(rel to file)
                } else {
                    ctx.globalGaps.add(unanalyzedArtifactGap(rel, "Broken or non-regular symlink in scan directory"))
                }
            }
        }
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
            when {
                item.virtualPath.endsWith(".jar") || item.virtualPath.endsWith(".war") -> {
                    val bytes = readRegularFileBounded(item.hostFile, item.virtualPath, ctx) ?: continue
                    val isLaunch = staged.launchJarLocation != null && item.virtualPath == staged.launchJarLocation
                    loadArchiveBytes(bytes, item.virtualPath, isLaunchJar = isLaunch, ctx = ctx, depth = 0)
                }
                item.virtualPath.endsWith(".class") -> looseClasses.add(item.virtualPath to item.hostFile)
            }
        }
        loadLooseClassTrees(looseClasses, ctx)
        return finalizeUnits(ctx)
    }

    private fun readRegularFileBounded(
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
    ) {
        if (depth > ctx.budgets.maxNestedJarDepth) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Nested archive depth exceeded limit (${ctx.budgets.maxNestedJarDepth})"))
            return
        }
        val unpacked = unpackArchive(rawBytes, location, ctx) ?: return
        val sha256 = Sha256.hex(rawBytes)
        val nestedJars = unpacked.entries.entries
            .filter { (name, _) -> isDirectNestedJar(name) }
            .sortedBy { it.key }
        if (nestedJars.isNotEmpty()) {
            decomposeNestedArchive(nestedJars, unpacked, location, sha256, ctx, depth)
        } else {
            if (!recordUnpackedBudget(unpacked.entries, location, ctx)) return
            buildUnitFromEntries(unpacked.entries, location, sha256, isLaunchJar, unpacked.fallbackWarning, ctx)
        }
    }

    private fun recordUnpackedBudget(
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
        val strictErr: String
        val strictEntries =
            try {
                return UnpackedEntries(ZipHygieneScanner.readVerifiedEntries(rawBytes, location).second, fallbackWarning = null)
            } catch (ex: SbobFailureException) {
                strictErr = ex.message.orEmpty()
                null
            }
        val fallback = strictEntries ?: XrayZipFallbackReader.readBoundedZipFallback(rawBytes, location, ctx.budgets)
        if (fallback == null) {
            ctx.globalGaps.add(unanalyzedArtifactGap(location, "Archive failed strict ZIP hygiene ($strictErr) and bounded fallback parsing failed"))
            return null
        }
        return UnpackedEntries(fallback, fallbackWarning = strictErr)
    }

    private fun decomposeNestedArchive(
        nestedJars: List<Map.Entry<String, ByteArray>>,
        unpacked: UnpackedEntries,
        location: String,
        sha256: String,
        ctx: LoadContext,
        depth: Int,
    ) {
        val outerEntries = TreeMap<String, ByteArray>()
        unpacked.entries.forEach { (name, bytes) -> if (!isDirectNestedJar(name)) outerEntries[name] = bytes }
        if (!recordUnpackedBudget(outerEntries, location, ctx)) return
        nestedJars.forEach { (nestedName, nestedBytes) ->
            loadArchiveBytes(nestedBytes, "$location!/$nestedName", isLaunchJar = false, ctx = ctx, depth = depth + 1)
        }
        val outerClassPrefix = outerClassPrefixes.firstOrNull { p -> outerEntries.keys.any { it.startsWith(p) && it.endsWith(".class") } }
        val mainClass =
            if (outerClassPrefix != null) {
                XrayClassfileValidator.parseManifestAttrs(outerEntries["META-INF/MANIFEST.MF"])["Main-Class"]
            } else {
                null
            }
        val filteredOuter =
            if (outerClassPrefix != null && mainClass != null) {
                outerEntries.filterKeys { !UniverseScanner.isNestedLoaderClassPath(it, mainClass) }
            } else {
                outerEntries
            }
        val hasOuterClasses =
            outerClassPrefix != null ||
                filteredOuter.keys.any { it.endsWith(".class") && !it.startsWith("META-INF/") && it != "module-info.class" }
        if (hasOuterClasses) {
            val outerLoc = if (outerClassPrefix != null) "$location!/${outerClassPrefix.removeSuffix("/")}" else "$location!/classes"
            buildUnitFromEntries(filteredOuter, outerLoc, sha256, isAppOverride = true, unpacked.fallbackWarning, ctx)
        }
    }

    private fun buildUnitFromEntries(
        entries: Map<String, ByteArray>,
        location: String,
        sha256: String,
        isAppOverride: Boolean,
        fallbackWarning: String?,
        ctx: LoadContext,
    ) {
        val mainAttrs = XrayClassfileValidator.parseManifestAttrs(entries["META-INF/MANIFEST.MF"])
        val isMultiRelease = mainAttrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        val partition = EntryPartition()
        entries.forEach { (rawName, bytes) -> classifyEntry(rawName, bytes, isMultiRelease, ctx, partition) }
        val (coords, moduleName) = extractCoordinates(entries, mainAttrs, partition.moduleNameFromInfo)
        val roles = detectRoles(entries, mainAttrs, coords, isAppOverride)
        val unitGaps = mutableListOf<XrayGuaranteeGap>()
        val (id, version, embedded) = resolveIdentity(location, coords, moduleName, roles, unitGaps)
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
        ctx.units.add(LoadedArtifactUnit(id, version, sha256, location, embedded, roles, SnapshotUniverse(identity, index), isMultiRelease, partition.mrVersions.toList(), unitGaps))
    }

    private fun classifyEntry(
        rawName: String,
        bytes: ByteArray,
        isMultiRelease: Boolean,
        ctx: LoadContext,
        partition: EntryPartition,
    ) {
        when {
            rawName == "module-info.class" || (rawName.endsWith("/module-info.class") && isRootModuleInfo(rawName)) ->
                partition.moduleNameFromInfo = partition.moduleNameFromInfo ?: XrayClassfileValidator.parseModuleInfoName(bytes)
            isMultiRelease && rawName.startsWith("META-INF/versions/") && rawName.endsWith(".class") ->
                handleVersionedClass(rawName, bytes, ctx, partition)
            rawName.endsWith(".class") && !rawName.startsWith("META-INF/") -> {
                val internal = stripClassPrefix(rawName).removeSuffix(".class")
                if (XrayClassfileValidator.validateClassfile(bytes, internal, ctx.hostJdkFeature, partition.badClassWitnesses, rawName)) {
                    partition.classBytes[internal] = bytes
                }
            }
            nativeLibRegex.matches(rawName) -> partition.nativeLibs.add(ClasspathUniverse.NativeLibraryEntry(rawName, Sha256.hex(bytes)))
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
            unitGaps
                .add(
                    XrayGuaranteeGap(
                        XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK,
                        XrayGuaranteeGapSeverity.WARNING,
                        id,
                        "Strict ZIP Central Directory hygiene rejected archive ($fallbackWarning); bounded ZipInputStream fallback succeeded.",
                        "Parser-differential duplicate or hidden archive entries cannot be ruled out.",
                    ),
                )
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
                if (partition.moduleNameFromInfo == null && ver <= ctx.hostJdkFeature) {
                    partition.moduleNameFromInfo = XrayClassfileValidator.parseModuleInfoName(bytes)
                }
            }
            ver > ctx.hostJdkFeature -> partition.badClassWitnesses.add("$rawName (MR v$ver > host JDK ${ctx.hostJdkFeature})")
            else -> {
                val internal = stripClassPrefix(relPath).removeSuffix(".class")
                if (XrayClassfileValidator.validateClassfile(bytes, internal, ctx.hostJdkFeature, partition.badClassWitnesses, rawName)) {
                    partition.versionedClasses.computeIfAbsent(internal) { TreeMap() }[ver] = bytes
                    partition.mrVersions.add(ver)
                }
            }
        }
    }

    private fun loadLooseClassTrees(
        looseClasses: List<Pair<String, Path>>,
        ctx: LoadContext,
    ) {
        if (looseClasses.isEmpty()) return
        val groups = TreeMap<String, TreeMap<String, ByteArray>>()
        val badByRoot = TreeMap<String, MutableList<String>>()
        val cf = ClassFile.of()
        looseClasses.forEach { (loc, file) -> ingestLooseClass(loc, file, cf, ctx, groups, badByRoot) }
        val allRoots = (groups.keys + badByRoot.keys).toSortedSet()
        allRoots.forEach { root -> emitLooseClassUnit(root, groups[root] ?: TreeMap(), badByRoot[root].orEmpty(), ctx) }
    }

    private fun ingestLooseClass(
        loc: String,
        file: Path,
        cf: ClassFile,
        ctx: LoadContext,
        groups: MutableMap<String, TreeMap<String, ByteArray>>,
        badByRoot: MutableMap<String, MutableList<String>>,
    ) {
        val fallbackRoot = loc.substringBeforeLast('/', "")
        val bytes =
            try {
                if (Files.size(file) > ctx.budgets.maxLooseClassBytes) {
                    badByRoot.computeIfAbsent(fallbackRoot) { mutableListOf() }.add("$loc (exceeds ${ctx.budgets.maxLooseClassBytes} bytes)")
                    return
                }
                Files.readAllBytes(file)
            } catch (_: IOException) {
                badByRoot.computeIfAbsent(fallbackRoot) { mutableListOf() }.add("$loc (unreadable)")
                return
            }
        val localErrors = mutableListOf<String>()
        val parsed = XrayClassfileValidator.parseClassBytesOrNull(bytes, cf, ctx.hostJdkFeature, loc, localErrors)
        if (localErrors.isNotEmpty()) {
            badByRoot.computeIfAbsent(fallbackRoot) { mutableListOf() }.addAll(localErrors)
        }
        if (parsed == null) return
        val internal = parsed.thisClass().asInternalName()
        val suffix = "/$internal.class"
        val root =
            when {
                loc.endsWith(suffix) -> loc.removeSuffix(suffix).ifEmpty { "/" }
                loc == "$internal.class" -> "."
                else -> fallbackRoot.ifEmpty { "." }
            }
        groups.computeIfAbsent(root) { TreeMap() }[internal] = bytes
    }

    private fun emitLooseClassUnit(
        root: String,
        classMap: TreeMap<String, ByteArray>,
        bad: List<String>,
        ctx: LoadContext,
    ) {
        val unitGaps = mutableListOf<XrayGuaranteeGap>()
        val id = "app:$root"
        if (bad.isNotEmpty()) {
            unitGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
                    severity = XrayGuaranteeGapSeverity.INCOMPLETE,
                    subject = id,
                    why = "${bad.size} loose classfile(s) under '$root' could not be parsed.",
                    whatCannotBeGuaranteed = "Effects inside unparsed classfiles are missing from this report.",
                    sampleWitnesses = bad.take(MAX_SAMPLE_WITNESSES),
                ),
            )
        }
        if (classMap.isEmpty()) {
            ctx.globalGaps.addAll(unitGaps)
            return
        }
        val digest = Sha256.hex(classMap.entries.joinToString("\n") { "${it.key}:${Sha256.hex(it.value)}" }.toByteArray(StandardCharsets.UTF_8))
        val index = UniverseIndex(classMap.keys.toSortedSet(), emptySet(), emptySet(), classMap, emptyMap(), emptyList())
        val identity = UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.CLASSPATH_DIR, root.substringAfterLast('/').ifEmpty { "classes" }, emptyMap(), digest, digest, false)
        ctx.units.add(
            LoadedArtifactUnit(id, null, digest, root, emptyList(), setOf(XrayArtifactRole.APP_ARCHIVE), SnapshotUniverse(identity, index), false, emptyList(), unitGaps),
        )
    }

    private fun extractCoordinates(
        entries: Map<String, ByteArray>,
        mainAttrs: Map<String, String>,
        moduleNameFromInfo: String?,
    ): Pair<TreeMap<String, String>, String?> {
        val coords = TreeMap<String, String>()
        entries.forEach { (name, bytes) ->
            if (name.startsWith("META-INF/maven/") && name.endsWith("/pom.properties")) {
                ClasspathCoordinateIndex.parsePomProperties(bytes)?.let { (ga, ver) -> coords[ga] = ver }
            }
        }
        if (coords.isEmpty()) {
            entries.forEach { (name, bytes) ->
                if (name.startsWith("META-INF/maven/") && name.endsWith("/pom.xml")) {
                    ClasspathCoordinateIndex.parsePomXmlCoordinate(name, bytes)?.let { (ga, ver) -> coords[ga] = ver }
                }
            }
        }
        val moduleName =
            mainAttrs["Automatic-Module-Name"]?.trim()?.takeIf { it.isNotEmpty() }
                ?: mainAttrs["Bundle-SymbolicName"]?.substringBefore(';')?.trim()?.takeIf { it.isNotEmpty() }
                ?: moduleNameFromInfo
        return coords to moduleName
    }

    private fun detectRoles(
        entries: Map<String, ByteArray>,
        mainAttrs: Map<String, String>,
        coords: Map<String, String>,
        isAppOverride: Boolean,
    ): Set<XrayArtifactRole> {
        val roles = TreeSet<XrayArtifactRole>()
        if (isAppOverride || (coords.size > 1 && !mainAttrs["Main-Class"].isNullOrBlank())) roles.add(XrayArtifactRole.APP_ARCHIVE)
        if (!mainAttrs["Premain-Class"].isNullOrBlank() || !mainAttrs["Agent-Class"].isNullOrBlank() || !mainAttrs["Launcher-Agent-Class"].isNullOrBlank()) {
            roles.add(XrayArtifactRole.JVM_AGENT)
        }
        if (entries.containsKey("META-INF/services/javax.annotation.processing.Processor")) roles.add(XrayArtifactRole.ANNOTATION_PROCESSOR)
        if (entries.keys.any { it.startsWith("META-INF/gradle-plugins/") && it.endsWith(".properties") }) roles.add(XrayArtifactRole.GRADLE_PLUGIN)
        if (entries.containsKey("META-INF/maven/plugin.xml")) roles.add(XrayArtifactRole.MAVEN_PLUGIN)
        if (entries.keys.any { it.startsWith("META-INF/services/") && !it.endsWith("/") }) roles.add(XrayArtifactRole.SERVICE_PROVIDER)
        if (XrayArtifactRole.APP_ARCHIVE !in roles) roles.add(XrayArtifactRole.LIBRARY)
        return roles
    }

    private fun resolveIdentity(
        location: String,
        coords: TreeMap<String, String>,
        moduleName: String?,
        roles: Set<XrayArtifactRole>,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ): Triple<String, String?, List<String>> =
        when {
            coords.size == 1 -> Triple(coords.firstKey(), coords.values.first(), emptyList())
            coords.size > 1 -> resolveShadedIdentity(location, coords, moduleName, roles, unitGaps)
            moduleName != null -> Triple("module:$moduleName", null, emptyList())
            XrayArtifactRole.APP_ARCHIVE in roles -> Triple("app:$location", null, emptyList())
            else -> resolveFallbackIdentity(location, unitGaps)
        }

    private fun resolveShadedIdentity(
        location: String,
        coords: TreeMap<String, String>,
        moduleName: String?,
        roles: Set<XrayArtifactRole>,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ): Triple<String, String?, List<String>> {
        val embedded = coords.keys.toList()
        val baseId = moduleName?.let { "module:$it" } ?: if (XrayArtifactRole.APP_ARCHIVE in roles) "app:$location" else "jar:${jarStem(location)}"
        unitGaps.add(
            XrayGuaranteeGap(
                XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
                XrayGuaranteeGapSeverity.WARNING,
                baseId,
                "Archive contains ${coords.size} distinct Maven pom.properties entries (shaded uber-JAR).",
                "Capabilities are aggregated across shaded dependencies and cannot be attributed separately per coordinate.",
                embedded.take(MAX_SAMPLE_WITNESSES),
            ),
        )
        return Triple(baseId, null, embedded)
    }

    private fun resolveFallbackIdentity(
        location: String,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ): Triple<String, String?, List<String>> {
        val fallbackId = "jar:${jarStem(location)}"
        unitGaps.add(
            XrayGuaranteeGap(
                XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
                XrayGuaranteeGapSeverity.WARNING,
                fallbackId,
                "Archive lacks Maven pom.properties/pom.xml, JPMS module-info, and Automatic-Module-Name metadata.",
                "Coordinate-level identity fell back to filename stem.",
            ),
        )
        return Triple(fallbackId, null, emptyList())
    }

    private fun finalizeUnits(ctx: LoadContext): LoadResult {
        val resolved = mutableListOf<LoadedArtifactUnit>()
        ctx.units.groupBy { it.id }.toSortedMap().forEach { (_, group) ->
            if (group.size == 1) {
                resolved.add(group.first())
            } else {
                group.sortedBy { it.location }.forEach { unit ->
                    val disambiguated = "${unit.id}@${unit.location}"
                    val dupGap =
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
                            XrayGuaranteeGapSeverity.WARNING,
                            disambiguated,
                            "Multiple artifacts (${group.size}) resolved to coordinate '${unit.id}'; disambiguated by location.",
                            "Classpath shadowing order determines which version executes at runtime.",
                        )
                    resolved.add(unit.copy(id = disambiguated, initialGaps = unit.initialGaps.map { it.copy(subject = disambiguated) } + dupGap))
                }
            }
        }
        return LoadResult(units = resolved.sortedBy { it.id }, globalGaps = ctx.globalGaps)
    }

    private fun isDirectNestedJar(name: String): Boolean = name.endsWith(".jar") && nestedLibPrefixes.any { prefix -> name.startsWith(prefix) && !name.removePrefix(prefix).contains('/') }

    private fun isRootModuleInfo(path: String): Boolean = outerClassPrefixes.any { path == "${it}module-info.class" }

    private fun stripClassPrefix(rawName: String): String = outerClassPrefixes.firstOrNull { rawName.startsWith(it) }?.let { rawName.removePrefix(it) } ?: rawName

    private fun jarStem(location: String): String {
        val file = location.substringAfterLast('/').removeSuffix(".jar").removeSuffix(".war")
        return file.replace(trailingVersionRegex, "").ifEmpty { file }
    }

    private fun unanalyzedArtifactGap(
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
