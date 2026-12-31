package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.LibraryJarOrigin
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.UniverseIdentity
import dev.mazewall.sbob.core.UniverseIndex
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.nio.charset.StandardCharsets
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal class UniverseBuilder(
    private val runtimeKind: RuntimeKind,
    private val packagingLayout: PackagingLayout,
    private val jarName: String,
    private val unsealedArchiveSha256: String,
    private val isSignedOuterJar: Boolean,
    private val hasNestedRoot: Boolean,
    private val hasGenuineNestedLauncher: Boolean = false,
    private val manifestMainClass: String? = null,
    initialManifest: Map<String, String> = emptyMap(),
    private val canonicalHashOverride: String? = null,
) {
    private val canonicalEntries = TreeMap<String, ByteArray>()
    private val mainAttributes = linkedMapOf<String, String>().apply { putAll(initialManifest) }
    private val appClasses = sortedSetOf<String>()
    private val libClasses = sortedSetOf<String>()
    private val loaderClasses = sortedSetOf<String>()
    private val classBytesByName = linkedMapOf<String, ByteArray>()
    private val resourcesByPath = linkedMapOf<String, MutableList<ByteArray>>()
    private val nativeLibs = mutableListOf<ClasspathUniverse.NativeLibraryEntry>()
    private val versionedClassBytes = TreeMap<String, MutableMap<Int, ByteArray>>()
    private val outerVersionedAppClasses = TreeMap<String, MutableMap<Int, ByteArray>>()
    private val appJarVersionedClasses = TreeMap<String, MutableMap<Int, ByteArray>>()
    private var outerMultiRelease = false
    private val libraryJarNames = sortedSetOf<String>()
    private val libraryOriginsByJar = TreeMap<String, LibraryJarOrigin>()
    private val classToLibraryJar = LinkedHashMap<String, String>()
    private val versionedClassJar = LinkedHashMap<String, String>()

    fun ingestTopLevelEntry(
        name: String,
        content: ByteArray,
    ) {
        canonicalEntries[name] = content
        if (name == UniverseScanner.JAR_MANIFEST) {
            parseManifest(content)
            outerMultiRelease = UniverseScanner.isMultiReleaseManifest(content, jarName)
            return
        }
        if (hasNestedRoot) {
            ingestNestedRootEntry(name, content)
        } else {
            ingestFlatEntry(name, content)
        }
    }

    private fun ingestNestedRootEntry(
        name: String,
        content: ByteArray,
    ) {
        when {
            hasGenuineNestedLauncher && UniverseScanner.isNestedLoaderClassPath(name, manifestMainClass) -> {
                val internal = name.removeSuffix(UniverseScanner.CLASS_SUFFIX)
                loaderClasses.add(internal)
                classBytesByName.putIfAbsent(internal, content)
            }
            name.startsWith(UniverseScanner.BOOT_INF_CLASSES) -> ingestAppEntry(UniverseScanner.BOOT_INF_CLASSES, name.removePrefix(UniverseScanner.BOOT_INF_CLASSES), content)
            name.startsWith(UniverseScanner.WEB_INF_CLASSES) -> ingestAppEntry(UniverseScanner.WEB_INF_CLASSES, name.removePrefix(UniverseScanner.WEB_INF_CLASSES), content)
            (name.startsWith(UniverseScanner.BOOT_INF_LIB) || name.startsWith(UniverseScanner.WEB_INF_LIB)) && name.endsWith(".jar") ->
                ingestLibraryJar(name, content)
            !hasGenuineNestedLauncher -> ingestFlatEntry(name, content)
            else -> ingestGenericResourceOrNative(name, content)
        }
    }

    private fun ingestFlatEntry(
        name: String,
        content: ByteArray,
    ) {
        val overlay = UniverseScanner.parseVersionedClassEntry(name)
        when {
            overlay != null ->
                outerVersionedAppClasses.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, content)
            name.startsWith(UniverseScanner.PLAIN_LIB) && name.endsWith(".jar") -> ingestLibraryJar(name, content)
            !name.startsWith(UniverseScanner.META_INF_PREFIX) && name.endsWith(UniverseScanner.CLASS_SUFFIX) && name != UniverseScanner.MODULE_INFO_CLASS -> {
                val internal = name.removeSuffix(UniverseScanner.CLASS_SUFFIX)
                if (classBytesByName.putIfAbsent(internal, content) == null) {
                    appClasses.add(internal)
                }
            }
            else -> ingestGenericResourceOrNative(name, content)
        }
    }

    fun putManifestAttributeIfAbsent(
        key: String,
        value: String,
    ) {
        if (value.isNotBlank()) {
            mainAttributes.putIfAbsent(key, value)
        }
    }

    fun ingestAppJar(
        jarEntryPath: String,
        jarBytes: ByteArray,
    ) {
        canonicalEntries.putIfAbsent(jarEntryPath, jarBytes)
        val (_, nestedEntries) = ZipHygieneScanner.readVerifiedEntries(jarBytes, jarEntryPath, allowDuplicateDirectories = true)
        val isMr = ingestAppJarManifest(nestedEntries[UniverseScanner.JAR_MANIFEST], jarEntryPath)
        val appVersioned = HashMap<String, MutableMap<Int, ByteArray>>()
        for ((entryName, bytes) in nestedEntries) {
            ingestAppJarEntry(entryName, bytes, appVersioned)
        }
        if (isMr) {
            mergeAppJarOverlays(appVersioned)
        }
    }

    private fun ingestAppJarManifest(
        manifestBytes: ByteArray?,
        jarEntryPath: String,
    ): Boolean {
        manifestBytes ?: return false
        val attrs = UniverseScanner.parseManifestSafe(manifestBytes, jarEntryPath).mainAttributes
        attrs.getValue("Main-Class")?.trim()?.let { putManifestAttributeIfAbsent("Main-Class", it) }
        attrs.getValue("Start-Class")?.trim()?.let { putManifestAttributeIfAbsent("Start-Class", it) }
        return attrs.getValue("Multi-Release")?.trim()?.equals("true", ignoreCase = true) == true
    }

    private fun ingestAppJarEntry(
        entryName: String,
        bytes: ByteArray,
        appVersioned: MutableMap<String, MutableMap<Int, ByteArray>>,
    ) {
        val overlay = UniverseScanner.parseVersionedClassEntry(entryName)
        when {
            entryName == UniverseScanner.JAR_MANIFEST -> Unit
            overlay != null -> appVersioned.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, bytes)
            !entryName.startsWith(UniverseScanner.META_INF_PREFIX) && entryName.endsWith(UniverseScanner.CLASS_SUFFIX) && entryName != UniverseScanner.MODULE_INFO_CLASS -> {
                val internal = entryName.removeSuffix(UniverseScanner.CLASS_SUFFIX)
                if (classBytesByName.putIfAbsent(internal, bytes) == null) {
                    appClasses.add(internal)
                }
            }
            else -> ingestGenericResourceOrNative(entryName, bytes)
        }
    }

    private fun mergeAppJarOverlays(appVersioned: Map<String, Map<Int, ByteArray>>) {
        for ((internal, byVer) in appVersioned) {
            val target = appJarVersionedClasses.getOrPut(internal) { TreeMap() }
            byVer.forEach { (v, b) -> target.putIfAbsent(v, b) }
        }
    }

    fun ingestLibraryJar(
        jarEntryPath: String,
        jarBytes: ByteArray,
    ) {
        canonicalEntries.putIfAbsent(jarEntryPath, jarBytes)
        val jarName = jarEntryPath.substringAfterLast('/')
        libraryJarNames.add(jarName)
        val (_, nestedEntries) = ZipHygieneScanner.readVerifiedEntries(jarBytes, jarEntryPath, allowDuplicateDirectories = true)
        val canonicalSha = UniverseScanner.computeCanonicalHash(nestedEntries)
        val insertedBase = HashSet<String>()
        val versioned = HashMap<String, MutableMap<Int, ByteArray>>()
        val jarCoords = TreeMap<String, MutableSet<String>>()
        val jarManifestModules = sortedSetOf<String>()
        val jarClasses = sortedSetOf<String>()
        val embeddedManifestYaml =
            nestedEntries[SbobSealManifest.PATH_LIBRARY_YAML]?.toString(StandardCharsets.UTF_8)
        var multiRelease = false
        for ((entryName, bytes) in nestedEntries) {
            recordJarMetadata(entryName, bytes, jarCoords, jarManifestModules)
            if (ingestLibraryJarEntry(entryName, bytes, versioned, insertedBase, jarName, jarClasses)) {
                multiRelease = true
            }
        }
        if (multiRelease) {
            mergeVersionedOverlays(versioned, insertedBase, jarName, jarClasses)
        }
        recordLibraryOrigin(jarName, jarCoords, jarManifestModules, jarClasses, embeddedManifestYaml, canonicalSha)
    }

    private fun ingestLibraryJarEntry(
        entryName: String,
        bytes: ByteArray,
        versioned: MutableMap<String, MutableMap<Int, ByteArray>>,
        insertedBase: MutableSet<String>,
        jarName: String,
        jarClasses: MutableSet<String>,
    ): Boolean {
        val overlay = UniverseScanner.parseVersionedClassEntry(entryName)
        when {
            overlay != null -> versioned.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, bytes)
            entryName == UniverseScanner.JAR_MANIFEST -> {
                val isMr = UniverseScanner.isMultiReleaseManifest(bytes, jarName)
                val _ = ingestLibraryEntry(entryName, bytes)
                return isMr
            }
            ingestLibraryEntry(entryName, bytes) -> {
                val internal = entryName.removeSuffix(UniverseScanner.CLASS_SUFFIX)
                jarClasses.add(internal)
                insertedBase.add(internal)
                classToLibraryJar.putIfAbsent(internal, jarName)
            }
        }
        return false
    }

    private fun mergeVersionedOverlays(
        versioned: Map<String, Map<Int, ByteArray>>,
        insertedBase: Set<String>,
        jarName: String,
        jarClasses: MutableSet<String>,
    ) {
        for ((internal, byVersion) in versioned) {
            val alreadyOverlayed = internal in versionedClassBytes
            val ownedByThisJar = internal in insertedBase
            val unclaimed = internal !in classBytesByName && !alreadyOverlayed
            if ((ownedByThisJar && !alreadyOverlayed) || unclaimed) {
                jarClasses.add(internal)
                versionedClassBytes.getOrPut(internal) { TreeMap() }.putAll(byVersion)
                if (unclaimed) {
                    versionedClassJar.putIfAbsent(internal, jarName)
                }
            }
        }
    }

    private fun recordJarMetadata(
        entryName: String,
        bytes: ByteArray,
        jarCoords: MutableMap<String, MutableSet<String>>,
        jarManifestModules: MutableSet<String>,
    ) {
        when {
            entryName == UniverseScanner.JAR_MANIFEST -> ClasspathCoordinateIndex.extractManifestModuleNames(bytes, jarManifestModules)
            entryName == UniverseScanner.MODULE_INFO_CLASS || (entryName.startsWith(UniverseScanner.VERSIONS_PREFIX) && entryName.endsWith("/$UniverseScanner.MODULE_INFO_CLASS")) ->
                extractModuleInfoName(bytes)?.let(jarManifestModules::add)
            entryName.startsWith("META-INF/maven/") && entryName.endsWith("/pom.properties") ->
                ClasspathCoordinateIndex.parsePomProperties(bytes)?.let { (c, v) ->
                    jarCoords.computeIfAbsent(c) { sortedSetOf() }.add(v)
                }
            entryName.startsWith("META-INF/maven/") && entryName.endsWith("/pom.xml") ->
                ClasspathCoordinateIndex.parsePomXmlCoordinate(entryName, bytes)?.let { (c, v) ->
                    jarCoords.computeIfAbsent(c) { sortedSetOf() }.add(v)
                }
        }
    }

    // SUPPRESSION-RATIONALE: [jdk-classfile-parse-bounds]
    @Suppress("TooGenericExceptionCaught")
    private fun extractModuleInfoName(bytes: ByteArray): String? =
        try {
            val model = ClassFile.of().parse(bytes)
            val attr = model.findAttribute(Attributes.module()).orElse(null)
            val nameEntry = attr?.moduleName()?.name()
            nameEntry?.stringValue()
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: IndexOutOfBoundsException) {
            null
        }

    private fun recordLibraryOrigin(
        jarName: String,
        jarCoords: Map<String, Set<String>>,
        jarManifestModules: Set<String>,
        jarClasses: Set<String>,
        embeddedLibraryManifestYaml: String? = null,
        canonicalContentSha256: String? = null,
    ) {
        val prev = libraryOriginsByJar[jarName]
        if (prev == null) {
            libraryOriginsByJar[jarName] =
                LibraryJarOrigin(
                    jarName = jarName,
                    mavenCoords = jarCoords.mapValues { it.value.toSortedSet() },
                    manifestModuleNames = jarManifestModules.toSortedSet(),
                    classNames = jarClasses.toSortedSet(),
                    embeddedLibraryManifestYaml = embeddedLibraryManifestYaml,
                    canonicalContentSha256 = canonicalContentSha256,
                )
            return
        }
        val mergedCoords = TreeMap<String, MutableSet<String>>()
        prev.mavenCoords.forEach { (k, v) -> mergedCoords.computeIfAbsent(k) { sortedSetOf() }.addAll(v) }
        jarCoords.forEach { (k, v) -> mergedCoords.computeIfAbsent(k) { sortedSetOf() }.addAll(v) }
        libraryOriginsByJar[jarName] =
            LibraryJarOrigin(
                jarName = jarName,
                mavenCoords = mergedCoords,
                manifestModuleNames = (prev.manifestModuleNames + jarManifestModules).toSortedSet(),
                classNames = (prev.classNames + jarClasses).toSortedSet(),
                embeddedLibraryManifestYaml = prev.embeddedLibraryManifestYaml ?: embeddedLibraryManifestYaml,
                canonicalContentSha256 = prev.canonicalContentSha256 ?: canonicalContentSha256,
            )
    }

    fun build(): ClasspathUniverse {
        val versionedApps = LinkedHashSet<String>()
        val mergedAppOverlays = if (outerMultiRelease) listOf(outerVersionedAppClasses, appJarVersionedClasses) else listOf(appJarVersionedClasses)
        val appOverlayVersions = HashMap<String, MutableSet<Int>>()
        for (overlayMap in mergedAppOverlays) {
            for ((internal, byVersion) in overlayMap) {
                versionedApps.add(internal)
                val target = versionedClassBytes.getOrPut(internal) { TreeMap() }
                val seen = appOverlayVersions.getOrPut(internal) { HashSet() }
                byVersion.forEach { (v, b) -> if (seen.add(v)) target[v] = b }
            }
        }
        return SnapshotUniverse(
            identity =
                UniverseIdentity(
                    runtimeKind = runtimeKind,
                    packagingLayout = packagingLayout,
                    jarName = jarName,
                    mainAttributes = mainAttributes.toMap(),
                    canonicalContentSha256 = canonicalHashOverride ?: UniverseScanner.computeCanonicalHash(canonicalEntries),
                    unsealedArchiveSha256 = unsealedArchiveSha256,
                    isSignedOuterJar = isSignedOuterJar,
                ),
            index =
                UniverseIndex(
                    appClassNames = appClasses.toSortedSet(),
                    libraryClassNames = libClasses.toSortedSet(),
                    loaderClassNames = loaderClasses.toSortedSet(),
                    classBytesByName = classBytesByName.toMap(),
                    resourcesByPath = resourcesByPath.mapValues { it.value.toList() },
                    nativeLibraryEntries = nativeLibs.sortedWith(compareBy({ it.entryPath }, { it.sha256 })),
                    versionedClassBytes = versionedClassBytes.mapValues { (_, byVersion) -> byVersion.toSortedMap() },
                    libraryJarNames = libraryJarNames.toSortedSet(),
                    libraryOriginsByJar = libraryOriginsByJar.toMap(),
                    classToLibraryJar = classToLibraryJar.toMap(),
                    versionedClassJar = versionedClassJar.toMap(),
                    versionedAppClasses = versionedApps,
                ),
        )
    }

    private fun parseManifest(bytes: ByteArray) {
        val manifest = UniverseScanner.parseManifestSafe(bytes, jarName)
        for ((k, v) in manifest.mainAttributes) {
            mainAttributes[k.toString()] = v.toString()
        }
    }

    private fun ingestAppEntry(
        prefix: String,
        relPath: String,
        content: ByteArray,
    ) {
        if (relPath.endsWith(UniverseScanner.CLASS_SUFFIX) && !relPath.endsWith(UniverseScanner.MODULE_INFO_CLASS) && !relPath.startsWith(UniverseScanner.META_INF_PREFIX)) {
            val internal = relPath.removeSuffix(UniverseScanner.CLASS_SUFFIX)
            appClasses.add(internal)
            classBytesByName[internal] = content
        } else {
            addResource("$prefix$relPath", content)
            addResource(relPath, content)
            recordIfNative("$prefix$relPath", content)
        }
    }

    /** Ingests one nested library entry; returns true when it supplied the first (winning) bytes of a class. */
    private fun ingestLibraryEntry(
        nestedName: String,
        content: ByteArray,
    ): Boolean {
        if (nestedName.endsWith(UniverseScanner.CLASS_SUFFIX) && !nestedName.endsWith(UniverseScanner.MODULE_INFO_CLASS)) {
            if (!nestedName.startsWith(UniverseScanner.META_INF_PREFIX)) {
                val internal = nestedName.removeSuffix(UniverseScanner.CLASS_SUFFIX)
                if (classBytesByName.putIfAbsent(internal, content) == null) {
                    libClasses.add(internal)
                    return true
                }
            }
        } else {
            addResource(nestedName, content)
            recordIfNative(nestedName, content)
        }
        return false
    }

    private fun ingestGenericResourceOrNative(
        name: String,
        content: ByteArray,
    ) {
        if (!name.startsWith(SbobSealManifest.SBOB_PREFIX)) {
            addResource(name, content)
            recordIfNative(name, content)
        }
    }

    private fun addResource(
        path: String,
        content: ByteArray,
    ) {
        resourcesByPath.computeIfAbsent(path) { mutableListOf() }.add(content)
    }

    private fun recordIfNative(
        path: String,
        content: ByteArray,
    ) {
        if (UniverseScanner.isLinuxSharedLibrary(path)) {
            nativeLibs.add(ClasspathUniverse.NativeLibraryEntry(path, Sha256.hex(content)))
        }
    }
}
