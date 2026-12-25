package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
import io.mazewall.sbob.core.LibraryJarOrigin
import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.core.UniverseIdentity
import io.mazewall.sbob.core.UniverseIndex
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.SbobFailureException
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import java.util.TreeMap
import java.util.jar.Manifest
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object UniverseScanner {
    private const val BOOT_INF_PREFIX = "BOOT-INF/"
    private const val BOOT_INF_CLASSES = "BOOT-INF/classes/"
    private const val BOOT_INF_LIB = "BOOT-INF/lib/"
    private const val WEB_INF_PREFIX = "WEB-INF/"
    private const val WEB_INF_CLASSES = "WEB-INF/classes/"
    private const val WEB_INF_LIB = "WEB-INF/lib/"
    private const val PLAIN_LIB = "lib/"
    private const val META_INF_PREFIX = "META-INF/"
    private const val CLASS_SUFFIX = ".class"
    private const val MODULE_INFO_CLASS = "module-info.class"
    private const val JAR_MANIFEST = "META-INF/MANIFEST.MF"
    private const val VERSIONS_PREFIX = "META-INF/versions/"
    private const val MIN_MULTI_RELEASE_VERSION = 9
    private const val HEX_BUFFER_CAPACITY = 4096
    private val linuxSharedLibraryName = Regex(""".*\.so(\.\d+)*""")

    fun hasNestedClassesRoot(entryNames: Collection<String>): Boolean = entryNames.any { it.startsWith(BOOT_INF_CLASSES) || it.startsWith(WEB_INF_CLASSES) }

    fun extractMainClass(manifestBytes: ByteArray?): String? {
        if (manifestBytes == null) {
            return null
        }
        return Manifest(ByteArrayInputStream(manifestBytes))
            .mainAttributes
            .getValue("Main-Class")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
    }

    fun isNestedLoaderClassPath(
        path: String,
        mainClass: String?,
    ): Boolean {
        val isTopLevelClass =
            !path.startsWith(BOOT_INF_PREFIX) &&
                !path.startsWith(WEB_INF_PREFIX) &&
                !path.startsWith(META_INF_PREFIX) &&
                path.endsWith(CLASS_SUFFIX) &&
                path != MODULE_INFO_CLASS
        if (!isTopLevelClass) {
            return false
        }
        val mainInternal = mainClass?.trim()?.takeIf { it.isNotEmpty() }?.replace('.', '/') ?: return false
        val pkg = mainInternal.substringBeforeLast('/', "")
        val loaderPrefix =
            when {
                pkg.endsWith("/launch") -> "${pkg.removeSuffix("/launch")}/"
                pkg.isNotEmpty() -> "$pkg/"
                else -> ""
            }
        return if (loaderPrefix.isEmpty()) {
            path == "$mainInternal$CLASS_SUFFIX"
        } else {
            path.startsWith(loaderPrefix)
        }
    }

    fun loadFatJarBytes(
        jarFileName: String,
        rawJarBytes: ByteArray,
        layout: PackagingLayout,
        scan: ZipHygieneScanner.CentralDirectoryScan,
    ): ClasspathUniverse {
        val unsealedSha = Sha256.hex(rawJarBytes)
        val (_, rawEntries) = ZipHygieneScanner.readVerifiedEntries(rawJarBytes, jarFileName)
        val hasNestedRoot = hasNestedClassesRoot(rawEntries.keys)
        val manifestMainClass = extractMainClass(rawEntries[JAR_MANIFEST])
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            packagingLayout = layout,
            jarName = jarFileName,
            unsealedArchiveSha256 = unsealedSha,
            isSignedOuterJar = scan.hasOuterSignature,
            hasNestedRoot = hasNestedRoot,
            manifestMainClass = manifestMainClass,
        )
        for ((entryName, content) in rawEntries) {
            builder.ingestTopLevelEntry(entryName, content)
        }
        return builder.build()
    }

    fun loadExtractedLauncher(appRoot: Path): ClasspathUniverse {
        requireExtractedLauncherDir(appRoot)
        val entries = TreeMap<String, ByteArray>()
        var hasOuterSig = false
        Files.walk(appRoot).use { stream ->
            val paths = stream.toList()
            for (path in paths) {
                if (Files.isSymbolicLink(path)) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Symlink prohibited inside extracted appRoot: $path",
                    )
                }
                if (Files.isRegularFile(path)) {
                    val rel = appRoot.relativize(path).invariantSeparatorsPathString
                    if (ZipHygieneScanner.isSignatureEntry(rel)) {
                        hasOuterSig = true
                    }
                    entries[rel] = Files.readAllBytes(path)
                }
            }
        }
        val manifestMainClass = extractMainClass(entries[JAR_MANIFEST])
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER,
            jarName = appRoot.fileName.toString(),
            unsealedArchiveSha256 = computeCanonicalHash(entries),
            isSignedOuterJar = hasOuterSig,
            hasNestedRoot = hasNestedClassesRoot(entries.keys),
            manifestMainClass = manifestMainClass,
        )
        for ((relPath, content) in entries) {
            builder.ingestTopLevelEntry(relPath, content)
        }
        return builder.build()
    }

    fun loadClasspathDir(appRoot: Path): ClasspathUniverse {
        requireExtractedLauncherDir(appRoot)
        val (entries, hasOuterSig) = collectDirectoryEntries(appRoot, "CLASSPATH_DIR appRoot")
        val rawHash = computeCanonicalHash(entries)
        val builder =
            UniverseBuilder(
                runtimeKind = RuntimeKind.HOTSPOT_AOT,
                packagingLayout = PackagingLayout.CLASSPATH_DIR,
                jarName = appRoot.fileName.toString(),
                unsealedArchiveSha256 = rawHash,
                isSignedOuterJar = hasOuterSig,
                hasNestedRoot = false,
                canonicalHashOverride = rawHash,
            )
        for ((relPath, content) in entries) {
            ingestClasspathDirEntry(builder, relPath, content)
        }
        return builder.build()
    }

    private fun collectDirectoryEntries(
        appRoot: Path,
        label: String,
    ): Pair<TreeMap<String, ByteArray>, Boolean> {
        val entries = TreeMap<String, ByteArray>()
        var hasOuterSig = false
        Files.walk(appRoot).use { stream ->
            for (path in stream.toList()) {
                if (Files.isSymbolicLink(path)) {
                    throw SbobFailureException(
                        ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                        "Symlink prohibited inside $label: $path",
                    )
                }
                if (Files.isRegularFile(path)) {
                    val rel = appRoot.relativize(path).invariantSeparatorsPathString
                    if (ZipHygieneScanner.isSignatureEntry(rel)) {
                        hasOuterSig = true
                    }
                    entries[rel] = Files.readAllBytes(path)
                }
            }
        }
        return entries to hasOuterSig
    }

    private fun ingestClasspathDirEntry(
        builder: UniverseBuilder,
        relPath: String,
        content: ByteArray,
    ) {
        when {
            relPath.startsWith(SbobSealManifest.SBOB_PREFIX) -> Unit
            relPath.startsWith("classes/") -> builder.ingestTopLevelEntry(relPath.removePrefix("classes/"), content)
            relPath.startsWith("resources/") -> builder.ingestTopLevelEntry(relPath.removePrefix("resources/"), content)
            relPath.endsWith(".jar") && (relPath.startsWith("app/") || relPath.startsWith("quarkus/")) ->
                builder.ingestAppJar(relPath, content)
            relPath.endsWith(".jar") && (relPath.startsWith("lib/") || relPath.startsWith("libs/")) ->
                builder.ingestLibraryJar(relPath, content)
            relPath.endsWith(".jar") && !relPath.contains('/') ->
                ingestRootClasspathJar(builder, relPath, content)
            else -> builder.ingestTopLevelEntry(relPath, content)
        }
    }

    private fun ingestRootClasspathJar(
        builder: UniverseBuilder,
        relPath: String,
        content: ByteArray,
    ) {
        val (_, nestedEntries) = ZipHygieneScanner.readVerifiedEntries(content, relPath, allowDuplicateDirectories = true)
        val mc = extractMainClass(nestedEntries[JAR_MANIFEST])
        if (mc != null) {
            builder.putManifestAttributeIfAbsent("Main-Class", mc)
        }
        if (relPath == "quarkus-run.jar" || mc == null) {
            builder.ingestLibraryJar(relPath, content)
        } else {
            builder.ingestAppJar(relPath, content)
        }
    }

    private fun requireExtractedLauncherDir(appRoot: Path) {
        if (Files.isSymbolicLink(appRoot)) {
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Extracted launcher appRoot must not be a symbolic link: $appRoot",
            )
        }
        if (!Files.isDirectory(appRoot, LinkOption.NOFOLLOW_LINKS)) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Extracted launcher appRoot is not a directory: $appRoot",
            )
        }
    }

    fun loadPreNativeClasspath(
        classesDirs: List<Path>,
        dependencyJars: List<Path>,
        entryClass: String,
        artifactName: String,
        manifestAttributes: Map<String, String> = emptyMap(),
    ): ClasspathUniverse {
        val initialManifest =
            LinkedHashMap<String, String>().apply {
                put("Main-Class", entryClass.replace('/', '.'))
                putAll(manifestAttributes)
            }
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.GRAALVM_NATIVE,
            packagingLayout = PackagingLayout.NATIVE_BINARY,
            jarName = artifactName,
            unsealedArchiveSha256 = Sha256.hexUtf8("$entryClass:$artifactName"),
            isSignedOuterJar = false,
            hasNestedRoot = false,
            initialManifest = initialManifest,
        )
        for (dir in classesDirs) {
            ingestExplodedClassesDir(dir, builder)
        }
        for (jar in dependencyJars) {
            if (Files.isRegularFile(jar)) {
                builder.ingestLibraryJar(jar.fileName.toString(), Files.readAllBytes(jar))
            }
        }
        return builder.build()
    }

    fun computeCanonicalHash(entries: Map<String, ByteArray>): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val baos = ByteArrayOutputStream(HEX_BUFFER_CAPACITY)
        val sortedPaths = entries.keys
            .filter { path ->
                !path.endsWith("/") && !path.startsWith(SbobSealManifest.SBOB_PREFIX)
            }.sorted()
        DataOutputStream(baos).use { out ->
            for (path in sortedPaths) {
                val pathBytes = path.toByteArray(StandardCharsets.UTF_8)
                val content = entries.getValue(path)
                out.resetAndHash(digest, baos, pathBytes, content)
            }
        }
        return Sha256.encodeHex(digest.digest())
    }

    private fun ingestExplodedClassesDir(
        dir: Path,
        builder: UniverseBuilder,
    ) {
        if (!Files.isDirectory(dir)) {
            return
        }
        Files.walk(dir).use { stream ->
            for (path in stream) {
                if (Files.isRegularFile(path)) {
                    val rel = dir.relativize(path).invariantSeparatorsPathString
                    builder.ingestTopLevelEntry(rel, Files.readAllBytes(path))
                }
            }
        }
    }

    private fun DataOutputStream.resetAndHash(
        digest: MessageDigest,
        baos: ByteArrayOutputStream,
        pathBytes: ByteArray,
        content: ByteArray,
    ) {
        baos.reset()
        writeInt(pathBytes.size)
        write(pathBytes)
        writeLong(content.size.toLong())
        flush()
        digest.update(baos.toByteArray())
        digest.update(content)
    }

    private class UniverseBuilder(
        private val runtimeKind: RuntimeKind,
        private val packagingLayout: PackagingLayout,
        private val jarName: String,
        private val unsealedArchiveSha256: String,
        private val isSignedOuterJar: Boolean,
        private val hasNestedRoot: Boolean,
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
            if (name == JAR_MANIFEST) {
                parseManifest(content)
                outerMultiRelease = isMultiReleaseManifest(content)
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
                isNestedLoaderClassPath(name, manifestMainClass) -> {
                    val internal = name.removeSuffix(CLASS_SUFFIX)
                    loaderClasses.add(internal)
                    classBytesByName.putIfAbsent(internal, content)
                }
                name.startsWith(BOOT_INF_CLASSES) -> ingestAppEntry(BOOT_INF_CLASSES, name.removePrefix(BOOT_INF_CLASSES), content)
                name.startsWith(WEB_INF_CLASSES) -> ingestAppEntry(WEB_INF_CLASSES, name.removePrefix(WEB_INF_CLASSES), content)
                (name.startsWith(BOOT_INF_LIB) || name.startsWith(WEB_INF_LIB)) && name.endsWith(".jar") ->
                    ingestLibraryJar(name, content)
                else -> ingestGenericResourceOrNative(name, content)
            }
        }

        private fun ingestFlatEntry(
            name: String,
            content: ByteArray,
        ) {
            val overlay = parseVersionedClassEntry(name)
            when {
                overlay != null ->
                    outerVersionedAppClasses.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, content)
                name.startsWith(PLAIN_LIB) && name.endsWith(".jar") -> ingestLibraryJar(name, content)
                !name.startsWith(META_INF_PREFIX) && name.endsWith(CLASS_SUFFIX) && name != MODULE_INFO_CLASS -> {
                    val internal = name.removeSuffix(CLASS_SUFFIX)
                    appClasses.add(internal)
                    classBytesByName[internal] = content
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
            nestedEntries[JAR_MANIFEST]?.let { manifestBytes ->
                val attrs = Manifest(ByteArrayInputStream(manifestBytes)).mainAttributes
                attrs.getValue("Main-Class")?.trim()?.let { putManifestAttributeIfAbsent("Main-Class", it) }
                attrs.getValue("Start-Class")?.trim()?.let { putManifestAttributeIfAbsent("Start-Class", it) }
            }
            for ((entryName, bytes) in nestedEntries) {
                when {
                    entryName == JAR_MANIFEST -> Unit
                    !entryName.startsWith(META_INF_PREFIX) && entryName.endsWith(CLASS_SUFFIX) && entryName != MODULE_INFO_CLASS -> {
                        val internal = entryName.removeSuffix(CLASS_SUFFIX)
                        appClasses.add(internal)
                        classBytesByName[internal] = bytes
                    }
                    else -> ingestGenericResourceOrNative(entryName, bytes)
                }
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
            recordLibraryOrigin(jarName, jarCoords, jarManifestModules, jarClasses, embeddedManifestYaml)
        }

        private fun ingestLibraryJarEntry(
            entryName: String,
            bytes: ByteArray,
            versioned: MutableMap<String, MutableMap<Int, ByteArray>>,
            insertedBase: MutableSet<String>,
            jarName: String,
            jarClasses: MutableSet<String>,
        ): Boolean {
            val overlay = parseVersionedClassEntry(entryName)
            when {
                overlay != null -> versioned.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, bytes)
                entryName == JAR_MANIFEST -> {
                    val isMr = isMultiReleaseManifest(bytes)
                    val _ = ingestLibraryEntry(entryName, bytes)
                    return isMr
                }
                else -> {
                    if (entryName.endsWith(CLASS_SUFFIX) && !entryName.endsWith(MODULE_INFO_CLASS) && !entryName.startsWith(VERSIONS_PREFIX)) {
                        jarClasses.add(entryName.removeSuffix(CLASS_SUFFIX))
                    }
                    if (ingestLibraryEntry(entryName, bytes)) {
                        val internal = entryName.removeSuffix(CLASS_SUFFIX)
                        insertedBase.add(internal)
                        classToLibraryJar.putIfAbsent(internal, jarName)
                    }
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
                val ownedByThisJar = internal in insertedBase
                val unclaimed = internal !in classBytesByName && internal !in versionedClassBytes
                if (ownedByThisJar || unclaimed) {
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
            if (entryName == JAR_MANIFEST) {
                ClasspathCoordinateIndex.extractManifestModuleNames(bytes, jarManifestModules)
            } else if (entryName.startsWith("META-INF/maven/") && entryName.endsWith("/pom.properties")) {
                ClasspathCoordinateIndex.parsePomProperties(bytes)?.let { (coord, ver) ->
                    jarCoords.computeIfAbsent(coord) { sortedSetOf() }.add(ver)
                }
            } else if (entryName.startsWith("META-INF/maven/") && entryName.endsWith("/pom.xml")) {
                ClasspathCoordinateIndex.parsePomXmlCoordinate(entryName, bytes)?.let { (coord, ver) ->
                    jarCoords.computeIfAbsent(coord) { sortedSetOf() }.add(ver)
                }
            }
        }

        private fun recordLibraryOrigin(
            jarName: String,
            jarCoords: Map<String, Set<String>>,
            jarManifestModules: Set<String>,
            jarClasses: Set<String>,
            embeddedLibraryManifestYaml: String? = null,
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
                )
        }

        fun build(): ClasspathUniverse {
            if (outerMultiRelease) {
                for ((internal, byVersion) in outerVersionedAppClasses) {
                    appClasses.add(internal)
                    versionedClassBytes.getOrPut(internal) { TreeMap() }.putAll(byVersion)
                }
            }
            return SnapshotUniverse(
                identity =
                    UniverseIdentity(
                        runtimeKind = runtimeKind,
                        packagingLayout = packagingLayout,
                        jarName = jarName,
                        mainAttributes = mainAttributes.toMap(),
                        canonicalContentSha256 = canonicalHashOverride ?: computeCanonicalHash(canonicalEntries),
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
                        nativeLibraryEntries = nativeLibs.sortedBy { it.entryPath },
                        versionedClassBytes = versionedClassBytes.mapValues { (_, byVersion) -> byVersion.toSortedMap() },
                        libraryJarNames = libraryJarNames.toSortedSet(),
                        libraryOriginsByJar = libraryOriginsByJar.toMap(),
                        classToLibraryJar = classToLibraryJar.toMap(),
                        versionedClassJar = versionedClassJar.toMap(),
                    ),
            )
        }

        private fun parseManifest(bytes: ByteArray) {
            val manifest = Manifest(ByteArrayInputStream(bytes))
            for ((k, v) in manifest.mainAttributes) {
                mainAttributes[k.toString()] = v.toString()
            }
        }

        private fun ingestAppEntry(
            prefix: String,
            relPath: String,
            content: ByteArray,
        ) {
            if (relPath.endsWith(CLASS_SUFFIX) && !relPath.endsWith(MODULE_INFO_CLASS)) {
                val internal = relPath.removeSuffix(CLASS_SUFFIX)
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
            if (nestedName.endsWith(CLASS_SUFFIX) && !nestedName.endsWith(MODULE_INFO_CLASS)) {
                if (!nestedName.startsWith(VERSIONS_PREFIX)) {
                    val internal = nestedName.removeSuffix(CLASS_SUFFIX)
                    libClasses.add(internal)
                    return classBytesByName.putIfAbsent(internal, content) == null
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
            if (isLinuxSharedLibrary(path)) {
                nativeLibs.add(ClasspathUniverse.NativeLibraryEntry(path, Sha256.hex(content)))
            }
        }
    }

    /**
     * Returns true only for Linux ELF shared objects (`libx.so`, `libx.so.1.2`). Windows `.dll` and macOS `.dylib`
     * resources in multi-platform JARs are never loadable on the Linux target and are ignored.
     */
    internal fun isLinuxSharedLibrary(path: String): Boolean = linuxSharedLibraryName.matches(path.lowercase(java.util.Locale.ROOT))

    /** Parses `META-INF/versions/<v>/<internal>.class` into `(v, internal)`; null for other entries or module-info. */
    internal fun parseVersionedClassEntry(name: String): Pair<Int, String>? {
        if (!name.startsWith(VERSIONS_PREFIX) || !name.endsWith(CLASS_SUFFIX) || name.endsWith(MODULE_INFO_CLASS)) {
            return null
        }
        val rest = name.removePrefix(VERSIONS_PREFIX)
        val version = rest.substringBefore('/').toIntOrNull() ?: return null
        val internal = rest.substringAfter('/', "").removeSuffix(CLASS_SUFFIX)
        return if (version >= MIN_MULTI_RELEASE_VERSION && internal.isNotEmpty()) version to internal else null
    }

    private fun isMultiReleaseManifest(bytes: ByteArray): Boolean =
        Manifest(ByteArrayInputStream(bytes))
            .mainAttributes
            .getValue("Multi-Release")
            ?.trim()
            ?.equals("true", ignoreCase = true) == true
}
