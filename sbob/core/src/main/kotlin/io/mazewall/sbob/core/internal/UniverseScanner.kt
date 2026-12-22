package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ClasspathUniverse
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
import java.util.zip.ZipInputStream
import kotlin.io.path.invariantSeparatorsPathString

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object UniverseScanner {
    fun loadFatJarBytes(
        jarFileName: String,
        rawJarBytes: ByteArray,
        layout: PackagingLayout,
        scan: ZipHygieneScanner.CentralDirectoryScan,
    ): ClasspathUniverse {
        val unsealedSha = Sha256.hex(rawJarBytes)
        val rawEntries = readZipEntries(rawJarBytes)
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            packagingLayout = layout,
            jarName = jarFileName,
            unsealedArchiveSha256 = unsealedSha,
            isSignedOuterJar = scan.hasOuterSignature,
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
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER,
            jarName = appRoot.fileName.toString(),
            unsealedArchiveSha256 = computeCanonicalHash(entries),
            isSignedOuterJar = hasOuterSig,
        )
        for ((relPath, content) in entries) {
            builder.ingestTopLevelEntry(relPath, content)
        }
        return builder.build()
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
        startClass: String,
        springBootVersion: String,
        artifactName: String,
    ): ClasspathUniverse {
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.GRAALVM_NATIVE,
            packagingLayout = PackagingLayout.NATIVE_BINARY,
            jarName = artifactName,
            unsealedArchiveSha256 = Sha256.hexUtf8("$startClass:$springBootVersion"),
            isSignedOuterJar = false,
            initialManifest = mapOf(
                "Start-Class" to startClass.replace('/', '.'),
                "Spring-Boot-Version" to springBootVersion,
            ),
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

    private const val HEX_BUFFER_CAPACITY = 4096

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
                    builder.ingestTopLevelEntry("BOOT-INF/classes/$rel", Files.readAllBytes(path))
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

    private fun readZipEntries(rawJarBytes: ByteArray): Map<String, ByteArray> {
        val entries = TreeMap<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(rawJarBytes)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                if (!entry.isDirectory) {
                    entries[entry.name] = zis.readAllBytes()
                }
                zis.closeEntry()
                entry = zis.nextEntry
            }
        }
        return entries
    }

    private class UniverseBuilder(
        private val runtimeKind: RuntimeKind,
        private val packagingLayout: PackagingLayout,
        private val jarName: String,
        private val unsealedArchiveSha256: String,
        private val isSignedOuterJar: Boolean,
        initialManifest: Map<String, String> = emptyMap(),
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
        private val libraryJarNames = sortedSetOf<String>()
        private val libraryOriginsByJar = TreeMap<String, io.mazewall.sbob.core.LibraryJarOrigin>()
        private val classToLibraryJar = LinkedHashMap<String, String>()
        private val versionedClassJar = LinkedHashMap<String, String>()

        fun ingestTopLevelEntry(
            name: String,
            content: ByteArray,
        ) {
            canonicalEntries[name] = content
            when {
                name == "META-INF/MANIFEST.MF" -> parseManifest(content)
                name.startsWith("org/springframework/boot/loader/") && name.endsWith(".class") -> {
                    val internal = name.removeSuffix(".class")
                    loaderClasses.add(internal)
                    classBytesByName.putIfAbsent(internal, content)
                }
                name.startsWith("BOOT-INF/classes/") -> ingestAppEntry(name.removePrefix("BOOT-INF/classes/"), content)
                name.startsWith("BOOT-INF/lib/") && name.endsWith(".jar") -> ingestLibraryJar(name, content)
                else -> ingestGenericResourceOrNative(name, content)
            }
        }

        fun ingestLibraryJar(
            jarEntryPath: String,
            jarBytes: ByteArray,
        ) {
            canonicalEntries.putIfAbsent(jarEntryPath, jarBytes)
            val jarName = jarEntryPath.substringAfterLast('/')
            libraryJarNames.add(jarName)
            val nestedScan = ZipHygieneScanner.scanBytes(jarBytes, jarEntryPath, allowDuplicateDirectories = true)
            val seen = HashSet<String>()
            val insertedBase = HashSet<String>()
            val versioned = HashMap<String, MutableMap<Int, ByteArray>>()
            val jarCoords = TreeMap<String, MutableSet<String>>()
            val jarManifestModules = sortedSetOf<String>()
            val jarClasses = sortedSetOf<String>()
            var multiRelease = false
            ZipInputStream(ByteArrayInputStream(jarBytes)).use { zis ->
                var nested = zis.nextEntry
                while (nested != null) {
                    if (!nested.isDirectory) {
                        ZipHygieneScanner.validateEntryName(nested.name, seen)
                        val bytes = zis.readAllBytes()
                        recordJarMetadata(nested.name, bytes, jarCoords, jarManifestModules)
                        if (ingestLibraryJarEntry(nested.name, bytes, versioned, insertedBase, jarName, jarClasses)) {
                            multiRelease = true
                        }
                    }
                    zis.closeEntry()
                    nested = zis.nextEntry
                }
            }
            val cdFiles = nestedScan.entryNames.filterNot { it.endsWith("/") }.toSet()
            if (seen != cdFiles) {
                throw SbobFailureException(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "ZIP Central Directory and local file headers diverge in nested library JAR: $jarEntryPath",
                )
            }
            if (multiRelease) {
                mergeVersionedOverlays(versioned, insertedBase, jarName, jarClasses)
            }
            recordLibraryOrigin(jarName, jarCoords, jarManifestModules, jarClasses)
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
                    if (entryName.endsWith(".class") && !entryName.endsWith("module-info.class") && !entryName.startsWith(VERSIONS_PREFIX)) {
                        jarClasses.add(entryName.removeSuffix(".class"))
                    }
                    if (ingestLibraryEntry(entryName, bytes)) {
                        val internal = entryName.removeSuffix(".class")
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
            }
        }

        private fun recordLibraryOrigin(
            jarName: String,
            jarCoords: Map<String, Set<String>>,
            jarManifestModules: Set<String>,
            jarClasses: Set<String>,
        ) {
            val prev = libraryOriginsByJar[jarName]
            if (prev == null) {
                libraryOriginsByJar[jarName] =
                    io.mazewall.sbob.core.LibraryJarOrigin(
                        jarName = jarName,
                        mavenCoords = jarCoords.mapValues { it.value.toSortedSet() },
                        manifestModuleNames = jarManifestModules.toSortedSet(),
                        classNames = jarClasses.toSortedSet(),
                    )
                return
            }
            val mergedCoords = TreeMap<String, MutableSet<String>>()
            prev.mavenCoords.forEach { (k, v) -> mergedCoords.computeIfAbsent(k) { sortedSetOf() }.addAll(v) }
            jarCoords.forEach { (k, v) -> mergedCoords.computeIfAbsent(k) { sortedSetOf() }.addAll(v) }
            libraryOriginsByJar[jarName] =
                io.mazewall.sbob.core.LibraryJarOrigin(
                    jarName = jarName,
                    mavenCoords = mergedCoords,
                    manifestModuleNames = (prev.manifestModuleNames + jarManifestModules).toSortedSet(),
                    classNames = (prev.classNames + jarClasses).toSortedSet(),
                )
        }

        fun build(): ClasspathUniverse =
            SnapshotUniverse(
                identity =
                    UniverseIdentity(
                        runtimeKind = runtimeKind,
                        packagingLayout = packagingLayout,
                        jarName = jarName,
                        mainAttributes = mainAttributes.toMap(),
                        canonicalContentSha256 = computeCanonicalHash(canonicalEntries),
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

        private fun parseManifest(bytes: ByteArray) {
            val manifest = Manifest(ByteArrayInputStream(bytes))
            for ((k, v) in manifest.mainAttributes) {
                mainAttributes[k.toString()] = v.toString()
            }
        }

        private fun ingestAppEntry(
            relPath: String,
            content: ByteArray,
        ) {
            if (relPath.endsWith(".class") && !relPath.endsWith("module-info.class")) {
                val internal = relPath.removeSuffix(".class")
                appClasses.add(internal)
                classBytesByName[internal] = content
            } else {
                addResource("BOOT-INF/classes/$relPath", content)
                addResource(relPath, content)
                recordIfNative("BOOT-INF/classes/$relPath", content)
            }
        }

        /** Ingests one nested library entry; returns true when it supplied the first (winning) bytes of a class. */
        private fun ingestLibraryEntry(
            nestedName: String,
            content: ByteArray,
        ): Boolean {
            if (nestedName.endsWith(".class") && !nestedName.endsWith("module-info.class")) {
                if (!nestedName.startsWith(VERSIONS_PREFIX)) {
                    val internal = nestedName.removeSuffix(".class")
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

    private const val JAR_MANIFEST = "META-INF/MANIFEST.MF"
    private const val VERSIONS_PREFIX = "META-INF/versions/"
    private const val MIN_MULTI_RELEASE_VERSION = 9
    private val linuxSharedLibraryName = Regex(""".*\.so(\.\d+)*""")

    /**
     * Returns true only for Linux ELF shared objects (`libx.so`, `libx.so.1.2`). Windows `.dll` and macOS `.dylib`
     * resources in multi-platform JARs are never loadable on the Linux target and are ignored.
     */
    internal fun isLinuxSharedLibrary(path: String): Boolean = linuxSharedLibraryName.matches(path.lowercase(java.util.Locale.ROOT))

    /** Parses `META-INF/versions/<v>/<internal>.class` into `(v, internal)`; null for other entries or module-info. */
    internal fun parseVersionedClassEntry(name: String): Pair<Int, String>? {
        if (!name.startsWith(VERSIONS_PREFIX) || !name.endsWith(".class") || name.endsWith("module-info.class")) {
            return null
        }
        val rest = name.removePrefix(VERSIONS_PREFIX)
        val version = rest.substringBefore('/').toIntOrNull() ?: return null
        val internal = rest.substringAfter('/', "").removeSuffix(".class")
        return if (version >= MIN_MULTI_RELEASE_VERSION && internal.isNotEmpty()) version to internal else null
    }

    private fun isMultiReleaseManifest(bytes: ByteArray): Boolean =
        Manifest(ByteArrayInputStream(bytes))
        .mainAttributes
        .getValue("Multi-Release")
        ?.trim()
        ?.equals("true", ignoreCase = true) == true
}
