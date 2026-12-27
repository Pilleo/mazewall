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
import java.io.IOException
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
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
    private const val BOOT_INF_CLASSPATH_IDX = "BOOT-INF/classpath.idx"
    private const val WEB_INF_PREFIX = "WEB-INF/"
    private const val WEB_INF_CLASSES = "WEB-INF/classes/"
    private const val WEB_INF_LIB = "WEB-INF/lib/"
    private const val WEB_INF_CLASSPATH_IDX = "WEB-INF/classpath.idx"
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
        if (manifestBytes == null) return null
        val attrs = Manifest(ByteArrayInputStream(manifestBytes)).mainAttributes
        return attrs.getValue("Main-Class")?.trim()?.takeIf { it.isNotEmpty() }
    }

    internal fun parseManifestSafe(
        bytes: ByteArray,
        label: String,
    ): Manifest =
        try {
            Manifest(ByteArrayInputStream(bytes))
        } catch (ex: IOException) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Corrupt JAR manifest '$label': ${ex.message.orEmpty()}", cause = ex)
        } catch (ex: IllegalArgumentException) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Invalid JAR manifest '$label': ${ex.message.orEmpty()}", cause = ex)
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
        scan: ZipHygieneScanner.CentralDirectoryScan? = null,
    ): ClasspathUniverse {
        val unsealedSha = Sha256.hex(rawJarBytes)
        val (verifiedScan, rawEntries) = ZipHygieneScanner.readVerifiedEntries(rawJarBytes, jarFileName)
        val effectiveScan = scan ?: verifiedScan
        val hasNestedRoot = hasNestedClassesRoot(rawEntries.keys)
        val manifestAttrs = rawEntries[JAR_MANIFEST]?.let { parseManifestSafe(it, jarFileName).mainAttributes }
        val manifestMainClass = manifestAttrs?.getValue("Main-Class")?.trim()?.takeIf { it.isNotEmpty() }
        val hasStartClass = !manifestAttrs?.getValue("Start-Class").isNullOrBlank()
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            packagingLayout = layout,
            jarName = jarFileName,
            unsealedArchiveSha256 = unsealedSha,
            isSignedOuterJar = effectiveScan.hasOuterSignature,
            hasNestedRoot = hasNestedRoot,
            hasGenuineNestedLauncher = computeGenuineNestedLauncher(hasNestedRoot, hasStartClass, manifestMainClass, rawEntries.keys),
            manifestMainClass = manifestMainClass,
        )
        for (entryName in orderedEntryKeys(rawEntries)) {
            builder.ingestTopLevelEntry(entryName, rawEntries.getValue(entryName))
        }
        return builder.build()
    }

    fun loadExtractedLauncher(appRoot: Path): ClasspathUniverse {
        requireExtractedLauncherDir(appRoot)
        val (entries, hasOuterSig) = collectDirectoryEntries(appRoot, "extracted appRoot")
        val hasNestedRoot = hasNestedClassesRoot(entries.keys)
        val manifestAttrs = entries[JAR_MANIFEST]?.let { parseManifestSafe(it, JAR_MANIFEST).mainAttributes }
        val manifestMainClass = manifestAttrs?.getValue("Main-Class")?.trim()?.takeIf { it.isNotEmpty() }
        val hasStartClass = !manifestAttrs?.getValue("Start-Class").isNullOrBlank()
        val builder = UniverseBuilder(
            runtimeKind = RuntimeKind.HOTSPOT_AOT,
            packagingLayout = PackagingLayout.EXTRACTED_LAUNCHER,
            jarName = appRoot.fileName.toString(),
            unsealedArchiveSha256 = computeCanonicalHash(entries),
            isSignedOuterJar = hasOuterSig,
            hasNestedRoot = hasNestedRoot,
            hasGenuineNestedLauncher = computeGenuineNestedLauncher(hasNestedRoot, hasStartClass, manifestMainClass, entries.keys),
            manifestMainClass = manifestMainClass,
        )
        for (relPath in orderedEntryKeys(entries)) {
            builder.ingestTopLevelEntry(relPath, entries.getValue(relPath))
        }
        return builder.build()
    }

    private fun computeGenuineNestedLauncher(
        hasNestedRoot: Boolean,
        hasStartClass: Boolean,
        manifestMainClass: String?,
        entryNames: Collection<String>,
    ): Boolean =
        hasNestedRoot &&
            (
                hasStartClass ||
                    manifestMainClass?.startsWith("org.springframework.boot.loader.") == true ||
                    entryNames.any { (it.startsWith(BOOT_INF_LIB) || it.startsWith(WEB_INF_LIB)) && it.endsWith(".jar") }
            )

    private fun orderedEntryKeys(entries: Map<String, ByteArray>): List<String> {
        val idxBytes = entries[BOOT_INF_CLASSPATH_IDX] ?: entries[WEB_INF_CLASSPATH_IDX] ?: return entries.keys.toList()
        val prefix = if (entries.containsKey(BOOT_INF_CLASSPATH_IDX)) BOOT_INF_LIB else WEB_INF_LIB
        val indexedOrder = parseClasspathIdx(idxBytes, prefix)
        if (indexedOrder.isEmpty()) return entries.keys.toList()
        val libKeys = entries.keys.filterTo(LinkedHashSet()) { it.startsWith(prefix) && it.endsWith(".jar") }
        val ordered = LinkedHashSet<String>(entries.size)
        entries.keys.filterTo(ordered) { it !in libKeys }
        indexedOrder.filterTo(ordered) { it in libKeys }
        ordered.addAll(libKeys)
        return ordered.toList()
    }

    private fun parseClasspathIdx(
        bytes: ByteArray,
        defaultPrefix: String,
    ): List<String> =
        String(bytes, StandardCharsets.UTF_8)
            .lineSequence()
            .map { it.trim() }
            .filter { it.startsWith("-") }
            .mapNotNull { line ->
                val raw = line.removePrefix("-").trim()
                val value = raw.removeSurrounding("\"").removeSurrounding("'")
                when {
                    value.isEmpty() -> null
                    value.contains('/') -> value
                    else -> "$defaultPrefix$value"
                }
            }.toList()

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
            if (name == JAR_MANIFEST) {
                parseManifest(content)
                outerMultiRelease = isMultiReleaseManifest(content, jarName)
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
                hasGenuineNestedLauncher && isNestedLoaderClassPath(name, manifestMainClass) -> {
                    val internal = name.removeSuffix(CLASS_SUFFIX)
                    loaderClasses.add(internal)
                    classBytesByName.putIfAbsent(internal, content)
                }
                name.startsWith(BOOT_INF_CLASSES) -> ingestAppEntry(BOOT_INF_CLASSES, name.removePrefix(BOOT_INF_CLASSES), content)
                name.startsWith(WEB_INF_CLASSES) -> ingestAppEntry(WEB_INF_CLASSES, name.removePrefix(WEB_INF_CLASSES), content)
                (name.startsWith(BOOT_INF_LIB) || name.startsWith(WEB_INF_LIB)) && name.endsWith(".jar") ->
                    ingestLibraryJar(name, content)
                !hasGenuineNestedLauncher -> ingestFlatEntry(name, content)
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
            val isMr = ingestAppJarManifest(nestedEntries[JAR_MANIFEST], jarEntryPath)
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
            val attrs = parseManifestSafe(manifestBytes, jarEntryPath).mainAttributes
            attrs.getValue("Main-Class")?.trim()?.let { putManifestAttributeIfAbsent("Main-Class", it) }
            attrs.getValue("Start-Class")?.trim()?.let { putManifestAttributeIfAbsent("Start-Class", it) }
            return attrs.getValue("Multi-Release")?.trim()?.equals("true", ignoreCase = true) == true
        }

        private fun ingestAppJarEntry(
            entryName: String,
            bytes: ByteArray,
            appVersioned: MutableMap<String, MutableMap<Int, ByteArray>>,
        ) {
            val overlay = parseVersionedClassEntry(entryName)
            when {
                entryName == JAR_MANIFEST -> Unit
                overlay != null -> appVersioned.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, bytes)
                !entryName.startsWith(META_INF_PREFIX) && entryName.endsWith(CLASS_SUFFIX) && entryName != MODULE_INFO_CLASS -> {
                    val internal = entryName.removeSuffix(CLASS_SUFFIX)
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
            val canonicalSha = computeCanonicalHash(nestedEntries)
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
            val overlay = parseVersionedClassEntry(entryName)
            when {
                overlay != null -> versioned.getOrPut(overlay.second) { TreeMap() }.putIfAbsent(overlay.first, bytes)
                entryName == JAR_MANIFEST -> {
                    val isMr = isMultiReleaseManifest(bytes, jarName)
                    val _ = ingestLibraryEntry(entryName, bytes)
                    return isMr
                }
                ingestLibraryEntry(entryName, bytes) -> {
                    val internal = entryName.removeSuffix(CLASS_SUFFIX)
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
                entryName == JAR_MANIFEST -> ClasspathCoordinateIndex.extractManifestModuleNames(bytes, jarManifestModules)
                entryName == MODULE_INFO_CLASS || (entryName.startsWith(VERSIONS_PREFIX) && entryName.endsWith("/$MODULE_INFO_CLASS")) ->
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
            val manifest = parseManifestSafe(bytes, jarName)
            for ((k, v) in manifest.mainAttributes) {
                mainAttributes[k.toString()] = v.toString()
            }
        }

        private fun ingestAppEntry(
            prefix: String,
            relPath: String,
            content: ByteArray,
        ) {
            if (relPath.endsWith(CLASS_SUFFIX) && !relPath.endsWith(MODULE_INFO_CLASS) && !relPath.startsWith(META_INF_PREFIX)) {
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
                if (!nestedName.startsWith(META_INF_PREFIX)) {
                    val internal = nestedName.removeSuffix(CLASS_SUFFIX)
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

    private fun isMultiReleaseManifest(
        bytes: ByteArray,
        label: String,
    ): Boolean =
        parseManifestSafe(bytes, label)
            .mainAttributes
            .getValue("Multi-Release")
            ?.trim()
            ?.equals("true", ignoreCase = true) == true
}
