package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ClasspathUniverse
import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.IOException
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
    internal const val BOOT_INF_CLASSES = "BOOT-INF/classes/"
    internal const val BOOT_INF_LIB = "BOOT-INF/lib/"
    private const val BOOT_INF_CLASSPATH_IDX = "BOOT-INF/classpath.idx"
    private const val WEB_INF_PREFIX = "WEB-INF/"
    internal const val WEB_INF_CLASSES = "WEB-INF/classes/"
    internal const val WEB_INF_LIB = "WEB-INF/lib/"
    private const val WEB_INF_CLASSPATH_IDX = "WEB-INF/classpath.idx"
    internal const val PLAIN_LIB = "lib/"
    internal const val META_INF_PREFIX = "META-INF/"
    internal const val CLASS_SUFFIX = ".class"
    internal const val MODULE_INFO_CLASS = "module-info.class"
    internal const val JAR_MANIFEST = "META-INF/MANIFEST.MF"
    internal const val VERSIONS_PREFIX = "META-INF/versions/"
    private const val MIN_MULTI_RELEASE_VERSION = 9
    private const val HEX_BUFFER_CAPACITY = 4096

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
        return (builder.build() as SnapshotUniverse).withMultiReleaseTarget(Runtime.version().feature())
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

    /**
     * Returns true only for Linux shared objects (`libx.so`, `libx.so.1.2`, `libduckdb_java.so_linux_amd64`).
     * Non-Linux OS qualifiers (`.so_macos_*`, `.so_windows_*`), Windows `.dll`, and macOS `.dylib`/`.jnilib`
     * resources in multi-platform JARs are never loadable on the Linux target and are ignored.
     */
    internal fun isLinuxSharedLibrary(path: String): Boolean = NativeLibraryClassifier.isLinuxSharedLibraryName(path)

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

    internal fun isMultiReleaseManifest(
        bytes: ByteArray,
        label: String,
    ): Boolean =
        parseManifestSafe(bytes, label)
            .mainAttributes
            .getValue("Multi-Release")
            ?.trim()
            ?.equals("true", ignoreCase = true) == true
}
