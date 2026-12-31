package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.DiskBackedClassByteMap
import dev.mazewall.sbob.core.internal.UniverseScanner
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Abstract representation of a JVM application universe across Fat JARs (plain, shaded, or
 * nested-launcher), extracted launcher directories, and exploded pre-native AOT classpaths.
 */
public interface ClasspathUniverse {
    public val runtimeKind: RuntimeKind
    public val packagingLayout: PackagingLayout
    public val jarName: String
    public val mainAttributes: Map<String, String>
    public val allClassNames: Set<String>
    public val appClassNames: Set<String>
    public val libraryClassNames: Set<String>
    public val loaderClassNames: Set<String>
    public val nativeLibraryEntries: List<NativeLibraryEntry>
    public val canonicalContentSha256: String
    public val unsealedArchiveSha256: String
    public val isSignedOuterJar: Boolean

    /** Reads raw classfile bytes for internal name (e.g. `com/acme/Foo`), or null if absent. */
    public fun findClassBytes(internalName: String): ByteArray?

    /** Reads the first matching resource at archive/classpath path [path], or null if absent. */
    public fun readResource(path: String): ByteArray?

    /** Reads all matching resources such as merged service descriptors or reachability metadata. */
    public fun readAllResources(path: String): List<ByteArray>

    /** Lists all unique resource paths matching prefix [prefix]. */
    public fun listResources(prefix: String): List<String>

    /** Returns the defining library JAR path/name for [internalName], or null when unknown or not from a library JAR. */
    public fun findDefiningLibraryJar(internalName: String): String? = null

    /** Returns the `groupId:artifactId` Maven coordinates declared inside [libraryJarName], or empty if absent. */
    public fun libraryJarMavenCoordinates(libraryJarName: String): Set<String> = emptySet()

    /** Performs fail-closed packaging and archive structural hygiene checks. */
    public fun validateHygiene()

    /** Bundled shared native library inside the artifact. */
    public data class NativeLibraryEntry(
        public val entryPath: String,
        public val sha256: String,
    )
}

internal data class UniverseIdentity(
    val runtimeKind: RuntimeKind,
    val packagingLayout: PackagingLayout,
    val jarName: String,
    val mainAttributes: Map<String, String>,
    val canonicalContentSha256: String,
    val unsealedArchiveSha256: String,
    val isSignedOuterJar: Boolean,
)

internal data class LibraryJarOrigin(
    val jarName: String,
    val mavenCoords: Map<String, Set<String>>,
    val manifestModuleNames: Set<String>,
    val classNames: Set<String>,
    val embeddedLibraryManifestYaml: String? = null,
    val canonicalContentSha256: String? = null,
)

internal data class UniverseIndex(
    val appClassNames: Set<String>,
    val libraryClassNames: Set<String>,
    val loaderClassNames: Set<String>,
    val classBytesByName: Map<String, ByteArray>,
    val resourcesByPath: Map<String, List<ByteArray>>,
    val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry>,
    /** `META-INF/versions/<v>/` class overlays from `Multi-Release: true` JARs, keyed by internal name then v. */
    val versionedClassBytes: Map<String, Map<Int, ByteArray>> = emptyMap(),
    val libraryJarNames: Set<String> = emptySet(),
    val libraryOriginsByJar: Map<String, LibraryJarOrigin> = emptyMap(),
    val classToLibraryJar: Map<String, String> = emptyMap(),
    val versionedClassJar: Map<String, String> = emptyMap(),
    val versionedAppClasses: Set<String> = emptySet(),
) {
    /**
     * Returns an index where each Multi-Release class resolves to the highest overlay `v <= targetFeature`,
     * mirroring `java.util.jar.JarFile` runtime versioning. Overlay-only classes join [appClassNames] or
     * [libraryClassNames] only when an overlay applies for [targetFeature].
     */
    fun resolvedFor(targetFeature: Int): UniverseIndex {
        if (versionedClassBytes.isEmpty()) {
            return this
        }
        val useLazyOverlay = classBytesByName is DiskBackedClassByteMap
        val bytes = if (useLazyOverlay) LinkedHashMap<String, ByteArray>() else LinkedHashMap(classBytesByName)
        val apps = appClassNames.toSortedSet()
        val libs = libraryClassNames.toSortedSet()
        val classJars = LinkedHashMap(classToLibraryJar)
        for ((internal, byVersion) in versionedClassBytes) {
            val selected = byVersion.filterKeys { it <= targetFeature }.maxByOrNull { it.key } ?: continue
            bytes[internal] = selected.value
            if (internal in versionedAppClasses || internal in apps) {
                apps.add(internal)
                libs.remove(internal)
                classJars.remove(internal)
            } else {
                libs.add(internal)
                versionedClassJar[internal]?.let { jar -> classJars[internal] = jar }
            }
        }
        val resolvedBytes: Map<String, ByteArray> =
            if (useLazyOverlay) OverlayClassByteMap(classBytesByName, bytes) else bytes
        return copy(
            appClassNames = apps,
            libraryClassNames = libs,
            classBytesByName = resolvedBytes,
            versionedClassBytes = emptyMap(),
            classToLibraryJar = classJars,
            versionedClassJar = emptyMap(),
            versionedAppClasses = emptySet(),
        )
    }
}

private class OverlayClassByteMap(
    private val base: Map<String, ByteArray>,
    private val overrides: Map<String, ByteArray>,
) : AbstractMap<String, ByteArray>() {
    override val keys: Set<String> by lazy(LazyThreadSafetyMode.NONE) {
        java.util.Collections.unmodifiableSet(
            LinkedHashSet<String>(base.keys.size + overrides.keys.size).apply {
                addAll(base.keys)
                addAll(overrides.keys)
            },
        )
    }

    override val size: Int
        get() = keys.size

    override fun containsKey(key: String): Boolean = overrides.containsKey(key) || base.containsKey(key)

    override fun get(key: String): ByteArray? = overrides[key] ?: base[key]

    override val entries: Set<Map.Entry<String, ByteArray>>
        get() =
            object : AbstractSet<Map.Entry<String, ByteArray>>() {
                override val size: Int
                    get() = this@OverlayClassByteMap.size

                override fun iterator(): Iterator<Map.Entry<String, ByteArray>> =
                    keys
                        .asSequence()
                        .mapNotNull { key -> get(key)?.let { java.util.AbstractMap.SimpleImmutableEntry(key, it) } }
                        .iterator()
            }
}

/**
 * Immutable snapshot implementation of [ClasspathUniverse].
 */
internal class SnapshotUniverse(
    private val identity: UniverseIdentity,
    private val index: UniverseIndex,
    private val hygieneError: SbobFailureException? = null,
    private val baseIndex: UniverseIndex = index,
) : ClasspathUniverse {
    override val runtimeKind: RuntimeKind = identity.runtimeKind
    override val packagingLayout: PackagingLayout = identity.packagingLayout
    override val jarName: String = identity.jarName
    override val mainAttributes: Map<String, String> = identity.mainAttributes
    override val canonicalContentSha256: String = identity.canonicalContentSha256
    override val unsealedArchiveSha256: String = identity.unsealedArchiveSha256
    override val isSignedOuterJar: Boolean = identity.isSignedOuterJar

    override val appClassNames: Set<String> = index.appClassNames
    override val libraryClassNames: Set<String> = index.libraryClassNames
    override val loaderClassNames: Set<String> = index.loaderClassNames
    override val nativeLibraryEntries: List<ClasspathUniverse.NativeLibraryEntry> = index.nativeLibraryEntries
    internal val libraryJarNames: Set<String> get() = index.libraryJarNames
    internal val libraryOriginsByJar: Map<String, LibraryJarOrigin> get() = index.libraryOriginsByJar
    internal val classToLibraryJar: Map<String, String> get() = index.classToLibraryJar

    override val allClassNames: Set<String> =
        (appClassNames + libraryClassNames + loaderClassNames).toSortedSet()

    /** Returns this universe with Multi-Release overlays resolved for [targetFeature] (identity and hashes unchanged). */
    fun withMultiReleaseTarget(targetFeature: Int): SnapshotUniverse {
        val resolved = baseIndex.resolvedFor(targetFeature)
        return if (resolved === index) this else SnapshotUniverse(identity, resolved, hygieneError, baseIndex)
    }

    /** Returns this universe with an updated [jarName] while preserving [SnapshotUniverse] Multi-Release support. */
    fun withJarName(newJarName: String): SnapshotUniverse = SnapshotUniverse(identity.copy(jarName = newJarName), index, hygieneError, baseIndex)

    /**
     * Re-partitions non-loader classes between [appClassNames] and [libraryClassNames] using
     * explicit [rawPrefixes] (dots or slashes), pinning declared entrypoint classes as app classes.
     */
    internal fun withAppPackagePrefixes(
        rawPrefixes: Set<String>,
        explicitEntryClass: String? = null,
    ): SnapshotUniverse {
        val normalizedPrefixes =
            rawPrefixes
                .map { it.trim().replace('.', '/').trim('/') }
                .filter { it.isNotEmpty() }
                .toSet()
        if (normalizedPrefixes.isEmpty()) {
            return this
        }
        val newIndex = repartitionIndex(index, normalizedPrefixes, explicitEntryClass)
        val newBaseIndex = if (baseIndex === index) newIndex else repartitionIndex(baseIndex, normalizedPrefixes, explicitEntryClass)
        return SnapshotUniverse(
            identity = identity,
            index = newIndex,
            hygieneError = hygieneError,
            baseIndex = newBaseIndex,
        )
    }

    private fun repartitionIndex(
        idx: UniverseIndex,
        normalizedPrefixes: Set<String>,
        explicitEntryClass: String?,
    ): UniverseIndex {
        val nonLoaderClasses = (idx.appClassNames + idx.libraryClassNames) - idx.loaderClassNames
        val pinnedEntries =
            listOfNotNull(
                explicitEntryClass,
                mainAttributes["Start-Class"],
                mainAttributes["Main-Class"],
            ).map { it.trim().replace('.', '/') }
                .filter {
                    it.isNotEmpty() &&
                        it !in idx.loaderClassNames &&
                        (it in idx.classBytesByName || it in idx.versionedClassBytes)
                }.toSet()
        val newApp = sortedSetOf<String>()
        val newLib = sortedSetOf<String>()
        for (cls in nonLoaderClasses) {
            val matchesPrefix = normalizedPrefixes.any { prefix -> cls == prefix || cls.startsWith("$prefix/") }
            if (matchesPrefix || cls in pinnedEntries) {
                newApp.add(cls)
            } else {
                newLib.add(cls)
            }
        }
        val newVersionedApp = LinkedHashSet<String>()
        val newVersionedClassJar = LinkedHashMap<String, String>()
        for (cls in idx.versionedClassBytes.keys) {
            val matchesPrefix = normalizedPrefixes.any { prefix -> cls == prefix || cls.startsWith("$prefix/") }
            if (matchesPrefix || cls in pinnedEntries) {
                newVersionedApp.add(cls)
            } else {
                idx.versionedClassJar[cls]?.let { jar -> newVersionedClassJar[cls] = jar }
            }
        }
        val newClassToJar = idx.classToLibraryJar.filterKeys { it !in newApp }
        return idx.copy(
            appClassNames = newApp,
            libraryClassNames = newLib,
            classToLibraryJar = newClassToJar,
            versionedAppClasses = newVersionedApp,
            versionedClassJar = newVersionedClassJar,
        )
    }

    override fun findClassBytes(internalName: String): ByteArray? = index.classBytesByName[internalName]

    override fun readResource(path: String): ByteArray? = index.resourcesByPath[path]?.firstOrNull()

    override fun readAllResources(path: String): List<ByteArray> = index.resourcesByPath[path].orEmpty()

    override fun listResources(prefix: String): List<String> =
        index.resourcesByPath.keys
        .filter { it.startsWith(prefix) }
        .sorted()

    override fun findDefiningLibraryJar(internalName: String): String? =
        index.classToLibraryJar[internalName]
            ?: index.versionedClassJar[internalName]?.takeIf {
                internalName !in index.versionedAppClasses && internalName !in appClassNames
            }

    override fun libraryJarMavenCoordinates(libraryJarName: String): Set<String> =
        (index.libraryOriginsByJar[libraryJarName] ?: index.libraryOriginsByJar[libraryJarName.substringAfterLast('/')])
            ?.mavenCoords
            ?.keys
            .orEmpty()

    override fun validateHygiene() {
        if (hygieneError != null) {
            throw hygieneError
        }
        if (isSignedOuterJar) {
            throw SbobFailureException(
                ExitCode.ERR_SIGNED_JAR_UNSUPPORTED,
                "Outer signed Fat JARs (META-INF/*.SF|RSA|DSA|EC) are rejected; sign META-INF/sbob/sbob-seal.yaml instead",
            )
        }
    }
}

/**
 * Loader for sealed or unsealed JVM Fat JARs (plain, shaded, or nested-launcher).
 */
public object FatJarUniverse {
    /** Opens and validates a JVM Fat JAR from [jarPath]. */
    public fun open(
        jarPath: Path,
        layout: PackagingLayout = PackagingLayout.FAT_JAR,
    ): ClasspathUniverse {
        if (!Files.isRegularFile(jarPath)) {
            throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, "Archive is not a regular file: $jarPath")
        }
        val rawJarBytes = Files.readAllBytes(jarPath)
        return UniverseScanner.loadFatJarBytes(jarPath.fileName.toString(), rawJarBytes, layout)
    }
}

/**
 * Loader for extracted nested-launcher directories (`EXTRACTED_LAUNCHER`)
 * and exploded pre-native AOT classpaths (`NATIVE_BINARY`).
 */
public object ExplodedAotUniverse {
    /** Loads an extracted launcher directory rejecting symlinks (`NOFOLLOW_LINKS`). */
    public fun openExtractedLauncher(appRoot: Path): ClasspathUniverse = UniverseScanner.loadExtractedLauncher(appRoot)

    /** Loads a multi-JAR distribution directory (`classes/`, `resources/`, and `lib/` JARs) rejecting symlinks. */
    public fun openClasspathDir(appRoot: Path): ClasspathUniverse = UniverseScanner.loadClasspathDir(appRoot)

    /** Loads exploded main class directories and dependency JARs for pre-native analysis. */
    public fun openPreNativeClasspath(
        classesDirs: List<Path>,
        dependencyJars: List<Path>,
        entryClass: String,
        artifactName: String = entryClass.substringAfterLast('.'),
        manifestAttributes: Map<String, String> = emptyMap(),
    ): ClasspathUniverse =
        UniverseScanner.loadPreNativeClasspath(
            classesDirs = classesDirs,
            dependencyJars = dependencyJars,
            entryClass = entryClass,
            artifactName = artifactName,
            manifestAttributes = manifestAttributes,
        )
}
