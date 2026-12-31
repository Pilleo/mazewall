package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.core.SealVerifier
import dev.mazewall.sbob.core.VerifiedSealBundle
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Fail-closed launcher layout detector resolving `java.class.path` strictly to a single
 * `FAT_JAR` archive or a launcher-based `EXTRACTED_LAUNCHER` directory.
 */
public object ArchiveLayoutDetector {
    private const val BOOT_INF_DIR = "BOOT-INF"
    private const val SEAL_REL_PATH = "META-INF/sbob/sbob-seal.yaml"
    private const val MAX_ANCESTOR_HOPS = 3

    /** Detects packaging layout from a raw classpath string, supporting `FAT_JAR`, `EXTRACTED_LAUNCHER`, and sealed `CLASSPATH_DIR`. */
    public fun detectFromClasspath(classpath: String): Pair<PackagingLayout, Path> {
        val entries = classpath.split(File.pathSeparator).filter { it.isNotBlank() }
        if (entries.isEmpty()) {
            fail(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Expected non-empty java.class.path for SBoB enforcement",
            )
        }
        if (entries.size == 1 && !isWildcardEntry(entries.single())) {
            return detectFromPath(Path.of(entries.single()))
        }
        return detectMultiEntryClasspathDir(entries)
    }

    /** Detects packaging layout from a concrete filesystem [path]. */
    public fun detectFromPath(path: Path): Pair<PackagingLayout, Path> {
        rejectSymlink(path, "application classpath root")
        val normalized = path.toAbsolutePath().normalize()
        return when {
            Files.isRegularFile(normalized) -> detectRegularFile(normalized)
            Files.isDirectory(normalized) -> detectDirectory(normalized)
            else ->
                fail(
                    ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                    "Unsupported or missing application classpath root: $normalized",
                )
        }
    }

    private fun detectRegularFile(normalized: Path): Pair<PackagingLayout, Path> {
        if (!hasEmbeddedSealManifest(normalized)) {
            val sealedRoot = findSealedClasspathRoot(normalized)
            if (sealedRoot != null) {
                rejectSymlinksBetween(sealedRoot, normalized)
                return PackagingLayout.CLASSPATH_DIR to sealedRoot
            }
        }
        return PackagingLayout.FAT_JAR to normalized
    }

    private fun detectDirectory(normalized: Path): Pair<PackagingLayout, Path> {
        if (Files.isDirectory(normalized.resolve(BOOT_INF_DIR))) {
            return PackagingLayout.EXTRACTED_LAUNCHER to normalized
        }
        val sealedRoot = findSealedClasspathRoot(normalized)
        if (sealedRoot != null) {
            return PackagingLayout.CLASSPATH_DIR to sealedRoot
        }
        fail(
            ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
            "Flat exploded classpath without BOOT-INF/ or $SEAL_REL_PATH is unsupported: $normalized",
        )
    }

    /**
     * Resolves [classpath], verifies cryptographic seal integrity in memory, and validates that
     * the detected layout is authorized by `sbob-jvm.yaml`.
     */
    public fun loadAndVerifyFromClasspath(
        classpath: String,
        requireReadOnlyMountOverride: Boolean? = null,
    ): VerifiedSealBundle {
        val (layout, rootPath) = detectFromClasspath(classpath)
        return loadAndVerify(layout, rootPath, requireReadOnlyMountOverride)
    }

    /**
     * Loads and cryptographically verifies the seal bundle from [rootPath] under [layout].
     */
    public fun loadAndVerify(
        layout: PackagingLayout,
        rootPath: Path,
        requireReadOnlyMountOverride: Boolean? = null,
    ): VerifiedSealBundle {
        val bundle =
            when (layout) {
                PackagingLayout.FAT_JAR -> SealVerifier.loadVerifiedFatJar(rootPath)
                PackagingLayout.EXTRACTED_LAUNCHER ->
                    SealVerifier.loadVerifiedExtractedLauncher(
                        appRoot = rootPath,
                        requireReadOnlyMount = requireReadOnlyMountOverride == true,
                    )
                PackagingLayout.CLASSPATH_DIR ->
                    SealVerifier.loadVerifiedClasspathDir(
                        appRoot = rootPath,
                        requireReadOnlyMount = requireReadOnlyMountOverride == true,
                    )
                PackagingLayout.NATIVE_BINARY ->
                    fail(
                        ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                        "Archive loader cannot open NATIVE_BINARY layout at $rootPath",
                    )
            }
        val allowed = bundle.jvmProfile.runtimeInvariants.allowedPackagingLayouts
        if (layout !in allowed) {
            fail(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Detected packaging layout $layout is not permitted by sbob-jvm.yaml ($allowed)",
            )
        }
        if (layout == PackagingLayout.EXTRACTED_LAUNCHER || layout == PackagingLayout.CLASSPATH_DIR) {
            val enforceRo = requireReadOnlyMountOverride ?: bundle.jvmProfile.runtimeInvariants.requireReadOnlyAppRootMount
            if (enforceRo && !Files.getFileStore(rootPath).isReadOnly) {
                fail(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "$layout root must reside on a read-only mount (ST_RDONLY): $rootPath",
                )
            }
        }
        return bundle
    }

    private fun detectMultiEntryClasspathDir(rawEntries: List<String>): Pair<PackagingLayout, Path> {
        val resolvedPaths = rawEntries.map(::resolveClasspathEntry)
        val candidateRoots = resolvedPaths.mapNotNull(::findSealedClasspathRoot).toSet()
        if (candidateRoots.size != 1) {
            fail(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Multi-entry java.class.path must share one sealed CLASSPATH_DIR root containing $SEAL_REL_PATH: $rawEntries",
            )
        }
        val appRoot = candidateRoots.single()
        for (entry in resolvedPaths) {
            if (!entry.startsWith(appRoot)) {
                fail(
                    ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                    "Classpath entry escapes sealed CLASSPATH_DIR root '$appRoot': $entry",
                )
            }
            rejectSymlinksBetween(appRoot, entry)
        }
        return PackagingLayout.CLASSPATH_DIR to appRoot
    }

    private fun resolveClasspathEntry(raw: String): Path {
        val stripped = if (isWildcardEntry(raw)) raw.dropLast(2) else raw
        val rawPath = Path.of(stripped.ifEmpty { "." })
        rejectSymlink(rawPath, "classpath entry")
        val normalized = rawPath.toAbsolutePath().normalize()
        if (!Files.exists(normalized)) {
            fail(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Missing classpath entry under CLASSPATH_DIR: $normalized",
            )
        }
        if (isWildcardEntry(raw) && !Files.isDirectory(normalized)) {
            fail(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Wildcard classpath entry parent is not a directory: $normalized",
            )
        }
        return normalized
    }

    private fun isWildcardEntry(raw: String): Boolean = raw.endsWith("/*") || raw.endsWith("\\*")

    private fun findSealedClasspathRoot(start: Path): Path? {
        var current: Path? = if (Files.isDirectory(start)) start else start.parent
        var hops = 0
        while (current != null && hops <= MAX_ANCESTOR_HOPS) {
            rejectSymlink(current, "CLASSPATH_DIR ancestor")
            val seal = current.resolve(SEAL_REL_PATH)
            if (Files.isSymbolicLink(seal)) {
                fail(ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED, "Symbolic link prohibited at $seal")
            }
            if (Files.isRegularFile(seal)) {
                return current
            }
            current = current.parent
            hops++
        }
        return null
    }

    private fun rejectSymlinksBetween(
        root: Path,
        entry: Path,
    ) {
        var current: Path? = entry
        while (current != null && current != root) {
            rejectSymlink(current, "CLASSPATH_DIR entry segment")
            current = current.parent
        }
    }

    private fun rejectSymlink(
        path: Path,
        label: String,
    ) {
        if (Files.isSymbolicLink(path)) {
            fail(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Symbolic link prohibited as $label: $path",
            )
        }
    }

    private fun hasEmbeddedSealManifest(path: Path): Boolean =
        try {
            ZipFile(path.toFile()).use { it.getEntry(SEAL_REL_PATH) != null }
        } catch (_: IOException) {
            false
        }

    private fun fail(
        code: ExitCode,
        message: String,
    ): Nothing = throw SbobFailureException(code, message)
}
