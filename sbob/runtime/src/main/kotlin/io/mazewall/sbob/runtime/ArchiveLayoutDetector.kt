package io.mazewall.sbob.runtime

import io.mazewall.sbob.core.SealVerifier
import io.mazewall.sbob.core.VerifiedSealBundle
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.SbobFailureException
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Fail-closed launcher layout detector resolving `java.class.path` strictly to a single
 * `FAT_JAR` archive or a launcher-based `EXTRACTED_LAUNCHER` directory.
 */
public object ArchiveLayoutDetector {
    private const val BOOT_INF_DIR = "BOOT-INF"

    /** Detects packaging layout from a raw classpath string, rejecting multi-entry or flat extractions. */
    public fun detectFromClasspath(classpath: String): Pair<PackagingLayout, Path> {
        val entries = classpath.split(File.pathSeparator).filter { it.isNotBlank() }
        if (entries.size != 1) {
            throw SbobFailureException(
                ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                "Expected single java.class.path entry for SBoB enforcement, found ${entries.size}: $entries",
            )
        }
        return detectFromPath(Path.of(entries.single()))
    }

    /** Detects packaging layout from a concrete filesystem [path]. */
    public fun detectFromPath(path: Path): Pair<PackagingLayout, Path> {
        if (Files.isSymbolicLink(path)) {
            fail(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "Symbolic link prohibited as application classpath root: $path",
            )
        }
        val normalized = path.toAbsolutePath().normalize()
        if (Files.isRegularFile(normalized)) {
            return PackagingLayout.FAT_JAR to normalized
        }
        if (Files.isDirectory(normalized)) {
            if (!Files.isDirectory(normalized.resolve(BOOT_INF_DIR))) {
                fail(
                    ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
                    "Flat exploded classpath without BOOT-INF/ launcher layout is unsupported: $normalized",
                )
            }
            return PackagingLayout.EXTRACTED_LAUNCHER to normalized
        }
        fail(
            ExitCode.ERR_UNSUPPORTED_PACKAGING_LAYOUT,
            "Unsupported or missing application classpath root: $normalized",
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
        if (layout == PackagingLayout.EXTRACTED_LAUNCHER) {
            val enforceRo = requireReadOnlyMountOverride ?: bundle.jvmProfile.runtimeInvariants.requireReadOnlyAppRootMount
            if (enforceRo && !Files.getFileStore(rootPath).isReadOnly) {
                fail(
                    ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                    "EXTRACTED_LAUNCHER root must reside on a read-only mount (ST_RDONLY): $rootPath",
                )
            }
        }
        return bundle
    }

    private fun fail(
        code: ExitCode,
        message: String,
    ): Nothing = throw SbobFailureException(code, message)
}
