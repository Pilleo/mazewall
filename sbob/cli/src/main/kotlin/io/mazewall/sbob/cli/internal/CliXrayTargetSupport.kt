package io.mazewall.sbob.cli.internal

import io.mazewall.sbob.core.DependencyXrayOptions
import io.mazewall.sbob.core.DependencyXrayScanner
import io.mazewall.sbob.core.XrayReport
import io.mazewall.sbob.core.internal.GavCoordinate
import io.mazewall.sbob.core.internal.MavenGavResolutionOptions
import io.mazewall.sbob.core.internal.MavenGavResolver
import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayTargetSupport {
    fun resolveSingleRawInput(
        parsed: ParsedCliArgs,
        flags: List<String>,
    ): Pair<String, String> {
        val provided = flags.filter { parsed.optionalSingle(it) != null }
        if (provided.size != 1) {
            val expected = flags.joinToString(", ") { "--$it" }
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Expected exactly one of $expected (got ${provided.map { "--$it" }})",
            )
        }
        val mode = provided.first()
        return mode to parsed.requiredSingle(mode)
    }

    fun rejectMixedPositionalFlags(
        parsed: ParsedCliArgs,
        conflictingFlags: List<String>,
    ) {
        if (parsed.positionals.isEmpty()) return
        val conflicts = conflictingFlags.filter { parsed.optionalSingle(it) != null || parsed.multi(it).isNotEmpty() }
        if (conflicts.isNotEmpty()) {
            CliFileIoSupport.failConfig(
                "Cannot mix positional target(s) with explicit flag(s): ${conflicts.joinToString(", ") { "--$it" }}",
            )
        }
    }

    fun validateGavSupportFlags(
        parsed: ParsedCliArgs,
        hasGav: Boolean,
    ) {
        if (hasGav) return
        val stray =
            buildList {
                if (parsed.multi("maven-repo").isNotEmpty()) add("--maven-repo")
                if (parsed.optionalSingle("m2-cache") != null) add("--m2-cache")
                if (parsed.hasSeenFlag("no-transitive")) add("--no-transitive")
            }
        if (stray.isNotEmpty()) {
            CliFileIoSupport.failConfig("${stray.joinToString(", ")} require --gav")
        }
    }

    fun classifyPositionalTarget(
        raw: String,
        allowJsonReport: Boolean,
    ): Pair<String, Path> {
        if (raw.isBlank()) {
            CliFileIoSupport.failConfig("Positional target must not be blank")
        }
        val path = Path.of(raw)
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(path)) {
            if (looksLikeGavCoordinate(raw)) {
                CliFileIoSupport.failConfig(
                    "Target path '$raw' does not exist; pass '--gav $raw' to resolve from Maven repositories",
                )
            }
            CliFileIoSupport.failConfig("Target path does not exist: $raw")
        }
        if (Files.isSymbolicLink(path)) {
            CliFileIoSupport.failConfig("Refusing symlinked positional target '$raw'; pass an explicit flag or real path")
        }
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            val ociLayout = path.resolve("oci-layout")
            val indexJson = path.resolve("index.json")
            if (Files.isSymbolicLink(ociLayout) || Files.isSymbolicLink(indexJson)) {
                CliFileIoSupport.failConfig(
                    "Refusing symlinked OCI layout metadata inside positional directory '$raw'; pass an explicit flag or real files",
                )
            }
            val isOciDir =
                Files.isRegularFile(ociLayout, LinkOption.NOFOLLOW_LINKS) &&
                    Files.isRegularFile(indexJson, LinkOption.NOFOLLOW_LINKS)
            return (if (isOciDir) "image" else "dir") to path
        }
        return classifyRegularFileTarget(raw, path, allowJsonReport)
    }

    private fun classifyRegularFileTarget(
        raw: String,
        path: Path,
        allowJsonReport: Boolean,
    ): Pair<String, Path> {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            CliFileIoSupport.failConfig(
                "Ambiguous positional target '$raw': specify --jar, --image, --dir, or --rootfs-dir explicitly",
            )
        }
        val lower = (path.fileName?.toString() ?: raw).lowercase(Locale.ROOT)
        return when {
            lower.endsWith(".jar") || lower.endsWith(".war") -> "jar" to path
            isImageArchiveSuffix(lower) -> "image" to path
            lower.endsWith(".json") ->
                if (allowJsonReport) {
                    "json" to path
                } else {
                    CliFileIoSupport.failConfig("JSON file '$raw' is an X-Ray report; use xray-diff or xray-compare")
                }
            else ->
                CliFileIoSupport.failConfig(
                    "Ambiguous positional target '$raw': specify --jar, --image, --dir, or --rootfs-dir explicitly",
                )
        }
    }

    private fun isImageArchiveSuffix(lowerName: String): Boolean =
        lowerName.endsWith(".tar") ||
            lowerName.endsWith(".tar.gz") ||
            lowerName.endsWith(".tgz") ||
            lowerName.endsWith(".tar.zst") ||
            lowerName.endsWith(".tar.zstd")

    private fun looksLikeGavCoordinate(raw: String): Boolean = ':' in raw && '/' !in raw && '\\' !in raw

    fun scanGav(
        rawGav: String,
        parsed: ParsedCliArgs,
        options: DependencyXrayOptions,
    ): XrayReport {
        val coord = GavCoordinate.parse(rawGav)
        val gavOptions =
            MavenGavResolutionOptions(
                repositories = parsed.multi("maven-repo"),
                m2CacheDir = parsed.optionalSingle("m2-cache")?.let(Path::of),
                transitive = !parsed.hasFlag("no-transitive"),
                userAgent = "sbob-cli/${SbobCliVersion.version}",
            )
        val resolved = MavenGavResolver.resolve(coord, gavOptions)
        return DependencyXrayScanner.scanFiles(
            files = resolved.jarPaths,
            subjectName = resolved.root.displayCoordinates,
            options = options,
        )
    }
}
