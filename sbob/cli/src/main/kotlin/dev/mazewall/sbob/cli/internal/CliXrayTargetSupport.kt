package dev.mazewall.sbob.cli.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.DependencyXrayScanner
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.internal.DependencyManifestParser
import dev.mazewall.sbob.core.internal.GavCoordinate
import dev.mazewall.sbob.core.internal.MavenGavResolutionOptions
import dev.mazewall.sbob.core.internal.MavenGavResolver
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal object CliXrayTargetSupport {
    internal const val MAX_CLASSPATH_FILE_BYTES: Long = 1L * 1024L * 1024L
    internal const val MAX_CLASSPATH_ENTRIES: Int = 4096
    private const val SUBJECT_COMMENT_PREFIX = "# subject="
    private val mavenSupportModes = setOf("gav", "pom", "gradle-lockfile", "sbom")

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
        allowManifests: Boolean = true,
    ) {
        if (hasGav) return
        val stray =
            buildList {
                if (parsed.multi("maven-repo").isNotEmpty()) add("--maven-repo")
                if (parsed.optionalSingle("m2-cache") != null) add("--m2-cache")
                if (parsed.hasSeenFlag("no-transitive")) add("--no-transitive")
            }
        if (stray.isNotEmpty()) {
            val required = if (allowManifests) "--gav, --pom, --gradle-lockfile, or --sbom" else "--gav"
            CliFileIoSupport.failConfig("${stray.joinToString(", ")} require $required")
        }
    }

    fun supportsMavenResolutionFlags(mode: String): Boolean = mode in mavenSupportModes

    fun classifyPositionalTarget(
        raw: String,
        allowJsonReport: Boolean,
        allowManifests: Boolean = true,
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
        return classifyRegularFileTarget(raw, path, allowJsonReport, allowManifests)
    }

    private fun classifyRegularFileTarget(
        raw: String,
        path: Path,
        allowJsonReport: Boolean,
        allowManifests: Boolean,
    ): Pair<String, Path> {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            CliFileIoSupport.failConfig(
                "Ambiguous positional target '$raw': specify --jar, --image, --dir, --rootfs-dir, " +
                    "--classpath-file, --gav, --pom, --gradle-lockfile, or --sbom explicitly",
            )
        }
        val lower = (path.fileName?.toString() ?: raw).lowercase(Locale.ROOT)
        return when {
            lower == "pom.xml" ->
                if (allowManifests) {
                    "pom" to path
                } else {
                    CliFileIoSupport.failConfig("Manifest file '$raw' is not supported by xray-compare; scan with xray first or pass a JSON report")
                }
            lower.endsWith(".lockfile") ->
                if (allowManifests) {
                    "gradle-lockfile" to path
                } else {
                    CliFileIoSupport.failConfig("Manifest file '$raw' is not supported by xray-compare; scan with xray first or pass a JSON report")
                }
            lower.endsWith(".jar") || lower.endsWith(".war") -> "jar" to path
            isImageArchiveSuffix(lower) -> "image" to path
            lower.endsWith(".json") ->
                if (allowJsonReport) {
                    "json" to path
                } else {
                    CliFileIoSupport.failConfig("JSON file '$raw' is an X-Ray report; use xray-diff, xray-compare, xray-aggregate, or --sbom")
                }
            else ->
                CliFileIoSupport.failConfig(
                    "Ambiguous positional target '$raw': specify --jar, --image, --dir, --rootfs-dir, " +
                        "--classpath-file, --gav, --pom, --gradle-lockfile, or --sbom explicitly",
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
        val gavOptions = buildGavOptions(parsed, transitiveDefault = true)
        val resolved = MavenGavResolver.resolve(coord, gavOptions)
        return DependencyXrayScanner.scanFiles(
            files = resolved.jarPaths,
            subjectName = resolved.root.displayCoordinates,
            options = options,
        )
    }

    fun scanPom(
        pomPath: Path,
        parsed: ParsedCliArgs,
        options: DependencyXrayOptions,
    ): XrayReport {
        val gavOptions = buildGavOptions(parsed, transitiveDefault = true)
        val (subjectName, jars) = MavenGavResolver.resolveLocalPom(pomPath, gavOptions)
        return DependencyXrayScanner.scanFiles(
            files = jars,
            subjectName = subjectName,
            options = options,
        )
    }

    fun scanGradleLockfile(
        lockfilePath: Path,
        parsed: ParsedCliArgs,
        options: DependencyXrayOptions,
    ): XrayReport {
        val manifest = DependencyManifestParser.parseGradleLockfile(lockfilePath)
        val gavOptions = buildGavOptions(parsed, transitiveDefault = false)
        val jars = MavenGavResolver.resolveAll(manifest.coordinates, gavOptions)
        return DependencyXrayScanner.scanFiles(
            files = jars,
            subjectName = manifest.subjectName,
            options = options,
        )
    }

    fun scanSbom(
        sbomPath: Path,
        parsed: ParsedCliArgs,
        options: DependencyXrayOptions,
    ): XrayReport {
        val manifest = DependencyManifestParser.parseCycloneDxJson(sbomPath)
        val gavOptions = buildGavOptions(parsed, transitiveDefault = false)
        val jars = MavenGavResolver.resolveAll(manifest.coordinates, gavOptions)
        val report =
            DependencyXrayScanner.scanFiles(
                files = jars,
                subjectName = manifest.subjectName,
                options = options,
            )
        if (manifest.skippedNonMavenCount == 0) {
            return report
        }
        val skippedGap =
            XrayGuaranteeGap(
                code = XrayGuaranteeGapCode.NON_JVM_IMAGE_CONTENT_UNSCANNED,
                severity = XrayGuaranteeGapSeverity.LIMITATION,
                subject = "<scan>",
                why = "Skipped ${manifest.skippedNonMavenCount} non-Maven or unresolvable CycloneDX component(s) during JVM X-Ray scan.",
                whatCannotBeGuaranteed = "Non-JVM or non-JAR components listed in the SBOM were not statically analyzed for OS capabilities.",
                sampleWitnesses = manifest.skippedNonMavenComponents,
            )
        val sortedGaps =
            (report.guaranteeGaps + skippedGap).sortedWith(
                compareByDescending<XrayGuaranteeGap> { it.severity.ordinal }
                    .thenBy { it.code.name }
                    .thenBy { it.subject }
                    .thenBy { it.why },
            )
        return report.copy(guaranteeGaps = sortedGaps)
    }

    private fun buildGavOptions(
        parsed: ParsedCliArgs,
        transitiveDefault: Boolean,
    ): MavenGavResolutionOptions =
        MavenGavResolutionOptions(
            repositories = parsed.multi("maven-repo"),
            m2CacheDir = parsed.optionalSingle("m2-cache")?.let(Path::of),
            transitive = if (parsed.hasSeenFlag("no-transitive")) !parsed.hasFlag("no-transitive") else transitiveDefault,
            userAgent = "sbob-cli/${SbobCliVersion.version}",
        )

    internal data class ParsedClasspathFile(
        val validatedPath: Path,
        val subjectName: String,
        val entries: List<Path>,
    )

    fun loadClasspathFile(listPath: Path): ParsedClasspathFile {
        val validated = CliFileIoSupport.validateReadableNoSymlink(listPath, "X-Ray classpath file")
        val bytes =
            CliFileIoSupport.readRegularBytesBounded(
                validated,
                "X-Ray classpath file",
                MAX_CLASSPATH_FILE_BYTES,
                ExitCode.ERR_INVALID_CONFIGURATION,
            )
        val text = decodeStrictUtf8(bytes, listPath)
        val (parsedSubject, entries) = parseClasspathEntries(text, listPath)
        val subjectName = parsedSubject ?: validated.fileName?.toString() ?: listPath.toString()
        return ParsedClasspathFile(validated, subjectName, entries)
    }

    fun scanClasspathFile(
        parsed: ParsedClasspathFile,
        options: DependencyXrayOptions,
    ): XrayReport = DependencyXrayScanner.scanFiles(parsed.entries, parsed.subjectName, options)

    private fun decodeStrictUtf8(
        bytes: ByteArray,
        listPath: Path,
    ): String =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (ex: CharacterCodingException) {
            CliFileIoSupport.failConfig("Failed to decode X-Ray classpath file '$listPath' as UTF-8: ${ex.message.orEmpty()}", ex)
        }

    private fun parseClasspathEntries(
        text: String,
        listPath: Path,
    ): Pair<String?, List<Path>> {
        var subjectName: String? = null
        val entries = mutableListOf<Path>()
        for ((index, rawLine) in text.lineSequence().withIndex()) {
            val lineNo = index + 1
            val cleanLine = if (index == 0) rawLine.removePrefix("\uFEFF") else rawLine
            if (cleanLine.any(Char::isISOControl)) {
                CliFileIoSupport.failConfig("X-Ray classpath file '$listPath' line $lineNo contains control characters")
            }
            val trimmed = cleanLine.trim()
            if (trimmed.isEmpty()) continue
            if (trimmed.startsWith("#")) {
                subjectName = parseSubjectComment(trimmed, subjectName)
                continue
            }
            if (cleanLine.any(CliXrayOptionsSupport::isDisallowedClasspathChar)) {
                CliFileIoSupport.failConfig("X-Ray classpath file '$listPath' line $lineNo contains control or BiDi characters")
            }
            entries.add(validateClasspathEntryPath(trimmed, listPath, lineNo, entries.size))
        }
        if (entries.isEmpty()) {
            CliFileIoSupport.failConfig("X-Ray classpath file '$listPath' contains no classpath entries")
        }
        return subjectName to entries
    }

    private fun parseSubjectComment(
        trimmed: String,
        currentSubject: String?,
    ): String? {
        if (currentSubject != null || !trimmed.startsWith(SUBJECT_COMMENT_PREFIX)) return currentSubject
        return CliXrayOptionsSupport
            .sanitizeInline(trimmed.removePrefix(SUBJECT_COMMENT_PREFIX).trim())
            .trim()
            .takeIf { it.isNotEmpty() }
    }

    private fun validateClasspathEntryPath(
        trimmed: String,
        listPath: Path,
        lineNo: Int,
        currentCount: Int,
    ): Path {
        if (currentCount >= MAX_CLASSPATH_ENTRIES) {
            CliFileIoSupport.failConfig("X-Ray classpath file '$listPath' exceeds max entry limit ($MAX_CLASSPATH_ENTRIES)")
        }
        val entryPath =
            try {
                Path.of(trimmed)
            } catch (ex: InvalidPathException) {
                CliFileIoSupport.failConfig("X-Ray classpath file '$listPath' line $lineNo has invalid path '$trimmed'", ex)
            }
        if (!Files.exists(entryPath, LinkOption.NOFOLLOW_LINKS)) {
            CliFileIoSupport.failConfig("X-Ray classpath file '$listPath' line $lineNo references missing path '$trimmed'")
        }
        return entryPath
    }
}
