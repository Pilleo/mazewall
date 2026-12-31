package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.nio.file.Path
import java.time.Duration

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Strictly validated Maven artifact coordinate (`group:artifact:version[:classifier]`). */
public data class GavCoordinate(
    public val groupId: String,
    public val artifactId: String,
    public val version: String,
    public val classifier: String? = null,
) {
    init {
        validateToken("groupId", groupId, isGroupId = true)
        validateToken("artifactId", artifactId, isGroupId = false)
        validateToken("version", version, isGroupId = false)
        if (version.endsWith("-SNAPSHOT", ignoreCase = true) || TIMESTAMPED_SNAPSHOT_REGEX.containsMatchIn(version)) {
            throwInvalidConfig("SNAPSHOT versions are not permitted for deterministic X-Ray resolution: '$displayCoordinates'")
        }
        if (classifier != null) validateToken("classifier", classifier, isGroupId = false)
    }

    /** Canonical colon-separated coordinate string. */
    public val displayCoordinates: String
        get() = if (classifier == null) "$groupId:$artifactId:$version" else "$groupId:$artifactId:$version:$classifier"

    /** Group and artifact pair (`groupId:artifactId`). */
    public val groupArtifactKey: String
        get() = "$groupId:$artifactId"

    /** Returns the Maven2 repository-relative path for [extension] (omitting classifier for `pom`). */
    public fun toRepositoryRelativePath(extension: String): String {
        val ext = extension.removePrefix(".").trim()
        if (!EXTENSION_REGEX.matches(ext) || ext.contains("..")) throwInvalidConfig("Invalid Maven artifact extension: '$extension'")
        val effectiveClassifier = if (ext.equals("pom", ignoreCase = true)) null else classifier
        val classifierSuffix = effectiveClassifier?.let { "-$it" }.orEmpty()
        return "${groupId.replace('.', '/')}/$artifactId/$version/$artifactId-$version$classifierSuffix.$ext"
    }

    public companion object {
        private val TOKEN_REGEX = Regex("^[A-Za-z0-9._+-]+$")
        private val EXTENSION_REGEX = Regex("^[A-Za-z0-9]+(\\.[A-Za-z0-9]+)*$")
        private val TIMESTAMPED_SNAPSHOT_REGEX = Regex("""-\d{8}\.\d{6}-\d+$""")
        private const val MIN_PARTS = 3
        private const val MAX_PARTS = 4

        /** Parses `group:artifact:version[:classifier]` strictly, failing closed with [ExitCode.ERR_INVALID_CONFIGURATION]. */
        public fun parse(raw: String): GavCoordinate {
            if (raw.isEmpty() || raw.any { ch -> ch.isWhitespace() || ch.isISOControl() }) {
                throwInvalidConfig("Invalid Maven coordinate '$raw': expected group:artifact:version[:classifier]")
            }
            val parts = raw.split(':')
            if (parts.size !in MIN_PARTS..MAX_PARTS) {
                throwInvalidConfig("Invalid Maven coordinate '$raw': expected 3 or 4 colon-separated segments")
            }
            val classifier = if (parts.size == MAX_PARTS) parts[MIN_PARTS] else null
            return GavCoordinate(groupId = parts[0], artifactId = parts[1], version = parts[2], classifier = classifier)
        }

        private fun validateToken(
            label: String,
            value: String,
            isGroupId: Boolean,
        ) {
            val invalid =
                value.isEmpty() || value.startsWith('.') || value.startsWith('-') ||
                    value.contains("..") || value.contains('/') || value.contains('\\') || !TOKEN_REGEX.matches(value)
            if (invalid) throwInvalidConfig("Invalid Maven coordinate $label '$value'")
            if (isGroupId && value.split('.').any { seg -> seg.isEmpty() }) {
                throwInvalidConfig("Invalid Maven coordinate groupId '$value': contains empty dot-segment")
            }
        }

        private fun throwInvalidConfig(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
    }
}

/** Configuration for [MavenGavResolver]. */
public data class MavenGavResolutionOptions(
    public val repositories: List<String> = emptyList(),
    public val m2CacheDir: Path? = null,
    public val transitive: Boolean = true,
    public val offline: Boolean = false,
    public val userAgent: String = "sbob-cli/0.1.0",
    public val connectTimeout: Duration = Duration.ofSeconds(DEFAULT_CONNECT_TIMEOUT_SECONDS),
    public val requestTimeout: Duration = Duration.ofSeconds(DEFAULT_REQUEST_TIMEOUT_SECONDS),
    public val totalTimeout: Duration = Duration.ofSeconds(DEFAULT_TOTAL_TIMEOUT_SECONDS),
) {
    public companion object {
        private const val DEFAULT_CONNECT_TIMEOUT_SECONDS = 10L
        private const val DEFAULT_REQUEST_TIMEOUT_SECONDS = 30L
        private const val DEFAULT_TOTAL_TIMEOUT_SECONDS = 120L
    }
}

/** Deterministic result returned by [MavenGavResolver.resolve]. */
public data class ResolvedGavArtifacts(
    public val root: GavCoordinate,
    public val jarPaths: List<Path>,
    public val resolvedCoordinates: List<GavCoordinate>,
    public val skippedOptionalOrProvided: Int,
)
