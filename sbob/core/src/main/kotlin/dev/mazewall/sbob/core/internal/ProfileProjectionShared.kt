package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.GeneratorOptions
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.SbobPatternRenderer
import dev.mazewall.sbob.schema.SbobSealManifest
import dev.mazewall.sbob.schema.Sha256
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal fun validateInternalClassName(
    raw: String,
    label: String,
): String {
    val hasForbiddenChar =
        raw.isEmpty() ||
            raw.any { ch -> ch == ',' || ch == '\\' || ch.isWhitespace() || ch.isISOControl() }
    if (hasForbiddenChar) {
        throw SbobFailureException(
            ExitCode.ERR_INVALID_CONFIGURATION,
            "Invalid $label '$raw': must be non-blank without commas, backslashes, whitespace, or control characters",
        )
    }
    return raw
}

/**
 * SBoB profile formatting and seal-manifest packaging helpers shared between `:sbob:core` and `:sbob:graalvm-feature`.
 */
public object ProfileProjectionShared {
    private val nonProfileCharRegex = Regex("[^a-z0-9-]+")
    private val repeatedHyphenRegex = Regex("-+")

    public fun formatSortedLines(items: Collection<String>): String =
        if (items.isEmpty()) {
            ""
        } else {
            items
                .map { validateInternalClassName(it, "allowlist class name") }
                .distinct()
                .sorted()
                .joinToString("\n", postfix = "\n")
        }

    public fun formatProxyTuples(tuples: Set<List<String>>): String {
        if (tuples.isEmpty()) {
            return ""
        }
        return tuples
            .map { tuple ->
                if (tuple.isEmpty()) {
                    throw SbobFailureException(
                        ExitCode.ERR_INVALID_CONFIGURATION,
                        "Invalid proxy tuple: must contain at least one interface name",
                    )
                }
                tuple
                    .map { validateInternalClassName(it, "proxy interface name") }
                    .sorted()
                    .joinToString(",")
            }.distinct()
            .sorted()
            .joinToString("\n", postfix = "\n")
    }

    public fun artifact(
        path: String,
        bytes: ByteArray,
    ): SbobSealManifest.ArtifactEntry =
        SbobSealManifest.ArtifactEntry(
            path = path,
            role = SbobSealManifest.ROLE_BY_PATH.getValue(path),
            sizeBytes = bytes.size.toLong(),
            sha256 = Sha256.hex(bytes),
        )

    public fun buildSealManifest(
        jarName: String,
        canonicalContentSha256: String,
        baseBytes: ByteArray,
        jvmBytes: ByteArray,
        classesBytes: ByteArray,
        proxiesBytes: ByteArray,
        loaderBytes: ByteArray,
    ): SbobSealManifest =
        SbobSealManifest(
            subject =
                SbobSealManifest.Subject(
                    jarName = jarName,
                    canonicalContentSha256 = canonicalContentSha256,
                ),
            artifacts =
                listOf(
                    artifact(SbobSealManifest.PATH_BASE_YAML, baseBytes),
                    artifact(SbobSealManifest.PATH_JVM_YAML, jvmBytes),
                    artifact(SbobSealManifest.PATH_CLASSES_ALLOW, classesBytes),
                    artifact(SbobSealManifest.PATH_PROXIES_ALLOW, proxiesBytes),
                    artifact(SbobSealManifest.PATH_LOADER_SHA256, loaderBytes),
                ),
        )

    public data class BaseProfileRequest(
        val jarName: String,
        val canonicalContentSha256: String,
        val options: GeneratorOptions,
        val provenance: String,
        val waiverCount: Int,
        val jvmProfileSha256: String,
        val defaultProfileName: String,
        val containerJarPath: String? = options.containerJarPath,
        val launcherMainClass: String? = null,
        val endpoints: List<RuntimeProfileDocument.Endpoint> = emptyList(),
        val ioUringAbsent: Boolean,
        val forbiddenJvmArgs: List<String> = emptyList(),
    )

    public fun buildBaseProfile(request: BaseProfileRequest): RuntimeProfileDocument {
        val annotations = linkedMapOf<String, String>()
        if (request.options.assertVendor) {
            annotations[RuntimeProfileDocument.ANNOTATION_MANAGED_BY] = "User"
        }
        annotations[RuntimeProfileDocument.ANNOTATION_SPEC_VERSION] = RuntimeProfileDocument.SBOB_SPEC_VERSION
        annotations[RuntimeProfileDocument.ANNOTATION_STATUS] = "completed"
        annotations[RuntimeProfileDocument.ANNOTATION_COMPLETION] = "partial"
        annotations[RuntimeProfileDocument.ANNOTATION_PROVENANCE] = request.provenance
        annotations[RuntimeProfileDocument.ANNOTATION_WAIVER_COUNT] = request.waiverCount.toString()
        annotations[RuntimeProfileDocument.ANNOTATION_CANONICAL_JAR_SHA256] = request.canonicalContentSha256
        annotations[RuntimeProfileDocument.ANNOTATION_JVM_PROFILE_SHA256] = request.jvmProfileSha256

        val resolvedProfileName = resolveProfileName(request)
        val execs = resolveExecs(request)

        return RuntimeProfileDocument(
            metadata =
                RuntimeProfileDocument.Metadata(
                    name = resolvedProfileName,
                    labels =
                        linkedMapOf(
                            RuntimeProfileDocument.LABEL_SUBJECT_TYPE to RuntimeProfileDocument.SUBJECT_CONTAINER,
                            RuntimeProfileDocument.LABEL_FRAGMENT_CLASS to "base",
                        ),
                    annotations = annotations,
                ),
            spec =
                RuntimeProfileDocument.Spec(
                    architectures = request.options.architectures,
                    capabilities = emptyList(),
                    execs = execs,
                    endpoints = request.endpoints,
                    subtract =
                        SbobPatternRenderer.defaultSubtract(
                            layout = request.options.packagingLayout,
                            ioUringAbsent = request.ioUringAbsent,
                            forbiddenJvmArgs = request.forbiddenJvmArgs,
                        ),
                ),
        )
    }

    public fun sanitizeProfileName(
        raw: String,
        defaultName: String,
    ): String {
        val stripped = raw.lowercase(Locale.ROOT).removeSuffix(".jar")
        val clean =
            stripped
                .replace(nonProfileCharRegex, "-")
                .replace(repeatedHyphenRegex, "-")
                .trim('-')
        return clean.ifEmpty { defaultName }
    }

    private fun resolveProfileName(request: BaseProfileRequest): String {
        val explicit = request.options.profileName
        val resolved =
            if (explicit != null) {
                explicit.trim()
            } else {
                sanitizeProfileName(request.jarName, request.defaultProfileName).trim()
            }
        if (resolved.isEmpty() || resolved.any { ch -> ch.isWhitespace() || ch.isISOControl() }) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Profile metadata.name must not be blank or contain whitespace/control characters",
            )
        }
        return resolved
    }

    private fun resolveExecs(request: BaseProfileRequest): List<RuntimeProfileDocument.ExecCall> {
        val layout = request.options.packagingLayout
        val trimmedMain = request.launcherMainClass?.trim()?.takeIf(String::isNotEmpty)
        val isLauncherLayout = layout == PackagingLayout.EXTRACTED_LAUNCHER || layout == PackagingLayout.CLASSPATH_DIR
        return when {
            trimmedMain != null && trimmedMain != SbobPatternRenderer.ARGV_WILDCARD ->
                SbobPatternRenderer.renderExecs(
                    layout = layout,
                    jarName = request.jarName,
                    containerJarPath = request.containerJarPath,
                    launcherMainClass = trimmedMain,
                    nativeBinaryPath = request.options.nativeBinaryPath,
                )
            isLauncherLayout -> emptyList()
            else ->
                SbobPatternRenderer.renderExecs(
                    layout = layout,
                    jarName = request.jarName,
                    containerJarPath = request.containerJarPath,
                    nativeBinaryPath = request.options.nativeBinaryPath,
                )
        }
    }
}
