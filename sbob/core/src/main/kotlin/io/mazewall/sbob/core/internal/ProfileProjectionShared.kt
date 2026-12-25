package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.GeneratorOptions
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.SbobPatternRenderer
import io.mazewall.sbob.schema.SbobSealManifest
import io.mazewall.sbob.schema.Sha256

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * SBoB profile formatting and seal-manifest packaging helpers shared between `:sbob:core` and `:sbob:graalvm-feature`.
 */
public object ProfileProjectionShared {
    public fun formatSortedLines(items: Collection<String>): String = if (items.isEmpty()) "" else items.sorted().joinToString("\n", postfix = "\n")

    public fun formatProxyTuples(tuples: Set<List<String>>): String {
        if (tuples.isEmpty()) {
            return ""
        }
        return tuples.map { it.joinToString(",") }.sorted().joinToString("\n", postfix = "\n")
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

        return RuntimeProfileDocument(
            metadata =
                RuntimeProfileDocument.Metadata(
                    name = request.options.profileName ?: sanitizeProfileName(request.jarName, request.defaultProfileName),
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
                    execs =
                        if (request.launcherMainClass != null) {
                            SbobPatternRenderer.renderExecs(
                                layout = request.options.packagingLayout,
                                jarName = request.jarName,
                                containerJarPath = request.containerJarPath,
                                launcherMainClass = request.launcherMainClass,
                                nativeBinaryPath = request.options.nativeBinaryPath,
                            )
                        } else {
                            SbobPatternRenderer.renderExecs(
                                layout = request.options.packagingLayout,
                                jarName = request.jarName,
                                containerJarPath = request.containerJarPath,
                                nativeBinaryPath = request.options.nativeBinaryPath,
                            )
                        },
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
        val stripped = raw.removeSuffix(".jar").lowercase(java.util.Locale.ROOT)
        val clean = stripped.replace(Regex("[^a-z0-9-]"), "-").trim('-')
        return clean.ifEmpty { defaultName }
    }
}
