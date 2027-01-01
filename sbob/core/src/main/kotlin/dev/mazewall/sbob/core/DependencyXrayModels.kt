package dev.mazewall.sbob.core

import dev.mazewall.sbob.core.internal.EnforcementReadinessAnalyzer
import dev.mazewall.sbob.core.internal.XrayReportJsonCodec
import dev.mazewall.sbob.core.internal.XrayReportRenderer
import dev.mazewall.sbob.schema.JvmEffect
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/** Output format for [XrayReport.render]. */
public enum class XrayOutputFormat {
    TEXT,
    MARKDOWN,
    JSON,
    SARIF,
    HTML,
    CYCLONEDX,
}

/** Completeness status classifying an offline X-Ray scan. */
public enum class XrayCompleteness {
    /** All discovered JVM artifacts and layers were parsed; static analysis limits still apply. */
    COMPLETE_WITH_STATIC_LIMITATIONS,

    /** One or more JVM artifacts, symlinks, or classfiles could not be analyzed. */
    PARTIAL_UNVERIFIED,
}

/** Detected supply-chain or runtime role of a scanned JVM artifact. */
public enum class XrayArtifactRole {
    LIBRARY,
    APP_ARCHIVE,
    JVM_AGENT,
    ANNOTATION_PROCESSOR,
    GRADLE_PLUGIN,
    MAVEN_PLUGIN,
    SERVICE_PROVIDER,
}

/** Deterministic high-signal supply-chain risk flags emitted for an artifact. */
public enum class XrayRiskFlag {
    CLINIT_OS_SINK,

    /** Artifact reads environment variables and reaches an outbound network sink (`NET_CONNECT_TCP`, `NET_DATAGRAM`, or `NET_UNIX_SOCKET`). */
    ENV_AND_NET_EXFIL_PAIR,
    BUILD_OR_AGENT_OS_HOOK,
    NATIVE_OR_FFI_CODE,
    DYNAMIC_CLASS_DEFINE,

    /** Artifact reads environment variables and reaches a local process execution sink (`PROCESS_EXEC`). */
    ENV_AND_EXEC_PAIR,
}

/** Severity level for a static analysis guarantee gap. */
public enum class XrayGuaranteeGapSeverity {
    LIMITATION,
    WARNING,
    INCOMPLETE,
}

/** Reachability classification for an [XrayWitness] relative to configured app entrypoints or packages. */
public enum class XrayReachability {
    APP_REACHABLE,
    PRESENT_IN_JAR_ONLY,
}

/** Machine-readable code explaining what an offline X-Ray scan cannot guarantee. */
public enum class XrayGuaranteeGapCode {
    ISOLATED_PER_JAR_ANALYSIS,
    REFLECTION_OR_DYNAMIC_DISPATCH,
    NATIVE_CODE_OPAQUE,
    UNRESOLVED_ENV_OR_SYSPROP,
    NON_JVM_IMAGE_CONTENT_UNSCANNED,
    UNRESOLVED_IMAGE_JVM_PATH,
    ZIP_HYGIENE_FALLBACK,
    SHADED_OR_UNIDENTIFIED_ARTIFACT,
    DUPLICATE_COORDINATE_IN_SCAN,
    DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
    UNANALYZED_ARTIFACT,
    UNANALYZED_CLASSFILE,
    APP_REACHABILITY_APPROXIMATE,
}

/** Structured explanation of a static limit, warning, or incomplete scan condition. */
public data class XrayGuaranteeGap(
    public val code: XrayGuaranteeGapCode,
    public val severity: XrayGuaranteeGapSeverity,
    public val subject: String,
    public val why: String,
    public val whatCannotBeGuaranteed: String,
    public val sampleWitnesses: List<String> = emptyList(),
)

/** Redacted container runtime posture extracted from OCI/Docker config or rootfs metadata. */
public data class XrayImageContext(
    public val imageFormat: String,
    public val platform: String? = null,
    public val imageDigest: String? = null,
    public val detectedJdkFeature: Int? = null,
    public val user: String? = null,
    public val runsAsRoot: Boolean = false,
    public val entrypoint: List<String> = emptyList(),
    public val cmd: List<String> = emptyList(),
    public val shellWrappedEntrypoint: Boolean = false,
    public val envVarNames: List<String> = emptyList(),
    public val detectedJvmFlags: List<String> = emptyList(),
    public val skippedJdkRoots: List<String> = emptyList(),
    public val nonJvmFileCount: Int = 0,
)

/** Bytecode call-chain witness supporting a detected effect or risk flag. */
public data class XrayWitness(
    public val category: String,
    public val caller: String,
    public val detail: String,
    public val callChain: List<String> = emptyList(),
    public val sourceFile: String? = null,
    public val lineNumber: Int? = null,
    public val reachability: XrayReachability? = null,
    public val callChainLocations: List<String?> = emptyList(),
) {
    /** Binary-compatible 4-argument constructor omitting source provenance and reachability fields. */
    public constructor(
        category: String,
        caller: String,
        detail: String,
        callChain: List<String>,
    ) : this(
        category = category,
        caller = caller,
        detail = detail,
        callChain = callChain,
        sourceFile = null,
        lineNumber = null,
        reachability = null,
        callChainLocations = emptyList(),
    )

    /** Binary-compatible 6-argument constructor omitting reachability and per-hop location fields. */
    public constructor(
        category: String,
        caller: String,
        detail: String,
        callChain: List<String>,
        sourceFile: String?,
        lineNumber: Int?,
    ) : this(
        category = category,
        caller = caller,
        detail = detail,
        callChain = callChain,
        sourceFile = sourceFile,
        lineNumber = lineNumber,
        reachability = null,
        callChainLocations = emptyList(),
    )
}

/** Per-artifact capability nutrition label for a single parsed JAR, WAR, or loose class root. */
public data class XrayArtifactReport(
    public val id: String,
    public val version: String? = null,
    public val sha256: String,
    public val location: String,
    public val embeddedCoordinates: List<String> = emptyList(),
    public val roles: List<XrayArtifactRole> = emptyList(),
    public val effects: List<JvmEffect> = emptyList(),
    public val clinitEffects: List<JvmEffect> = emptyList(),
    public val envVars: List<String> = emptyList(),
    public val readsFullEnv: Boolean = false,
    public val hasDynamicEnv: Boolean = false,
    public val systemProperties: List<String> = emptyList(),
    public val readsFullSysProps: Boolean = false,
    public val hasDynamicSysProp: Boolean = false,
    public val requiresNativeAccess: Boolean = false,
    public val bundledNativeLibraries: List<String> = emptyList(),
    public val riskFlags: List<XrayRiskFlag> = emptyList(),
    public val referencedHighImpactArtifacts: List<String> = emptyList(),
    public val guaranteeGapCodes: List<XrayGuaranteeGapCode> = emptyList(),
    public val witnesses: List<XrayWitness> = emptyList(),
    public val appReachableEffects: Set<JvmEffect> = emptySet(),
) {
    /** Binary-compatible 20-argument constructor omitting [appReachableEffects]. */
    public constructor(
        id: String,
        version: String?,
        sha256: String,
        location: String,
        embeddedCoordinates: List<String>,
        roles: List<XrayArtifactRole>,
        effects: List<JvmEffect>,
        clinitEffects: List<JvmEffect>,
        envVars: List<String>,
        readsFullEnv: Boolean,
        hasDynamicEnv: Boolean,
        systemProperties: List<String>,
        readsFullSysProps: Boolean,
        hasDynamicSysProp: Boolean,
        requiresNativeAccess: Boolean,
        bundledNativeLibraries: List<String>,
        riskFlags: List<XrayRiskFlag>,
        referencedHighImpactArtifacts: List<String>,
        guaranteeGapCodes: List<XrayGuaranteeGapCode>,
        witnesses: List<XrayWitness>,
    ) : this(
        id = id,
        version = version,
        sha256 = sha256,
        location = location,
        embeddedCoordinates = embeddedCoordinates,
        roles = roles,
        effects = effects,
        clinitEffects = clinitEffects,
        envVars = envVars,
        readsFullEnv = readsFullEnv,
        hasDynamicEnv = hasDynamicEnv,
        systemProperties = systemProperties,
        readsFullSysProps = readsFullSysProps,
        hasDynamicSysProp = hasDynamicSysProp,
        requiresNativeAccess = requiresNativeAccess,
        bundledNativeLibraries = bundledNativeLibraries,
        riskFlags = riskFlags,
        referencedHighImpactArtifacts = referencedHighImpactArtifacts,
        guaranteeGapCodes = guaranteeGapCodes,
        witnesses = witnesses,
        appReachableEffects = emptySet(),
    )
}

/** Complete offline X-Ray report with vocal guarantee gaps and per-artifact capability labels. */
public data class XrayReport(
    public val subjectName: String,
    public val completeness: XrayCompleteness,
    public val imageContext: XrayImageContext? = null,
    public val artifacts: List<XrayArtifactReport> = emptyList(),
    public val unanalyzedArtifactCount: Int = 0,
    public val guaranteeGaps: List<XrayGuaranteeGap> = emptyList(),
    public val analyzerVersion: String? = null,
    public val catalogSha256: String? = null,
    public val appPackagePrefixes: List<String> = emptyList(),
) {
    /** Binary-compatible 6-argument constructor omitting analyzer version, catalog digest, and app prefixes. */
    public constructor(
        subjectName: String,
        completeness: XrayCompleteness,
        imageContext: XrayImageContext?,
        artifacts: List<XrayArtifactReport>,
        unanalyzedArtifactCount: Int,
        guaranteeGaps: List<XrayGuaranteeGap>,
    ) : this(
        subjectName = subjectName,
        completeness = completeness,
        imageContext = imageContext,
        artifacts = artifacts,
        unanalyzedArtifactCount = unanalyzedArtifactCount,
        guaranteeGaps = guaranteeGaps,
        analyzerVersion = null,
        catalogSha256 = null,
        appPackagePrefixes = emptyList(),
    )

    /** Binary-compatible 8-argument constructor omitting [appPackagePrefixes]. */
    public constructor(
        subjectName: String,
        completeness: XrayCompleteness,
        imageContext: XrayImageContext?,
        artifacts: List<XrayArtifactReport>,
        unanalyzedArtifactCount: Int,
        guaranteeGaps: List<XrayGuaranteeGap>,
        analyzerVersion: String?,
        catalogSha256: String?,
    ) : this(
        subjectName = subjectName,
        completeness = completeness,
        imageContext = imageContext,
        artifacts = artifacts,
        unanalyzedArtifactCount = unanalyzedArtifactCount,
        guaranteeGaps = guaranteeGaps,
        analyzerVersion = analyzerVersion,
        catalogSha256 = catalogSha256,
        appPackagePrefixes = emptyList(),
    )

    /** Renders this report in the requested [format]. */
    public fun render(format: XrayOutputFormat): String =
        when (format) {
            XrayOutputFormat.TEXT -> toText()
            XrayOutputFormat.MARKDOWN -> toMarkdown()
            XrayOutputFormat.JSON -> toJson()
            XrayOutputFormat.SARIF -> toSarif()
            XrayOutputFormat.HTML -> toHtml()
            XrayOutputFormat.CYCLONEDX -> toCycloneDxJson()
        }

    /** Renders a terminal-ready Capability Nutrition Label leading with guarantee gaps. */
    public fun toText(): String = XrayReportRenderer.renderText(this)

    /** Renders a GitHub-flavored Markdown report suitable for issues, PRs, and READMEs. */
    public fun toMarkdown(): String = XrayReportRenderer.renderMarkdown(this)

    /** Renders a deterministic reflection-free JSON payload. */
    public fun toJson(): String = XrayReportRenderer.renderJson(this)

    /** Renders a deterministic SARIF 2.1.0 report with provenance, limits, and witness-anchored findings. */
    public fun toSarif(): String = XrayReportRenderer.renderSarif(this)

    /** Renders a self-contained offline HTML X-Ray Card with strict CSP and safe text DOM rendering. */
    public fun toHtml(): String = XrayReportRenderer.renderHtml(this)

    /** Renders a deterministic timestamp-free CycloneDX 1.5 JSON SBOM enriched with SBoB capability properties. */
    public fun toCycloneDxJson(): String =
        dev.mazewall.sbob.core.internal.XrayCycloneDxExporter
            .renderCycloneDxJson(this)

    /** Derives fail-closed per-process enforcement readiness triage from this report's fields. */
    public fun enforcementReadiness(): XrayEnforcementReadiness = EnforcementReadinessAnalyzer.analyze(this)

    public companion object {
        /** Parses a strict lockfile JSON payload into an [XrayReport], failing closed on invalid input. */
        public fun fromJson(json: String): XrayReport = XrayReportJsonCodec.parse(json)

        /** Reads and parses a bounded lockfile JSON file into an [XrayReport], failing closed on invalid input. */
        public fun readJson(path: Path): XrayReport = XrayReportJsonCodec.readPath(path)
    }
}

/** Configuration options for [DependencyXrayScanner]. */
public data class DependencyXrayOptions(
    public val platform: String? = null,
    public val imageTag: String? = null,
    public val maxWitnessesPerCategory: Int = DEFAULT_MAX_WITNESSES,
    public val targetJdkHome: Path? = null,
    public val entryClass: String? = null,
    public val appPackagePrefixes: List<String> = emptyList(),
    public val extraSinksPaths: List<Path> = emptyList(),
    public val parallelism: Int = DEFAULT_PARALLELISM,
) {
    /** Binary-compatible 7-argument constructor omitting [parallelism]. */
    public constructor(
        platform: String?,
        imageTag: String?,
        maxWitnessesPerCategory: Int,
        targetJdkHome: Path?,
        entryClass: String?,
        appPackagePrefixes: List<String>,
        extraSinksPaths: List<Path>,
    ) : this(
        platform = platform,
        imageTag = imageTag,
        maxWitnessesPerCategory = maxWitnessesPerCategory,
        targetJdkHome = targetJdkHome,
        entryClass = entryClass,
        appPackagePrefixes = appPackagePrefixes,
        extraSinksPaths = extraSinksPaths,
        parallelism = DEFAULT_PARALLELISM,
    )

    /** Binary-compatible 4-argument constructor omitting app-reachability, extra sink catalog, and parallelism options. */
    public constructor(
        platform: String?,
        imageTag: String?,
        maxWitnessesPerCategory: Int,
        targetJdkHome: Path?,
    ) : this(
        platform = platform,
        imageTag = imageTag,
        maxWitnessesPerCategory = maxWitnessesPerCategory,
        targetJdkHome = targetJdkHome,
        entryClass = null,
        appPackagePrefixes = emptyList(),
        extraSinksPaths = emptyList(),
        parallelism = DEFAULT_PARALLELISM,
    )

    public companion object {
        /** Default maximum number of sample witnesses retained per effect/risk category per artifact. */
        public const val DEFAULT_MAX_WITNESSES: Int = 3

        /** Auto-bounded parallelism (`0` = up to `min(4, availableProcessors)` workers for multi-artifact scans). */
        public const val DEFAULT_PARALLELISM: Int = 0
    }
}
