package dev.mazewall.sbob.gradle.internal

import dev.mazewall.sbob.core.DependencyXrayOptions
import dev.mazewall.sbob.core.DependencyXrayScanner
import dev.mazewall.sbob.core.XrayCompleteness
import dev.mazewall.sbob.core.XrayDiffReport
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.core.XrayPolicy
import dev.mazewall.sbob.core.XrayReport
import dev.mazewall.sbob.core.XrayReportDiffer
import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import dev.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

// @ref: docs/architecture/proposal-sbob-dependency-xray.md
// @ref: docs/architecture/proposal-sbob-xray-diff.md

internal object XrayTaskSupport {
    const val MAX_GITHUB_SUMMARY_BYTES: Int = XrayGitHubSummaryRenderer.MAX_GITHUB_SUMMARY_BYTES
    private const val MAX_XRAY_JSON_BYTES: Long = 32L * 1024L * 1024L
    private const val MAX_JDK_RELEASE_BYTES: Long = 64L * 1024L

    enum class XrayInputMode {
        CLASSPATH,
        INPUT_JAR,
        SCAN_DIR,
        ROOTFS_DIR,
        IMAGE_ARCHIVE,
        OCI_LAYOUT_DIR,
        CANDIDATE_FILE,
        GAV,
    }

    data class ScanInputs(
        val classpathFiles: List<Path>,
        val subjectName: String,
        val inputJar: Path? = null,
        val scanDir: Path? = null,
        val rootfsDir: Path? = null,
        val imageArchive: Path? = null,
        val ociLayoutDir: Path? = null,
        val candidateFile: Path? = null,
        val gavCoordinate: String? = null,
        val gavConfig: XrayCompareSupport.GavConfig = XrayCompareSupport.GavConfig(),
    )

    data class ResolvedInput(
        val mode: XrayInputMode,
        val path: Path?,
    )

    data class XrayOptionsRequest(
        val platform: String? = null,
        val imageTag: String? = null,
        val maxWitnessesPerCategory: Int = DependencyXrayOptions.DEFAULT_MAX_WITNESSES,
        val targetJdkHome: Path? = null,
        val entryClass: String? = null,
        val appPackagePrefixes: List<String> = emptyList(),
        val extraSinksPaths: List<Path> = emptyList(),
    )

    data class ScanOutputs(
        val jsonReportFile: Path? = null,
        val markdownReportFile: Path? = null,
        val htmlReportFile: Path? = null,
        val sarifReportFile: Path? = null,
        val textReportFile: Path? = null,
    )

    data class DiffOutputs(
        val writeCandidateFile: Path? = null,
        val diffJsonFile: Path? = null,
        val diffMarkdownFile: Path? = null,
        val diffHtmlFile: Path? = null,
        val diffSarifFile: Path? = null,
        val diffTextFile: Path? = null,
        val githubSummaryFile: Path? = null,
    )

    data class DiffRequest(
        val baselinePath: Path,
        val inputs: ScanInputs,
        val options: DependencyXrayOptions,
        val outputs: DiffOutputs,
        val failOnEscalation: Boolean,
        val updateBaseline: Boolean,
        val allowPartial: Boolean,
        val policyFile: Path? = null,
    )

    data class DiffExecutionResult(
        val candidateReport: XrayReport,
        val diffReport: XrayDiffReport,
        val baselineBootstrapped: Boolean,
        val baselineUpdated: Boolean,
    )

    fun buildOptions(request: XrayOptionsRequest): DependencyXrayOptions {
        if (request.maxWitnessesPerCategory < 1) {
            failConfig(
                "Invalid maxWitnessesPerCategory '${request.maxWitnessesPerCategory}'; expected positive integer",
            )
        }
        return DependencyXrayOptions(
            platform = request.platform?.trim()?.ifEmpty { null },
            imageTag = request.imageTag?.trim()?.ifEmpty { null },
            maxWitnessesPerCategory = request.maxWitnessesPerCategory,
            targetJdkHome = request.targetJdkHome,
            entryClass =
                request.entryClass?.let { raw ->
                    raw.trim().ifEmpty {
                        failConfig("entryClass must not be blank")
                    }
                },
            appPackagePrefixes = request.appPackagePrefixes.toList(),
            extraSinksPaths = validateAndNormalizeExtraSinks(request.extraSinksPaths),
        )
    }

    fun fingerprintTargetJdkHome(jdkHome: Path): String {
        val attrs =
            try {
                Files.readAttributes(jdkHome, BasicFileAttributes::class.java)
            } catch (_: IOException) {
                return "missing"
            }
        if (!attrs.isDirectory) {
            return "not-dir"
        }
        val releaseFile = jdkHome.resolve("release")
        val releaseToken = readBoundedSha256OrNull(releaseFile, MAX_JDK_RELEASE_BYTES)?.let { "release:$it" } ?: "no-release"
        val hasModules = Files.isRegularFile(jdkHome.resolve("lib/modules"))
        val hasJmods = Files.isDirectory(jdkHome.resolve("jmods"))
        val hasRtJar =
            Files.isRegularFile(jdkHome.resolve("jre/lib/rt.jar")) ||
                Files.isRegularFile(jdkHome.resolve("lib/rt.jar"))
        return "$releaseToken|modules=$hasModules|jmods=$hasJmods|rt=$hasRtJar"
    }

    fun resolveInput(
        inputs: ScanInputs,
        allowCandidate: Boolean,
    ): ResolvedInput {
        val explicit = collectExplicitInputs(inputs, allowCandidate)
        if (explicit.size > 1) {
            val labels = explicit.joinToString(", ") { it.first.name }
            failConfig("Conflicting X-Ray inputs specified: $labels; configure at most one explicit input mode")
        }
        if (explicit.size == 1) {
            return ResolvedInput(explicit.first().first, explicit.first().second)
        }
        if (inputs.classpathFiles.isEmpty()) {
            failConfig(
                "No X-Ray input configured: specify classpath entries or one of inputJar, scanDir, rootfsDir, imageArchive, ociLayoutDir, gavCoordinate",
            )
        }
        return ResolvedInput(XrayInputMode.CLASSPATH, null)
    }

    fun executeScan(
        inputs: ScanInputs,
        options: DependencyXrayOptions,
        outputs: ScanOutputs,
        allowPartial: Boolean,
    ): XrayReport {
        val resolved = resolveInput(inputs, allowCandidate = false)
        val normalizedExtraSinks = validateAndNormalizeExtraSinks(options.extraSinksPaths)
        val scanOptions =
            if (normalizedExtraSinks != options.extraSinksPaths) {
                options.copy(extraSinksPaths = normalizedExtraSinks)
            } else {
                options
            }
        val seen = mutableMapOf<Path, String>()
        validateDistinctOutputPaths(
            listOf(
                "jsonReportFile" to outputs.jsonReportFile,
                "markdownReportFile" to outputs.markdownReportFile,
                "htmlReportFile" to outputs.htmlReportFile,
                "sarifReportFile" to outputs.sarifReportFile,
                "textReportFile" to outputs.textReportFile,
            ),
            seen,
        )
        normalizedExtraSinks.forEach { sinkPath ->
            validateNoInputOutputCollision(seen, "extraSinksFiles", sinkPath, allowBaseline = false)
        }
        val report = scanCandidate(resolved, inputs, scanOptions)
        writeScanOutputs(report, outputs)
        enforceNotPartial(
            subjectName = report.subjectName,
            completeness = report.completeness,
            unanalyzedCount = report.unanalyzedArtifactCount,
            gapCount = report.guaranteeGaps.size,
            allowPartial = allowPartial,
        )
        return report
    }

    fun executeDiff(request: DiffRequest): DiffExecutionResult {
        if (request.updateBaseline && request.failOnEscalation) {
            failConfig("Conflicting xrayDiffSbob options: updateBaseline cannot be combined with failOnEscalation")
        }
        val rawResolved = resolveInput(request.inputs, allowCandidate = true)
        val candidateNorm =
            if (rawResolved.mode == XrayInputMode.CANDIDATE_FILE) {
                validateReadableNoSymlink(checkNotNull(rawResolved.path), "X-Ray candidate file")
            } else {
                null
            }
        val resolved = if (candidateNorm != null) ResolvedInput(XrayInputMode.CANDIDATE_FILE, candidateNorm) else rawResolved
        val baselineNorm = validateReadableNoSymlink(request.baselinePath, "X-Ray baseline file")
        val policyNorm = request.policyFile?.let { validateReadableNoSymlink(it, "X-Ray policy file") }
        val normalizedExtraSinks = validateAndNormalizeExtraSinks(request.options.extraSinksPaths)
        val normalizedRequest =
            if (normalizedExtraSinks != request.options.extraSinksPaths) {
                request.copy(options = request.options.copy(extraSinksPaths = normalizedExtraSinks))
            } else {
                request
            }
        validateDiffOutputs(normalizedRequest, baselineNorm, candidateNorm, policyNorm)
        val policy = policyNorm?.let(XrayPolicy::readYaml)
        val baselineExists = Files.exists(baselineNorm, LinkOption.NOFOLLOW_LINKS)
        return if (normalizedRequest.updateBaseline && !baselineExists) {
            executeBootstrap(normalizedRequest, resolved, baselineNorm, policy)
        } else {
            executeCompare(normalizedRequest, resolved, baselineNorm, policy)
        }
    }

    fun aggregateReports(
        reportFiles: List<Path>,
        subjectName: String,
        maxWitnessesPerCategory: Int = DependencyXrayOptions.DEFAULT_MAX_WITNESSES,
    ): XrayReport = XrayAggregateSupport.aggregateReports(reportFiles, subjectName, maxWitnessesPerCategory)

    fun renderGitHubSummary(
        diff: XrayDiffReport,
        bootstrapped: Boolean = false,
        maxBytes: Int = MAX_GITHUB_SUMMARY_BYTES,
    ): String = XrayGitHubSummaryRenderer.render(diff, bootstrapped, maxBytes)

    private fun executeBootstrap(
        request: DiffRequest,
        resolved: ResolvedInput,
        baselineNorm: Path,
        policy: XrayPolicy?,
    ): DiffExecutionResult {
        val candidate = scanCandidate(resolved, request.inputs, request.options)
        val bootstrapDiff = XrayReportDiffer.diff(candidate, candidate, policy = policy)
        val partialRejected = candidate.completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !request.allowPartial
        writeDiffOutputs(candidate, bootstrapDiff, request.outputs, bootstrapped = !partialRejected)
        enforceNotPartial(
            subjectName = candidate.subjectName,
            completeness = candidate.completeness,
            unanalyzedCount = candidate.unanalyzedArtifactCount,
            gapCount = candidate.guaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE },
            allowPartial = request.allowPartial,
        )
        GradleTaskIoSupport.writeTextAtomicallyNoSymlink(baselineNorm, candidate.toJson())
        return DiffExecutionResult(
            candidateReport = candidate,
            diffReport = bootstrapDiff,
            baselineBootstrapped = true,
            baselineUpdated = true,
        )
    }

    private fun executeCompare(
        request: DiffRequest,
        resolved: ResolvedInput,
        baselineNorm: Path,
        policy: XrayPolicy?,
    ): DiffExecutionResult {
        val baseline = readXrayJsonNoSymlink(baselineNorm, "X-Ray baseline file")
        val candidate = scanCandidate(resolved, request.inputs, request.options)
        val diff = XrayReportDiffer.diff(baseline, candidate, policy = policy)
        writeDiffOutputs(candidate, diff, request.outputs, bootstrapped = false)
        enforceNotPartial(
            subjectName = diff.candidateSubject,
            completeness = diff.candidateCompleteness,
            unanalyzedCount = diff.candidateUnanalyzedCount,
            gapCount = diff.candidateGuaranteeGaps.count { it.severity == XrayGuaranteeGapSeverity.INCOMPLETE },
            allowPartial = request.allowPartial,
        )
        if (request.updateBaseline) {
            GradleTaskIoSupport.writeTextAtomicallyNoSymlink(baselineNorm, candidate.toJson())
        } else if (request.failOnEscalation && diff.hasEscalation) {
            val unanalyzedIncreased = diff.candidateUnanalyzedCount > diff.baselineUnanalyzedCount
            val postureEscalated = diff.imagePostureDiff?.hasEscalation == true
            val escalatingGlobalGaps = diff.addedGlobalGaps.count { it.severity != XrayGuaranteeGapSeverity.LIMITATION }
            throw SbobFailureException(
                ExitCode.ERR_UNBOUND_REFLECTION_OR_ESCAPE,
                "X-Ray capability escalation detected between '${diff.baselineSubject}' and '${diff.candidateSubject}' " +
                    "(escalatedArtifacts=${diff.escalatedArtifactCount}, completenessRegressed=${diff.completenessRegressed}, " +
                    "unanalyzedIncreased=$unanalyzedIncreased, postureEscalated=$postureEscalated, " +
                    "escalatingGlobalGaps=$escalatingGlobalGaps)",
            )
        }
        return DiffExecutionResult(
            candidateReport = candidate,
            diffReport = diff,
            baselineBootstrapped = false,
            baselineUpdated = request.updateBaseline,
        )
    }

    private fun collectExplicitInputs(
        inputs: ScanInputs,
        allowCandidate: Boolean,
    ): List<Pair<XrayInputMode, Path?>> =
        buildList {
            inputs.inputJar?.let { add(XrayInputMode.INPUT_JAR to it) }
            inputs.scanDir?.let { add(XrayInputMode.SCAN_DIR to it) }
            inputs.rootfsDir?.let { add(XrayInputMode.ROOTFS_DIR to it) }
            inputs.imageArchive?.let { add(XrayInputMode.IMAGE_ARCHIVE to it) }
            inputs.ociLayoutDir?.let { add(XrayInputMode.OCI_LAYOUT_DIR to it) }
            if (allowCandidate) {
                inputs.candidateFile?.let { add(XrayInputMode.CANDIDATE_FILE to it) }
            } else {
                inputs.gavCoordinate?.let { add(XrayInputMode.GAV to null) }
            }
        }

    private fun scanCandidate(
        resolved: ResolvedInput,
        inputs: ScanInputs,
        options: DependencyXrayOptions,
    ): XrayReport =
        when (resolved.mode) {
            XrayInputMode.CLASSPATH -> DependencyXrayScanner.scanFiles(inputs.classpathFiles, inputs.subjectName, options)
            XrayInputMode.INPUT_JAR -> DependencyXrayScanner.scanJar(checkNotNull(resolved.path), options)
            XrayInputMode.SCAN_DIR -> DependencyXrayScanner.scanDirectory(checkNotNull(resolved.path), options)
            XrayInputMode.ROOTFS_DIR -> DependencyXrayScanner.scanRootfsDir(checkNotNull(resolved.path), options)
            XrayInputMode.IMAGE_ARCHIVE, XrayInputMode.OCI_LAYOUT_DIR ->
                DependencyXrayScanner.scanImage(checkNotNull(resolved.path), options)
            XrayInputMode.CANDIDATE_FILE -> readXrayJsonNoSymlink(checkNotNull(resolved.path), "X-Ray candidate file")
            XrayInputMode.GAV -> XrayCompareSupport.resolveGav(checkNotNull(inputs.gavCoordinate), inputs.gavConfig, options)
        }

    fun readXrayJsonNoSymlink(
        path: Path,
        label: String,
        maxBytes: Long = MAX_XRAY_JSON_BYTES,
    ): XrayReport {
        require(maxBytes < Int.MAX_VALUE) { "maxBytes must be less than ${Int.MAX_VALUE}: $maxBytes" }
        val attrs =
            try {
                Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            } catch (ex: IOException) {
                failInvalidInput("Missing $label: $path", ex)
            }
        if (!attrs.isRegularFile) {
            failInvalidInput("Missing or non-regular $label: $path")
        }
        if (attrs.size() > maxBytes) {
            failInvalidInput("$label '$path' (${attrs.size()} bytes) exceeds limit ($maxBytes bytes)")
        }
        val bytes =
            try {
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
                    input.readNBytes((maxBytes + 1L).toInt())
                }
            } catch (ex: IOException) {
                failInvalidInput("Failed to read $label '$path': ${ex.message.orEmpty()}", ex)
            }
        if (bytes.size.toLong() > maxBytes) {
            failInvalidInput("$label '$path' exceeds limit ($maxBytes bytes)")
        }
        val text =
            try {
                StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString()
            } catch (ex: CharacterCodingException) {
                throw SbobFailureException(
                    ExitCode.ERR_INVALID_INPUT,
                    "Failed to decode $label '$path' as UTF-8: ${ex.message.orEmpty()}",
                    cause = ex,
                )
            }
        return XrayReport.fromJson(text)
    }

    private fun readBoundedSha256OrNull(
        path: Path,
        maxBytes: Long,
    ): String? =
        try {
            val attrs = Files.readAttributes(path, BasicFileAttributes::class.java)
            if (!attrs.isRegularFile || attrs.size() > maxBytes) {
                null
            } else {
                val bytes =
                    Files.newInputStream(path).use { input ->
                        input.readNBytes((maxBytes + 1L).toInt())
                    }
                if (bytes.size.toLong() > maxBytes) null else Sha256.hex(bytes)
            }
        } catch (_: IOException) {
            null
        }

    private fun failInvalidInput(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message, cause = cause)

    private fun writeScanOutputs(
        report: XrayReport,
        outputs: ScanOutputs,
    ) {
        outputs.jsonReportFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, report.toJson()) }
        outputs.markdownReportFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, report.toMarkdown()) }
        outputs.htmlReportFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, report.toHtml()) }
        outputs.sarifReportFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, report.toSarif()) }
        outputs.textReportFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, report.toText()) }
    }

    private fun writeDiffOutputs(
        candidate: XrayReport,
        diff: XrayDiffReport,
        outputs: DiffOutputs,
        bootstrapped: Boolean,
    ) {
        outputs.writeCandidateFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, candidate.toJson()) }
        outputs.diffJsonFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, diff.toJson()) }
        outputs.diffMarkdownFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, diff.toMarkdown()) }
        outputs.diffHtmlFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, diff.toHtml()) }
        outputs.diffSarifFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, diff.toSarif()) }
        outputs.diffTextFile?.let { GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, diff.toText()) }
        outputs.githubSummaryFile?.let {
            GradleTaskIoSupport.writeTextAtomicallyNoSymlink(it, renderGitHubSummary(diff, bootstrapped))
        }
    }

    private fun validateDiffOutputs(
        request: DiffRequest,
        baselineNorm: Path,
        candidateNorm: Path?,
        policyNorm: Path?,
    ) {
        val outputPairs =
            listOf(
                "writeCandidateFile" to request.outputs.writeCandidateFile,
                "diffJsonFile" to request.outputs.diffJsonFile,
                "diffMarkdownFile" to request.outputs.diffMarkdownFile,
                "diffHtmlFile" to request.outputs.diffHtmlFile,
                "diffSarifFile" to request.outputs.diffSarifFile,
                "diffTextFile" to request.outputs.diffTextFile,
                "githubSummaryFile" to request.outputs.githubSummaryFile,
            )
        val seen = mutableMapOf<Path, String>()
        validateDistinctOutputPaths(outputPairs + ("baselineFile" to baselineNorm), seen)
        validateNoInputOutputCollision(seen, "candidateFile", candidateNorm, allowBaseline = true)
        validateNoInputOutputCollision(seen, "policyFile", policyNorm, allowBaseline = false)
        request.options.extraSinksPaths.forEach { sinkPath ->
            validateNoInputOutputCollision(seen, "extraSinksFiles", sinkPath, allowBaseline = false)
        }
    }

    internal fun validateNoInputOutputCollision(
        seen: Map<Path, String>,
        inputLabel: String,
        inputPath: Path?,
        allowBaseline: Boolean,
    ) {
        if (inputPath == null) return
        val conflicting = seen[inputPath]
        if (conflicting != null && !(allowBaseline && conflicting == "baselineFile")) {
            failConfig("Conflicting X-Ray paths: '$inputLabel' and '$conflicting' both resolve to '$inputPath'")
        }
    }

    internal fun validateAndNormalizeExtraSinks(paths: List<Path>): List<Path> =
        paths
            .map { path -> validateReadableNoSymlink(path, "X-Ray extra sinks file") }
            .distinct()
            .sorted()

    internal fun validateDistinctOutputPaths(
        namedPaths: List<Pair<String, Path?>>,
        seen: MutableMap<Path, String> = mutableMapOf(),
    ) {
        for ((name, path) in namedPaths) {
            if (path == null) continue
            val norm = GradleTaskIoSupport.validateOutputTarget(path)
            val prev = seen.putIfAbsent(norm, name)
            if (prev != null) {
                failConfig("Duplicate X-Ray output path '$norm' configured for both '$prev' and '$name'")
            }
        }
    }

    internal fun enforceNotPartial(
        subjectName: String,
        completeness: XrayCompleteness,
        unanalyzedCount: Int,
        gapCount: Int,
        allowPartial: Boolean,
    ) {
        if (completeness == XrayCompleteness.PARTIAL_UNVERIFIED && !allowPartial) {
            val safeSubject = XrayGitHubSummaryRenderer.sanitizeInline(subjectName)
            throw SbobFailureException(
                ExitCode.ERR_SBOB_INTEGRITY_VERIFICATION_FAILED,
                "X-Ray scan for '$safeSubject' is PARTIAL_UNVERIFIED " +
                    "($unanalyzedCount unanalyzed artifact(s), $gapCount gap(s)); set allowPartial=true to accept incomplete results",
            )
        }
    }

    internal fun validateReadableNoSymlink(
        path: Path,
        label: String,
    ): Path {
        val abs = path.toAbsolutePath()
        val norm = abs.normalize()
        if (Files.isSymbolicLink(path) || Files.isSymbolicLink(norm)) {
            failConfig("Refusing to use symlinked $label: $path")
        }
        validateNoSymlinkBeforeDotDot(abs, path, label)
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) || Files.isDirectory(norm, LinkOption.NOFOLLOW_LINKS)) {
            failConfig("Expected regular file for $label, got directory: $path")
        }
        val parent = norm.parent
        if (parent != null && Files.isSymbolicLink(parent)) {
            failConfig("Refusing to access $label inside symlinked directory: $parent")
        }
        return norm
    }

    private fun validateNoSymlinkBeforeDotDot(
        abs: Path,
        raw: Path,
        label: String,
    ) {
        val root = abs.root
        val stack = ArrayDeque<Path>()
        for (part in abs) {
            val segment = part.toString()
            when (segment) {
                "." -> Unit
                ".." -> {
                    val popped = stack.removeLastOrNull()
                    if (popped != null && Files.isSymbolicLink(popped)) {
                        failConfig("Refusing to traverse symlinked ancestor before '..' for $label: $raw")
                    }
                }
                else -> stack.addLast((stack.lastOrNull() ?: root)?.resolve(part) ?: part)
            }
        }
    }

    private fun failConfig(message: String): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
}
