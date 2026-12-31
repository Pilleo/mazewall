@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.compiler.LiveCorridorExportOptions
import dev.mazewall.profiler.compiler.LiveCorridorExportResult
import dev.mazewall.profiler.compiler.LiveCorridorPlanExporter
import dev.mazewall.profiler.compiler.LiveCorridorVerifyResult
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.internal.corridor.CorridorCliFiles
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat

internal data class CorridorPlanCliRequest(
    val profilePath: Path,
    val entrySpec: String?,
    val pinJars: List<PinnedJarSpec>,
    val readRoot: Path?,
    val outputPath: Path,
    val artifactsPath: Path? = null,
    val includeCanonicalPath: Boolean = true,
    val writeRoot: Path? = null,
    val allowDegradedStackSlots: Boolean = false,
)

internal data class CorridorPlanVerifyCliRequest(
    val planPath: Path,
    val expectedSha256: String?,
    val pinJars: List<PinnedJarSpec>,
    val artifactsPath: Path? = null,
    val expectedSha256File: Path? = null,
    val reviewFile: Path? = null,
    val verifyReview: Boolean = false,
    val includeCanonicalPath: Boolean = true,
)

internal sealed interface ReviewReceiptVerification {
    data class Valid(
        val reviewSha256: String,
    ) : ReviewReceiptVerification

    data class Invalid(
        val reason: String,
    ) : ReviewReceiptVerification
}

/**
 * Exports and offline-verifies operator-reviewable [LiveCorridorPlan] JSON artifacts
 * and their `.sha256` / `.review.txt` sidecars.
 */
@MazewallExperimental
public object CorridorPlanCommand {
    private const val MAX_PROFILE_FILE_BYTES = 64 * 1024 * 1024
    private const val MAX_SHA256_FILE_BYTES = 4096
    private const val MAX_REVIEW_FILE_BYTES = 1_048_576
    private const val SHA256_HEX_LENGTH = 64
    private const val REVIEW_SHA256_PREFIX = "review_sha256="
    private const val EXIT_INVALID = 2
    private val TORN_OR_UNAVAILABLE_REGEX = Regex("""torn_or_unavailable[:=](\d+)""")

    public fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        if ("--verify" in args) {
            return executeVerify(parseVerifyArgs(args), stdout, stderr)
        }
        val request = parseArgs(args)
        val profileBytes = CorridorCliFiles.readBoundedRegularFile(request.profilePath, MAX_PROFILE_FILE_BYTES, "Profile document")
        val entry: LiveCorridorFrame
        val pinJars: List<PinnedJarSpec>
        val readRoot: Path?
        val writeRoot: Path?
        if (request.artifactsPath != null) {
            val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
            manifest.verifyFilesOnDisk()
            entry = manifest.entry
            pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, request.includeCanonicalPath) }
            readRoot = manifest.readRoot
            writeRoot = manifest.writeRoot
        } else {
            entry = LiveCorridorPlanExporter.parseCorridorEntry(requireNotNull(request.entrySpec))
            pinJars = request.pinJars
            readRoot = request.readRoot
            writeRoot = request.writeRoot
        }
        val profileJson = CorridorCliFiles.decodeStrictUtf8(profileBytes, "Profile document")
        val document = ProfileDocument.fromJson(profileJson)
        val stackSlotDiagnostics = formatStackSlotDiagnostics(document)
        val degradedReasons = findDegradedStackSlotReasons(document.coverage.warnings)
        if (degradedReasons.isNotEmpty() && !request.allowDegradedStackSlots) {
            stderr.println(
                "REFUSING LiveCorridorPlan export: degraded stack-slot capture detected " +
                    "(${degradedReasons.joinToString("; ")}); pass --allow-degraded-stack-slots to override",
            )
            if (stackSlotDiagnostics != null) {
                stderr.println(stackSlotDiagnostics)
            }
            return EXIT_INVALID
        }
        val options =
            LiveCorridorExportOptions(
                entry = entry,
                pinnedJars = pinJars,
                readRoot = readRoot,
                writeRoot = writeRoot,
            )
        return when (val result = LiveCorridorPlanExporter.export(document, options)) {
            is LiveCorridorExportResult.Success -> {
                precheckPlanOutputs(request.outputPath, writeSha256Sidecar = request.artifactsPath != null)
                val planBytes = result.planJson.toByteArray(StandardCharsets.UTF_8)
                val reviewBody =
                    buildString {
                        append(result.review.formatReviewReport(result.planSha256))
                        if (stackSlotDiagnostics != null) {
                            append(stackSlotDiagnostics).append('\n')
                        }
                    }
                val reviewSha256 = computeReviewSha256(planBytes, reviewBody.toByteArray(StandardCharsets.UTF_8))
                val receiptText = "$reviewBody$REVIEW_SHA256_PREFIX$reviewSha256\n"
                // Write exact canonical JSON bytes without trailing newline so sha256sum matches LiveCorridorPlan.sha256().
                CorridorCliFiles.writeNewFileAtomic(
                    output = request.outputPath,
                    content = result.planJson,
                    tempPrefix = ".live-corridors-",
                    tempSuffix = ".json",
                    description = "corridor-plan output",
                )
                if (request.artifactsPath != null) {
                    CorridorCliFiles.writeNewFileAtomic(
                        output = defaultSha256Sidecar(request.outputPath),
                        content = "${result.planSha256}  ${request.outputPath.fileName}\n",
                        tempPrefix = ".live-corridors-",
                        tempSuffix = ".sha256",
                        description = "corridor-plan sha256 sidecar",
                    )
                }
                CorridorCliFiles.writeNewFileAtomic(
                    output = defaultReviewSidecar(request.outputPath),
                    content = receiptText,
                    tempPrefix = ".live-corridors-review-",
                    tempSuffix = ".txt",
                    description = "corridor-plan review receipt",
                )
                stdout.print(receiptText)
                0
            }
            is LiveCorridorExportResult.NoEligibleCorridors -> {
                stderr.print(result.review.formatReviewReport(planSha256 = null))
                if (stackSlotDiagnostics != null) {
                    stderr.println(stackSlotDiagnostics)
                }
                EXIT_INVALID
            }
        }
    }

    internal fun defaultSha256Sidecar(planPath: Path): Path = planPath.resolveSibling("${planPath.fileName}.sha256")

    internal fun defaultReviewSidecar(planPath: Path): Path = planPath.resolveSibling("${planPath.fileName}.review.txt")

    internal fun computeReviewSha256(
        planBytes: ByteArray,
        reviewBodyBytes: ByteArray,
    ): String = computeReviewSha256Slice(planBytes, reviewBodyBytes, reviewBodyBytes.size)

    private fun computeReviewSha256Slice(
        planBytes: ByteArray,
        rawBytes: ByteArray,
        bodyLength: Int,
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(planBytes)
        digest.update('\n'.code.toByte())
        digest.update(rawBytes, 0, bodyLength)
        return HexFormat.of().formatHex(digest.digest())
    }

    internal fun verifyReviewReceipt(
        planBytes: ByteArray,
        reviewPath: Path,
    ): ReviewReceiptVerification {
        val error =
            when {
                !reviewPath.isAbsolute || !Files.isRegularFile(reviewPath, LinkOption.NOFOLLOW_LINKS) ->
                    "Review receipt missing or not a regular file: $reviewPath"
                else -> null
            }
        if (error != null) return ReviewReceiptVerification.Invalid(error)

        val rawBytes = Files.newInputStream(reviewPath, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(MAX_REVIEW_FILE_BYTES + 1) }
        if (rawBytes.size > MAX_REVIEW_FILE_BYTES) {
            return ReviewReceiptVerification.Invalid("Review receipt exceeds $MAX_REVIEW_FILE_BYTES bytes: $reviewPath")
        }
        return verifyReviewReceiptBytes(planBytes, rawBytes, reviewPath)
    }

    internal fun verifyReviewReceiptBytes(
        planBytes: ByteArray,
        rawBytes: ByteArray,
        reviewPath: Path,
    ): ReviewReceiptVerification {
        val end = if (rawBytes.isNotEmpty() && rawBytes.last() == '\n'.code.toByte()) rawBytes.size - 1 else rawBytes.size
        var lastNewline = -1
        for (i in end - 1 downTo 0) {
            if (rawBytes[i] == '\n'.code.toByte()) {
                lastNewline = i
                break
            }
        }
        if (lastNewline < 0) {
            return ReviewReceiptVerification.Invalid("Review receipt missing body or final $REVIEW_SHA256_PREFIX line: $reviewPath")
        }
        val bodyEnd = lastNewline + 1
        val lastLine =
            try {
                // Validate full receipt is strict UTF-8 while hashing exact raw body bytes (never re-encoded String).
                val _ = CorridorCliFiles.decodeStrictUtf8(rawBytes, 0, bodyEnd, "Review receipt body")
                CorridorCliFiles.decodeStrictUtf8(rawBytes, bodyEnd, end - bodyEnd, "Review receipt trailer")
            } catch (invalid: IllegalArgumentException) {
                return ReviewReceiptVerification.Invalid("${invalid.message ?: "Invalid UTF-8"}: $reviewPath")
            }
        val recordedSha = lastLine.removePrefix(REVIEW_SHA256_PREFIX)
        return when {
            !lastLine.startsWith(REVIEW_SHA256_PREFIX) ->
                ReviewReceiptVerification.Invalid("Review receipt must end with '$REVIEW_SHA256_PREFIX<64-hex>': $reviewPath")
            !isLowercaseSha256(recordedSha) ->
                ReviewReceiptVerification.Invalid("Review receipt digest must be 64 lowercase hex characters: $reviewPath")
            else -> {
                val computedSha = computeReviewSha256Slice(planBytes, rawBytes, bodyEnd)
                if (recordedSha == computedSha) {
                    ReviewReceiptVerification.Valid(computedSha)
                } else {
                    ReviewReceiptVerification.Invalid(
                        "Review receipt SHA-256 mismatch: recorded=$recordedSha computed=$computedSha",
                    )
                }
            }
        }
    }

    private fun precheckPlanOutputs(
        planOutput: Path,
        writeSha256Sidecar: Boolean,
    ) {
        val _ = CorridorCliFiles.requireAbsentOutput(planOutput, "corridor-plan output")
        if (writeSha256Sidecar) {
            val _ = CorridorCliFiles.requireAbsentOutput(defaultSha256Sidecar(planOutput), "corridor-plan sha256 sidecar")
        }
        val _ = CorridorCliFiles.requireAbsentOutput(defaultReviewSidecar(planOutput), "corridor-plan review receipt")
    }

    private fun formatStackSlotDiagnostics(document: ProfileDocument): String? {
        val lines =
            buildList {
                document.coverage.warnings
                    .firstOrNull { it.startsWith("stack_origin_counts=") }
                    ?.let { add("stack_slot_diagnostics: ${it.removePrefix("stack_origin_counts=")}") }
                document.coverage.warnings
                    .firstOrNull { it.startsWith("stack_slot_saturation=") }
                    ?.let { add("stack_slot_saturation: ${it.removePrefix("stack_slot_saturation=")}") }
            }
        return lines.takeIf { it.isNotEmpty() }?.joinToString("\n")
    }

    internal fun findDegradedStackSlotReasons(warnings: List<String>): List<String> =
        buildList {
            warnings.firstOrNull { it.startsWith("stack_slot_saturation=") }?.let { add(it) }
            val tornCount =
                warnings
                    .firstNotNullOfOrNull { warning -> TORN_OR_UNAVAILABLE_REGEX.find(warning) }
                    ?.groupValues
                    ?.get(1)
                    ?.toLongOrNull() ?: 0L
            if (tornCount > 0L) {
                add("torn_or_unavailable=$tornCount")
            }
            warnings.firstOrNull { it.contains("bootstrap file was never published") }?.let { add(it) }
        }

    private fun executeVerify(
        request: CorridorPlanVerifyCliRequest,
        stdout: PrintStream,
        stderr: PrintStream,
    ): Int {
        val planBytes = CorridorCliFiles.readBoundedRegularFile(request.planPath, LiveCorridorPlan.MAX_JSON_BYTES, "Corridor plan")
        val pinJars: List<PinnedJarSpec>
        val expectedSha: String
        if (request.artifactsPath != null) {
            val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
            manifest.verifyFilesOnDisk()
            pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = request.includeCanonicalPath) }
            expectedSha =
                when {
                    request.expectedSha256 != null -> request.expectedSha256
                    request.expectedSha256File != null -> readExpectedSha256File(request.expectedSha256File)
                    else -> readExpectedSha256File(defaultSha256Sidecar(request.planPath))
                }
        } else {
            pinJars = request.pinJars
            expectedSha =
                when {
                    request.expectedSha256 != null -> request.expectedSha256
                    request.expectedSha256File != null -> readExpectedSha256File(request.expectedSha256File)
                    else -> throw IllegalArgumentException("corridor-plan --verify requires --sha256 or --sha256-file")
                }
        }
        val planJson = CorridorCliFiles.decodeStrictUtf8(planBytes, "Corridor plan")
        return when (val result = LiveCorridorPlanExporter.verify(planJson, expectedSha, pinJars)) {
            is LiveCorridorVerifyResult.Valid ->
                if (!request.includeCanonicalPath && result.plan.pinnedArtifacts.any { it.canonicalPath != null }) {
                    stderr.println("INVALID LiveCorridorPlan: canonicalPath present despite --no-canonical-path")
                    EXIT_INVALID
                } else {
                    verifyOptionalReviewAndReport(request, planBytes, result, stdout, stderr)
                }
            is LiveCorridorVerifyResult.Invalid -> {
                stderr.println("INVALID LiveCorridorPlan: ${result.reason}")
                EXIT_INVALID
            }
        }
    }

    private fun verifyOptionalReviewAndReport(
        request: CorridorPlanVerifyCliRequest,
        planBytes: ByteArray,
        result: LiveCorridorVerifyResult.Valid,
        stdout: PrintStream,
        stderr: PrintStream,
    ): Int {
        val reviewPath = request.reviewFile ?: defaultReviewSidecar(request.planPath)
        val shouldCheckReview =
            request.reviewFile != null || request.verifyReview || Files.exists(reviewPath, LinkOption.NOFOLLOW_LINKS)
        if (!shouldCheckReview) {
            stdout.println("VALID LiveCorridorPlan sha256=${result.documentSha256} corridors=${result.plan.corridors.size}")
            return 0
        }
        return when (val receipt = verifyReviewReceipt(planBytes, reviewPath)) {
            is ReviewReceiptVerification.Valid -> {
                stdout.println(
                    "VALID LiveCorridorPlan sha256=${result.documentSha256} " +
                        "review_sha256=${receipt.reviewSha256} corridors=${result.plan.corridors.size}",
                )
                0
            }
            is ReviewReceiptVerification.Invalid -> {
                stderr.println("INVALID LiveCorridorPlan review receipt: ${receipt.reason}")
                EXIT_INVALID
            }
        }
    }

    internal fun parseVerifyArgs(args: List<String>): CorridorPlanVerifyCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val rawPins = ArrayList<String>()
        var verifyReview = false
        var includeCanonicalPath = true
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--verify-review" -> {
                    require(!verifyReview) { "duplicate corridor-plan option: --verify-review" }
                    verifyReview = true
                    index++
                }
                "--no-canonical-path" -> {
                    require(includeCanonicalPath) { "duplicate corridor-plan option: --no-canonical-path" }
                    includeCanonicalPath = false
                    index++
                }
                "--pin-jar" -> {
                    require(index + 1 < args.size) { "missing value for --pin-jar" }
                    rawPins.add(args[index + 1])
                    index += 2
                }
                "--verify", "--sha256", "--sha256-file", "--artifacts", "--review-file" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-plan option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-plan --verify option: $flag")
            }
        }
        val planPath = requireNotNull(singleValues["--verify"]) { "corridor-plan --verify requires a plan path" }
        val artifactsPath = singleValues["--artifacts"]?.let(Path::of)
        val expectedSha = singleValues["--sha256"]
        val expectedShaFile = singleValues["--sha256-file"]?.let(Path::of)
        val reviewFile = singleValues["--review-file"]?.let(Path::of)
        require(expectedSha == null || expectedShaFile == null) {
            "corridor-plan --verify cannot combine --sha256 and --sha256-file"
        }
        reviewFile?.let { require(it.isAbsolute) { "corridor-plan --review-file path must be absolute: $it" } }
        expectedShaFile?.let { require(it.isAbsolute) { "corridor-plan --sha256-file path must be absolute: $it" } }
        if (artifactsPath != null) {
            require(rawPins.isEmpty()) { "corridor-plan --verify cannot combine --artifacts with --pin-jar" }
            require(artifactsPath.isAbsolute) { "corridor-plan --artifacts path must be absolute: $artifactsPath" }
            return CorridorPlanVerifyCliRequest(
                planPath = Path.of(planPath),
                expectedSha256 = expectedSha,
                pinJars = emptyList(),
                artifactsPath = artifactsPath,
                expectedSha256File = expectedShaFile,
                reviewFile = reviewFile,
                verifyReview = verifyReview,
                includeCanonicalPath = includeCanonicalPath,
            )
        }
        require(expectedSha != null || expectedShaFile != null) {
            "corridor-plan --verify requires --sha256 or --sha256-file"
        }
        require(rawPins.isNotEmpty()) { "corridor-plan --verify requires at least one --pin-jar" }
        return CorridorPlanVerifyCliRequest(
            planPath = Path.of(planPath),
            expectedSha256 = expectedSha,
            pinJars = rawPins.map { parsePinJar(it, includeCanonicalPath = includeCanonicalPath) },
            expectedSha256File = expectedShaFile,
            reviewFile = reviewFile,
            verifyReview = verifyReview,
            includeCanonicalPath = includeCanonicalPath,
        )
    }

    internal fun parseArgs(args: List<String>): CorridorPlanCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val rawPins = ArrayList<String>()
        var includeCanonicalPath = true
        var allowDegradedStackSlots = false
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--no-canonical-path" -> {
                    require(includeCanonicalPath) { "duplicate corridor-plan option: --no-canonical-path" }
                    includeCanonicalPath = false
                    index++
                }
                "--allow-degraded-stack-slots" -> {
                    require(!allowDegradedStackSlots) { "duplicate corridor-plan option: --allow-degraded-stack-slots" }
                    allowDegradedStackSlots = true
                    index++
                }
                "--pin-jar" -> {
                    require(index + 1 < args.size) { "missing value for --pin-jar" }
                    rawPins.add(args[index + 1])
                    index += 2
                }
                "--profile", "--entry", "--read-root", "--write-root", "--out", "--artifacts" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-plan option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-plan option: $flag")
            }
        }
        val profile = requireNotNull(singleValues["--profile"]) { "corridor-plan requires --profile" }
        val output = requireNotNull(singleValues["--out"]) { "corridor-plan requires --out" }
        val artifactsPath = singleValues["--artifacts"]?.let(Path::of)
        if (artifactsPath != null) {
            require("--entry" !in singleValues && rawPins.isEmpty() && "--read-root" !in singleValues && "--write-root" !in singleValues) {
                "corridor-plan cannot combine --artifacts with --entry, --pin-jar, --read-root, or --write-root"
            }
            require(artifactsPath.isAbsolute) { "corridor-plan --artifacts path must be absolute: $artifactsPath" }
            return CorridorPlanCliRequest(
                profilePath = Path.of(profile),
                entrySpec = null,
                pinJars = emptyList(),
                readRoot = null,
                outputPath = Path.of(output),
                artifactsPath = artifactsPath,
                includeCanonicalPath = includeCanonicalPath,
                writeRoot = null,
                allowDegradedStackSlots = allowDegradedStackSlots,
            )
        }
        val writeRoot =
            singleValues["--write-root"]?.let { raw ->
                val path = Path.of(raw)
                require(path.isAbsolute) { "corridor-plan --write-root must be absolute: $path" }
                path
            }
        val entry = requireNotNull(singleValues["--entry"]) { "corridor-plan requires --entry" }
        require(rawPins.isNotEmpty()) { "corridor-plan requires at least one --pin-jar" }
        val pinJars = rawPins.map { parsePinJar(it, includeCanonicalPath) }
        val readRoot = singleValues["--read-root"]?.let(Path::of)
        return CorridorPlanCliRequest(
            profilePath = Path.of(profile),
            entrySpec = entry,
            pinJars = pinJars,
            readRoot = readRoot,
            outputPath = Path.of(output),
            includeCanonicalPath = includeCanonicalPath,
            writeRoot = writeRoot,
            allowDegradedStackSlots = allowDegradedStackSlots,
        )
    }

    private fun parsePinJar(
        raw: String,
        includeCanonicalPath: Boolean,
    ): PinnedJarSpec {
        val eq = raw.indexOf('=')
        val label: String
        val jarPath: Path
        if (eq >= 0) {
            label = raw.substring(0, eq)
            jarPath = Path.of(raw.substring(eq + 1))
        } else {
            jarPath = Path.of(raw)
            label = jarPath.fileName?.toString().orEmpty()
        }
        require(label.isNotBlank()) { "corridor-plan --pin-jar label must not be blank: $raw" }
        require(jarPath.isAbsolute) { "corridor-plan --pin-jar path must be absolute: $jarPath" }
        return PinnedJarSpec(label = label, jarPath = jarPath, includeCanonicalPath = includeCanonicalPath)
    }

    internal fun readExpectedSha256File(path: Path): String {
        val bytes = CorridorCliFiles.readBoundedRegularFile(path, MAX_SHA256_FILE_BYTES, "Expected SHA-256 file")
        val raw =
            CorridorCliFiles
                .decodeStrictUtf8(bytes, "Expected SHA-256 file")
                .removeSuffix("\n")
                .removeSuffix("\r")
        require(raw.isNotEmpty() && '\n' !in raw && '\r' !in raw && '\u0000' !in raw) {
            "Expected SHA-256 file must contain a single non-empty line: $path"
        }
        val digest =
            if (raw.length == SHA256_HEX_LENGTH) {
                raw
            } else {
                require(raw.length > SHA256_HEX_LENGTH + 2 && raw[SHA256_HEX_LENGTH] == ' ' && raw[SHA256_HEX_LENGTH + 1] == ' ') {
                    "Expected SHA-256 file must be 64-hex or '<64-hex>  <filename>': $path"
                }
                raw.substring(0, SHA256_HEX_LENGTH)
            }
        require(isLowercaseSha256(digest)) {
            "Expected SHA-256 digest must be 64 lowercase hex characters: $path"
        }
        return digest
    }

    private fun isLowercaseSha256(value: String): Boolean = value.length == SHA256_HEX_LENGTH && value.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }
}
