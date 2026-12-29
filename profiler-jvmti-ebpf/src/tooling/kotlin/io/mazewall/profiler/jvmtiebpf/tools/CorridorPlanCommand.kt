@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.enforcer.api.execution.LiveCorridorFrame
import io.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.compiler.LiveCorridorExportOptions
import io.mazewall.profiler.compiler.LiveCorridorExportResult
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.LiveCorridorVerifyResult
import io.mazewall.profiler.compiler.PinnedJarSpec
import java.io.PrintStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

internal data class CorridorPlanCliRequest(
    val profilePath: Path,
    val entrySpec: String?,
    val pinJars: List<PinnedJarSpec>,
    val readRoot: Path?,
    val outputPath: Path,
    val artifactsPath: Path? = null,
    val includeCanonicalPath: Boolean = true,
)

internal data class CorridorPlanVerifyCliRequest(
    val planPath: Path,
    val expectedSha256: String?,
    val pinJars: List<PinnedJarSpec>,
    val artifactsPath: Path? = null,
    val expectedSha256File: Path? = null,
)

internal object CorridorPlanCommand {
    private const val MAX_SHA256_FILE_BYTES = 4096
    private const val SHA256_HEX_LENGTH = 64

    fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        if ("--verify" in args) {
            return executeVerify(parseVerifyArgs(args), stdout, stderr)
        }
        val request = parseArgs(args)
        require(request.profilePath.isAbsolute && Files.isRegularFile(request.profilePath)) {
            "Profile document must be an existing absolute file: ${request.profilePath}"
        }
        val entry: LiveCorridorFrame
        val pinJars: List<PinnedJarSpec>
        val readRoot: Path?
        if (request.artifactsPath != null) {
            val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
            manifest.verifyFilesOnDisk()
            entry = manifest.entry
            pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, request.includeCanonicalPath) }
            readRoot = manifest.readRoot
        } else {
            entry = LiveCorridorPlanExporter.parseCorridorEntry(requireNotNull(request.entrySpec))
            pinJars = request.pinJars
            readRoot = request.readRoot
        }
        val document = ProfileDocument.fromJson(Files.readString(request.profilePath))
        val options =
            LiveCorridorExportOptions(
                entry = entry,
                pinnedJars = pinJars,
                readRoot = readRoot,
            )
        val stackSlotDiagnostics = formatStackSlotDiagnostics(document)
        return when (val result = LiveCorridorPlanExporter.export(document, options)) {
            is LiveCorridorExportResult.Success -> {
                writePlanExact(request.outputPath, result.planJson)
                if (request.artifactsPath != null) {
                    writeSha256Sidecar(request.outputPath, result.planSha256)
                }
                stdout.print(result.review.formatReviewReport(result.planSha256))
                if (stackSlotDiagnostics != null) {
                    stdout.println(stackSlotDiagnostics)
                }
                0
            }
            is LiveCorridorExportResult.NoEligibleCorridors -> {
                stderr.print(result.review.formatReviewReport(planSha256 = null))
                if (stackSlotDiagnostics != null) {
                    stderr.println(stackSlotDiagnostics)
                }
                2
            }
        }
    }

    private fun formatStackSlotDiagnostics(document: ProfileDocument): String? {
        val originLine = document.coverage.warnings.firstOrNull { it.startsWith("stack_origin_counts=") } ?: return null
        return "stack_slot_diagnostics: ${originLine.removePrefix("stack_origin_counts=")}"
    }

    private fun executeVerify(
        request: CorridorPlanVerifyCliRequest,
        stdout: PrintStream,
        stderr: PrintStream,
    ): Int {
        require(request.planPath.isAbsolute && Files.isRegularFile(request.planPath)) {
            "Corridor plan must be an existing absolute file: ${request.planPath}"
        }
        val pinJars: List<PinnedJarSpec>
        val expectedSha: String
        if (request.artifactsPath != null) {
            val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
            manifest.verifyFilesOnDisk()
            pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
            expectedSha =
                when {
                    request.expectedSha256 != null -> request.expectedSha256
                    request.expectedSha256File != null -> readExpectedSha256File(request.expectedSha256File)
                    else -> readExpectedSha256File(defaultSha256Sidecar(request.planPath))
                }
        } else {
            pinJars = request.pinJars
            expectedSha = requireNotNull(request.expectedSha256)
        }
        val planJson = Files.readString(request.planPath)
        return when (val result = LiveCorridorPlanExporter.verify(planJson, expectedSha, pinJars)) {
            is LiveCorridorVerifyResult.Valid -> {
                stdout.println("VALID LiveCorridorPlan sha256=${result.documentSha256} corridors=${result.plan.corridors.size}")
                0
            }
            is LiveCorridorVerifyResult.Invalid -> {
                stderr.println("INVALID LiveCorridorPlan: ${result.reason}")
                2
            }
        }
    }

    internal fun parseVerifyArgs(args: List<String>): CorridorPlanVerifyCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val rawPins = ArrayList<String>()
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--pin-jar" -> {
                    require(index + 1 < args.size) { "missing value for --pin-jar" }
                    rawPins.add(args[index + 1])
                    index += 2
                }
                "--verify", "--sha256", "--sha256-file", "--artifacts" -> {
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
        require(expectedSha == null || expectedShaFile == null) {
            "corridor-plan --verify cannot combine --sha256 and --sha256-file"
        }
        if (artifactsPath != null) {
            require(rawPins.isEmpty()) { "corridor-plan --verify cannot combine --artifacts with --pin-jar" }
            require(artifactsPath.isAbsolute) { "corridor-plan --artifacts path must be absolute: $artifactsPath" }
            return CorridorPlanVerifyCliRequest(
                planPath = Path.of(planPath),
                expectedSha256 = expectedSha,
                pinJars = emptyList(),
                artifactsPath = artifactsPath,
                expectedSha256File = expectedShaFile,
            )
        }
        require(expectedShaFile == null) { "corridor-plan --verify --sha256-file requires --artifacts" }
        requireNotNull(expectedSha) { "corridor-plan --verify requires --sha256" }
        require(rawPins.isNotEmpty()) { "corridor-plan --verify requires at least one --pin-jar" }
        return CorridorPlanVerifyCliRequest(
            planPath = Path.of(planPath),
            expectedSha256 = expectedSha,
            pinJars = rawPins.map { parsePinJar(it, includeCanonicalPath = true) },
        )
    }

    internal fun parseArgs(args: List<String>): CorridorPlanCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val rawPins = ArrayList<String>()
        var includeCanonicalPath = true
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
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
                "--profile", "--entry", "--read-root", "--out", "--artifacts" -> {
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
            require("--entry" !in singleValues && rawPins.isEmpty() && "--read-root" !in singleValues) {
                "corridor-plan cannot combine --artifacts with --entry, --pin-jar, or --read-root"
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
            )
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

    private fun defaultSha256Sidecar(planPath: Path): Path = planPath.resolveSibling("${planPath.fileName}.sha256")

    private fun readExpectedSha256File(path: Path): String {
        require(path.isAbsolute && Files.isRegularFile(path)) {
            "Expected SHA-256 file must be an existing absolute regular file: $path"
        }
        val bytes = Files.newInputStream(path).use { it.readNBytes(MAX_SHA256_FILE_BYTES + 1) }
        require(bytes.size <= MAX_SHA256_FILE_BYTES) {
            "Expected SHA-256 file exceeds $MAX_SHA256_FILE_BYTES bytes: $path"
        }
        val raw = String(bytes, StandardCharsets.UTF_8).removeSuffix("\n").removeSuffix("\r")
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
        require(digest.length == SHA256_HEX_LENGTH && digest.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }) {
            "Expected SHA-256 digest must be 64 lowercase hex characters: $path"
        }
        return digest
    }

    private fun writePlanExact(
        output: Path,
        planJson: String,
    ) {
        require(output.isAbsolute) { "corridor-plan output must be absolute" }
        require(!Files.exists(output)) { "corridor-plan output already exists" }
        val parent = requireNotNull(output.parent) { "corridor-plan output must have a parent directory" }
        require(Files.isDirectory(parent)) { "corridor-plan output directory must exist" }
        val temporary = Files.createTempFile(parent, ".live-corridors-", ".json")
        var moved = false
        try {
            // Write exact canonical JSON bytes without trailing newline so sha256sum matches LiveCorridorPlan.sha256().
            Files.writeString(temporary, planJson)
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE)
            moved = true
        } finally {
            if (!moved) Files.deleteIfExists(temporary)
        }
    }

    private fun writeSha256Sidecar(
        planOutput: Path,
        planSha256: String,
    ) {
        val sidecar = defaultSha256Sidecar(planOutput)
        require(!Files.exists(sidecar)) { "corridor-plan sha256 sidecar already exists: $sidecar" }
        val parent = requireNotNull(sidecar.parent) { "corridor-plan sha256 sidecar must have a parent directory" }
        val temporary = Files.createTempFile(parent, ".live-corridors-", ".sha256")
        var moved = false
        try {
            Files.writeString(temporary, "$planSha256  ${planOutput.fileName}\n")
            Files.move(temporary, sidecar, StandardCopyOption.ATOMIC_MOVE)
            moved = true
        } finally {
            if (!moved) Files.deleteIfExists(temporary)
        }
    }
}
