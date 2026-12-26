@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.profiler.api.ProfileDocument
import io.mazewall.profiler.compiler.LiveCorridorExportOptions
import io.mazewall.profiler.compiler.LiveCorridorExportResult
import io.mazewall.profiler.compiler.LiveCorridorPlanExporter
import io.mazewall.profiler.compiler.LiveCorridorVerifyResult
import io.mazewall.profiler.compiler.PinnedJarSpec
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

internal data class CorridorPlanCliRequest(
    val profilePath: Path,
    val entrySpec: String,
    val pinJars: List<PinnedJarSpec>,
    val readRoot: Path?,
    val outputPath: Path,
)

internal data class CorridorPlanVerifyCliRequest(
    val planPath: Path,
    val expectedSha256: String,
    val pinJars: List<PinnedJarSpec>,
)

internal object CorridorPlanCommand {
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
        val entry = LiveCorridorPlanExporter.parseCorridorEntry(request.entrySpec)
        val document = ProfileDocument.fromJson(Files.readString(request.profilePath))
        val options =
            LiveCorridorExportOptions(
                entry = entry,
                pinnedJars = request.pinJars,
                readRoot = request.readRoot,
            )
        return when (val result = LiveCorridorPlanExporter.export(document, options)) {
            is LiveCorridorExportResult.Success -> {
                writePlanExact(request.outputPath, result.planJson)
                stdout.print(result.review.formatReviewReport(result.planSha256))
                0
            }
            is LiveCorridorExportResult.NoEligibleCorridors -> {
                stderr.print(result.review.formatReviewReport(planSha256 = null))
                2
            }
        }
    }

    private fun executeVerify(
        request: CorridorPlanVerifyCliRequest,
        stdout: PrintStream,
        stderr: PrintStream,
    ): Int {
        require(request.planPath.isAbsolute && Files.isRegularFile(request.planPath)) {
            "Corridor plan must be an existing absolute file: ${request.planPath}"
        }
        val planJson = Files.readString(request.planPath)
        return when (val result = LiveCorridorPlanExporter.verify(planJson, request.expectedSha256, request.pinJars)) {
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
                "--verify", "--sha256" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-plan option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-plan --verify option: $flag")
            }
        }
        val planPath = requireNotNull(singleValues["--verify"]) { "corridor-plan --verify requires a plan path" }
        val expectedSha = requireNotNull(singleValues["--sha256"]) { "corridor-plan --verify requires --sha256" }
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
                "--profile", "--entry", "--read-root", "--out" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-plan option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-plan option: $flag")
            }
        }
        val profile = requireNotNull(singleValues["--profile"]) { "corridor-plan requires --profile" }
        val entry = requireNotNull(singleValues["--entry"]) { "corridor-plan requires --entry" }
        val output = requireNotNull(singleValues["--out"]) { "corridor-plan requires --out" }
        require(rawPins.isNotEmpty()) { "corridor-plan requires at least one --pin-jar" }
        val pinJars = rawPins.map { parsePinJar(it, includeCanonicalPath) }
        val readRoot = singleValues["--read-root"]?.let(Path::of)
        return CorridorPlanCliRequest(
            profilePath = Path.of(profile),
            entrySpec = entry,
            pinJars = pinJars,
            readRoot = readRoot,
            outputPath = Path.of(output),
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
}
