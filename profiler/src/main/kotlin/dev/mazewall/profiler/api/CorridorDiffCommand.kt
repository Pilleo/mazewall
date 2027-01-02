@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.compiler.CorridorDiffAnalyzer
import dev.mazewall.profiler.compiler.CorridorDiffGates
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.internal.corridor.CorridorCliFiles
import java.io.PrintStream
import java.nio.file.Path

internal data class CorridorDiffCliRequest(
    val baselinePath: Path,
    val candidatePath: Path?,
    val profilePath: Path?,
    val artifactsPath: Path?,
    val allowDegradedStackSlots: Boolean,
    val gates: CorridorDiffGates,
    val json: Boolean,
)

/**
 * Directional capability-lattice diff between two [LiveCorridorPlan]s or between
 * a baseline [LiveCorridorPlan] and an observed staging [ProfileDocument].
 */
@MazewallExperimental
public object CorridorDiffCommand {
    private const val MAX_PROFILE_FILE_BYTES = 64 * 1024 * 1024
    private const val EXIT_POLICY_GATE = 1
    private const val EXIT_INVALID = 2

    public fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        val request = parseArgs(args)
        val baselineBytes = CorridorCliFiles.readBoundedRegularFile(request.baselinePath, LiveCorridorPlan.MAX_JSON_BYTES, "Baseline plan")
        val baseline = LiveCorridorPlan.fromJson(CorridorCliFiles.decodeStrictUtf8(baselineBytes, "Baseline plan"))
        val report =
            if (request.candidatePath != null) {
                val candBytes = CorridorCliFiles.readBoundedRegularFile(request.candidatePath, LiveCorridorPlan.MAX_JSON_BYTES, "Candidate plan")
                val candidate = LiveCorridorPlan.fromJson(CorridorCliFiles.decodeStrictUtf8(candBytes, "Candidate plan"))
                CorridorDiffAnalyzer.diffPlans(baseline, candidate, request.gates)
            } else {
                val profilePath = requireNotNull(request.profilePath)
                val artifactsPath = requireNotNull(request.artifactsPath)
                val profileBytes = CorridorCliFiles.readBoundedRegularFile(profilePath, MAX_PROFILE_FILE_BYTES, "Staging profile")
                val document = ProfileDocument.fromJson(CorridorCliFiles.decodeStrictUtf8(profileBytes, "Staging profile"))
                val degradedReasons = CorridorPlanCommand.findDegradedStackSlotReasons(document.coverage.warnings)
                if (degradedReasons.isNotEmpty() && !request.allowDegradedStackSlots) {
                    stderr.println(
                        "REFUSING corridor-diff: degraded stack-slot capture detected " +
                            "(${degradedReasons.joinToString("; ")}); pass --allow-degraded-stack-slots to override",
                    )
                    return EXIT_INVALID
                }
                val manifest = PinnedArtifactsManifest.load(artifactsPath)
                manifest.verifyFilesOnDisk()
                val pinJars = manifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
                CorridorDiffAnalyzer.diffPlanVsProfile(
                    baseline = baseline,
                    document = document,
                    pinnedJars = pinJars,
                    readRoot = manifest.readRoot,
                    writeRoot = manifest.writeRoot,
                    gates = request.gates,
                )
            }
        val output = if (request.json) report.toJson() else report.formatText()
        if (report.gateTriggered) {
            stderr.print(output)
            if (request.json) stderr.println()
            return EXIT_POLICY_GATE
        }
        stdout.print(output)
        if (request.json) stdout.println()
        return 0
    }

    internal fun parseArgs(args: List<String>): CorridorDiffCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        var allowDegraded = false
        var failOnExpansion = false
        var failOnAdditions = false
        var failOnWriteAdditions = false
        var failOnUnmediatedDrift = false
        var json = false
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--allow-degraded-stack-slots" -> {
                    require(!allowDegraded) { "duplicate corridor-diff option: $flag" }
                    allowDegraded = true
                    index++
                }
                "--fail-on-expansion" -> {
                    require(!failOnExpansion) { "duplicate corridor-diff option: $flag" }
                    failOnExpansion = true
                    index++
                }
                "--fail-on-additions" -> {
                    require(!failOnAdditions) { "duplicate corridor-diff option: $flag" }
                    failOnAdditions = true
                    index++
                }
                "--fail-on-write-additions" -> {
                    require(!failOnWriteAdditions) { "duplicate corridor-diff option: $flag" }
                    failOnWriteAdditions = true
                    index++
                }
                "--fail-on-unmediated-drift" -> {
                    require(!failOnUnmediatedDrift) { "duplicate corridor-diff option: $flag" }
                    failOnUnmediatedDrift = true
                    index++
                }
                "--json" -> {
                    require(!json) { "duplicate corridor-diff option: $flag" }
                    json = true
                    index++
                }
                "--baseline", "--candidate", "--profile", "--artifacts" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-diff option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-diff option: $flag")
            }
        }
        val baselinePath = Path.of(requireNotNull(singleValues["--baseline"]) { "corridor-diff requires --baseline" })
        require(baselinePath.isAbsolute) { "corridor-diff --baseline must be absolute: $baselinePath" }
        val candidatePath = singleValues["--candidate"]?.let(Path::of)
        val profilePath = singleValues["--profile"]?.let(Path::of)
        val artifactsPath = singleValues["--artifacts"]?.let(Path::of)
        require((candidatePath != null) xor (profilePath != null)) {
            "corridor-diff requires exactly one of --candidate or --profile"
        }
        if (candidatePath != null) {
            require(artifactsPath == null) { "corridor-diff cannot combine --candidate with --artifacts" }
            require(candidatePath.isAbsolute) { "corridor-diff --candidate must be absolute: $candidatePath" }
        } else {
            val resolvedProfile = requireNotNull(profilePath) { "corridor-diff requires --profile" }
            require(resolvedProfile.isAbsolute) { "corridor-diff --profile must be absolute: $resolvedProfile" }
            require(artifactsPath != null && artifactsPath.isAbsolute) {
                "corridor-diff --profile mode requires absolute --artifacts"
            }
        }
        return CorridorDiffCliRequest(
            baselinePath = baselinePath,
            candidatePath = candidatePath,
            profilePath = profilePath,
            artifactsPath = artifactsPath,
            allowDegradedStackSlots = allowDegraded,
            gates =
                CorridorDiffGates(
                    failOnExpansion = failOnExpansion,
                    failOnAdditions = failOnAdditions,
                    failOnWriteAdditions = failOnWriteAdditions,
                    failOnUnmediatedDrift = failOnUnmediatedDrift,
                ),
            json = json,
        )
    }
}
