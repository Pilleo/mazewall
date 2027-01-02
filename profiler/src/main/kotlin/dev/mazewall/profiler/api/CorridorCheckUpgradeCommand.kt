@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.compiler.CorridorUpgradeChecker
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.compiler.UpgradeCheckOptions
import dev.mazewall.profiler.internal.corridor.CorridorCliFiles
import java.io.PrintStream
import java.nio.file.Path

internal data class CorridorCheckUpgradeCliRequest(
    val planPath: Path,
    val artifactsPath: Path?,
    val pinJars: List<PinnedJarSpec>,
    val oldArtifactsPath: Path?,
    val javaHome: Path?,
    val targetJdkFeature: Int,
    val json: Boolean,
)

/**
 * 100% offline compatibility checker verifying an existing [LiveCorridorPlan]
 * against candidate pinned JARs and/or a target JDK `jrt:` image.
 */
@MazewallExperimental
public object CorridorCheckUpgradeCommand {
    private const val EXIT_BROKEN = 1

    public fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        val request = parseArgs(args)
        val planBytes = CorridorCliFiles.readBoundedRegularFile(request.planPath, LiveCorridorPlan.MAX_JSON_BYTES, "Corridor plan")
        val planJson = CorridorCliFiles.decodeStrictUtf8(planBytes, "Corridor plan")
        val plan = LiveCorridorPlan.fromJson(planJson)
        val candidateJars =
            if (request.artifactsPath != null) {
                val manifest = PinnedArtifactsManifest.load(request.artifactsPath)
                manifest.verifyFilesOnDisk()
                manifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
            } else {
                request.pinJars
            }
        val oldJars =
            request.oldArtifactsPath?.let { path ->
                val oldManifest = PinnedArtifactsManifest.load(path)
                oldManifest.verifyFilesOnDisk()
                oldManifest.classPath.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
            }
        val report =
            CorridorUpgradeChecker.check(
                UpgradeCheckOptions(
                    plan = plan,
                    candidateJars = candidateJars,
                    oldJars = oldJars,
                    javaHome = request.javaHome,
                    targetJdkFeature = request.targetJdkFeature,
                ),
            )
        val output = if (request.json) report.toJson() else report.formatText()
        if (report.intact) {
            stdout.print(output)
            if (request.json) stdout.println()
            return 0
        } else {
            stderr.print(output)
            if (request.json) stderr.println()
            return EXIT_BROKEN
        }
    }

    internal fun parseArgs(args: List<String>): CorridorCheckUpgradeCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val rawPins = ArrayList<String>()
        var json = false
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--json" -> {
                    require(!json) { "duplicate corridor-check-upgrade option: --json" }
                    json = true
                    index++
                }
                "--pin-jar" -> {
                    require(index + 1 < args.size) { "missing value for --pin-jar" }
                    rawPins.add(args[index + 1])
                    index += 2
                }
                "--plan", "--artifacts", "--old-artifacts", "--java-home", "--target-jdk-feature" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-check-upgrade option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-check-upgrade option: $flag")
            }
        }
        val planPath = Path.of(requireNotNull(singleValues["--plan"]) { "corridor-check-upgrade requires --plan" })
        require(planPath.isAbsolute) { "corridor-check-upgrade --plan must be absolute: $planPath" }
        val artifactsPath = singleValues["--artifacts"]?.let(Path::of)
        require((artifactsPath != null) xor rawPins.isNotEmpty()) {
            "corridor-check-upgrade requires exactly one of --artifacts or --pin-jar"
        }
        artifactsPath?.let { require(it.isAbsolute) { "corridor-check-upgrade --artifacts must be absolute: $it" } }
        val oldArtifactsPath = singleValues["--old-artifacts"]?.let(Path::of)
        oldArtifactsPath?.let { require(it.isAbsolute) { "corridor-check-upgrade --old-artifacts must be absolute: $it" } }
        val javaHome = singleValues["--java-home"]?.let(Path::of)
        javaHome?.let { require(it.isAbsolute) { "corridor-check-upgrade --java-home must be absolute: $it" } }
        val targetJdkFeature =
            singleValues["--target-jdk-feature"]?.let { raw ->
                val parsed = raw.toIntOrNull() ?: throw IllegalArgumentException("invalid --target-jdk-feature: $raw")
                require(parsed >= 9) { "--target-jdk-feature must be >= 9: $parsed" }
                parsed
            } ?: Runtime.version().feature()
        return CorridorCheckUpgradeCliRequest(
            planPath = planPath,
            artifactsPath = artifactsPath,
            pinJars = rawPins.map(::parsePinJar),
            oldArtifactsPath = oldArtifactsPath,
            javaHome = javaHome,
            targetJdkFeature = targetJdkFeature,
            json = json,
        )
    }

    private fun parsePinJar(raw: String): PinnedJarSpec {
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
        require(label.isNotBlank()) { "corridor-check-upgrade --pin-jar label must not be blank: $raw" }
        require(jarPath.isAbsolute) { "corridor-check-upgrade --pin-jar path must be absolute: $jarPath" }
        return PinnedJarSpec(label = label, jarPath = jarPath, includeCanonicalPath = true)
    }
}
