@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.compiler.CorridorXrayAnalyzer
import dev.mazewall.profiler.compiler.PinnedJarSpec
import dev.mazewall.profiler.compiler.XrayGates
import dev.mazewall.profiler.internal.corridor.CorridorCliFiles
import java.io.PrintStream
import java.nio.file.Path

internal data class CorridorXrayCliRequest(
    val profilePath: Path?,
    val planPath: Path?,
    val entrySpec: String?,
    val artifactsPath: Path?,
    val pinJars: List<PinnedJarSpec>,
    val appRoles: Set<String>,
    val includeJvmBaseline: Boolean,
    val gates: XrayGates,
    val json: Boolean,
)

/**
 * Runtime native-bypass & shadow-dependency auditor plus plan/pre-flight
 * `MULTI_CALLSITE_ALIASING` and static blocker scanner.
 */
@MazewallExperimental
public object CorridorXrayCommand {
    private const val MAX_PROFILE_FILE_BYTES = 64 * 1024 * 1024
    private const val EXIT_POLICY_GATE = 1

    public fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        val request = parseArgs(args)
        val manifest =
            request.artifactsPath?.let { path ->
                PinnedArtifactsManifest.load(path).also(PinnedArtifactsManifest::verifyFilesOnDisk)
            }
        val pinJars =
            manifest?.classPath?.map { PinnedJarSpec(it.role, it.path, includeCanonicalPath = true) }
                ?: request.pinJars
        val report =
            when {
                request.profilePath != null -> {
                    val bytes = CorridorCliFiles.readBoundedRegularFile(request.profilePath, MAX_PROFILE_FILE_BYTES, "Profile document")
                    val doc = ProfileDocument.fromJson(CorridorCliFiles.decodeStrictUtf8(bytes, "Profile document"))
                    CorridorXrayAnalyzer.auditProfile(
                        document = doc,
                        pinnedJars = pinJars,
                        entryOwner = manifest?.entry?.owner,
                        explicitAppRoles = request.appRoles,
                        includeJvmBaseline = request.includeJvmBaseline,
                        gates = request.gates,
                    )
                }
                request.planPath != null -> {
                    val bytes = CorridorCliFiles.readBoundedRegularFile(request.planPath, LiveCorridorPlan.MAX_JSON_BYTES, "Corridor plan")
                    val plan = LiveCorridorPlan.fromJson(CorridorCliFiles.decodeStrictUtf8(bytes, "Corridor plan"))
                    CorridorXrayAnalyzer.auditPlan(
                        plan = plan,
                        pinnedJars = pinJars,
                        gates = request.gates,
                    )
                }
                else -> {
                    val entry = LiveCorridorFrame.parse(requireNotNull(request.entrySpec))
                    CorridorXrayAnalyzer.auditPreflightEntry(
                        entry = entry,
                        pinnedJars = pinJars,
                        gates = request.gates,
                    )
                }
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

    internal fun parseArgs(args: List<String>): CorridorXrayCliRequest {
        val singleValues = LinkedHashMap<String, String>()
        val rawPins = ArrayList<String>()
        val appRoles = LinkedHashSet<String>()
        var includeJvmBaseline = false
        var failOnNativeBypass = false
        var failOnAliasing = false
        var json = false
        var index = 0
        while (index < args.size) {
            when (val flag = args[index]) {
                "--include-jvm-baseline" -> {
                    require(!includeJvmBaseline) { "duplicate corridor-xray option: $flag" }
                    includeJvmBaseline = true
                    index++
                }
                "--fail-on-native-bypass" -> {
                    require(!failOnNativeBypass) { "duplicate corridor-xray option: $flag" }
                    failOnNativeBypass = true
                    index++
                }
                "--fail-on-aliasing" -> {
                    require(!failOnAliasing) { "duplicate corridor-xray option: $flag" }
                    failOnAliasing = true
                    index++
                }
                "--json" -> {
                    require(!json) { "duplicate corridor-xray option: $flag" }
                    json = true
                    index++
                }
                "--pin-jar" -> {
                    require(index + 1 < args.size) { "missing value for --pin-jar" }
                    rawPins.add(args[index + 1])
                    index += 2
                }
                "--app-role" -> {
                    require(index + 1 < args.size) { "missing value for --app-role" }
                    val role = args[index + 1]
                    require(role.isNotBlank()) { "corridor-xray --app-role must not be blank" }
                    appRoles.add(role)
                    index += 2
                }
                "--profile", "--plan", "--entry", "--artifacts" -> {
                    require(index + 1 < args.size) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) { "duplicate corridor-xray option: $flag" }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-xray option: $flag")
            }
        }
        val modeCount = listOf("--profile", "--plan", "--entry").count { it in singleValues }
        require(modeCount == 1) { "corridor-xray requires exactly one of --profile, --plan, or --entry" }
        val artifactsPath = singleValues["--artifacts"]?.let(Path::of)
        require((artifactsPath != null) xor rawPins.isNotEmpty()) {
            "corridor-xray requires exactly one of --artifacts or --pin-jar"
        }
        artifactsPath?.let { require(it.isAbsolute) { "corridor-xray --artifacts must be absolute: $it" } }
        val profilePath = singleValues["--profile"]?.let(Path::of)
        profilePath?.let { require(it.isAbsolute) { "corridor-xray --profile must be absolute: $it" } }
        val planPath = singleValues["--plan"]?.let(Path::of)
        planPath?.let { require(it.isAbsolute) { "corridor-xray --plan must be absolute: $it" } }
        return CorridorXrayCliRequest(
            profilePath = profilePath,
            planPath = planPath,
            entrySpec = singleValues["--entry"],
            artifactsPath = artifactsPath,
            pinJars = rawPins.map(::parsePinJar),
            appRoles = appRoles,
            includeJvmBaseline = includeJvmBaseline,
            gates = XrayGates(failOnNativeBypass = failOnNativeBypass, failOnAliasing = failOnAliasing),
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
        require(label.isNotBlank()) { "corridor-xray --pin-jar label must not be blank: $raw" }
        require(jarPath.isAbsolute) { "corridor-xray --pin-jar path must be absolute: $jarPath" }
        return PinnedJarSpec(label = label, jarPath = jarPath, includeCanonicalPath = true)
    }
}
