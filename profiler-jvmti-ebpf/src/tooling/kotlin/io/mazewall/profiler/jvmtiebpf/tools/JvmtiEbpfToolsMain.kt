package io.mazewall.profiler.jvmtiebpf.tools

import io.mazewall.profiler.jvmtiebpf.api.AgentOptions
import io.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import io.mazewall.profiler.jvmtiebpf.tools.controller.TierESplitFixtureController
import io.mazewall.testing.containers.ContainerEndpointDiscovery
import io.mazewall.testing.containers.ContainerEngine
import io.mazewall.testing.containers.EndpointConfig
import io.mazewall.testing.containers.EndpointSelection
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import kotlin.system.exitProcess

private const val USAGE: String =
    "usage: agent-run --agent <so> [--definitions <file>] [--capture-profile <profile>] [--classpath <entry>]... --out <report.json> -- <java> [args]" +
        " | corridor-plan --profile <doc.json> --entry <owner#name(desc)ret> --pin-jar <[label=]jar>... [--read-root <dir>] [--no-canonical-path] --out <plan.json>" +
        " | corridor-plan --verify <plan.json> --sha256 <hex> --pin-jar <[label=]jar>..." +
        " | version" +
        " | experiment-config <profile.json> <out.json>" +
        " | config <config.json> <out.json>" +
        " | fixture-run <config.json> <repo> <out-dir>" +
        " | fixture-run-env <repo> <out-dir>" +
        " | rootful-gate <repo> <out-dir>" +
        " | fingerprint <repo> [--verify <before.json>]"

public fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "agent-run" -> runAgentCommand(args.drop(1))
        "corridor-plan" -> runCorridorPlanCommand(args.drop(1))
        "version" -> {
            if (args.size != 1) failUsage()
            println("jvmti-ebpf-tools-1")
        }
        "experiment-config" -> runExperimentConfig(args)
        "config" -> runConfig(args)
        "fixture-run" -> runFixture(args)
        "fixture-run-env" -> runFixtureEnv(args)
        "rootful-gate" -> runRootfulGate(args)
        "fingerprint" -> runFingerprint(args)
        else -> failUsage()
    }
}

private fun runAgentCommand(args: List<String>) {
    try {
        val request = parseAgentRunArgs(args)
        val result =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(
                        agentLibrary = request.agentLibrary,
                        definitions = request.definitions,
                        classpathEntries = request.classpathEntries,
                        captureProfile = request.captureProfile,
                    ),
                ).use { it.profileCommand(request.command) }
        writeAgentDocument(request.output, result.toProfileDocumentJson())
        exitProcess(result.value)
    } catch (failure: IllegalArgumentException) {
        System.err.println(failure.message)
        exitProcess(2)
    }
}

private fun runCorridorPlanCommand(args: List<String>) {
    try {
        exitProcess(CorridorPlanCommand.execute(args))
    } catch (failure: IllegalArgumentException) {
        System.err.println(failure.message)
        exitProcess(2)
    }
}

private fun runExperimentConfig(args: Array<String>) {
    if (args.size != 3) failUsage()
    TierEExperimentProfile.requireNoLegacyExperimentEnvironment()
    val profile = TierEExperimentProfile.load(Path.of(args[1]))
    Files.writeString(Path.of(args[2]), "${profile.resolvedJson()}\n")
}

private fun runConfig(args: Array<String>) {
    if (args.size != 3) failUsage()
    val config = TierERunConfiguration.load(Path.of(args[1]))
    Files.writeString(Path.of(args[2]), "${config.resolvedJson()}\n")
}

private fun runFixture(args: Array<String>) {
    if (args.size != 4) failUsage()
    val configuration = TierERunConfiguration.load(Path.of(args[1]))
    val endpoint =
        discoverEndpoint(
            ContainerEngine.valueOf(configuration.container.engine.uppercase()),
            configuration.container.uri,
            "JVMTI-eBPF Stack Profiler fixture requires a rootful endpoint",
        )
    val output = Path.of(args[3])
    Files.createDirectories(output)
    TierESplitFixtureController.run(
        configuration,
        endpoint,
        Path.of(args[2]),
        output,
        configuration.build.nativeBuildDir,
        configuration.measurement.seedStart,
    )
    println("JVMTI-eBPF Stack Profiler Kotlin fixture artifacts: $output")
}

private fun runFixtureEnv(args: Array<String>) {
    if (args.size != 3) failUsage()
    val launch = TierELegacyFixtureLaunch.translate(System.getenv())
    val endpoint =
        discoverEndpoint(
            ContainerEngine.valueOf(
                launch.configuration.container.engine
                    .uppercase(),
            ),
            launch.configuration.container.uri,
            "JVMTI-eBPF Stack Profiler fixture requires a rootful endpoint",
        )
    val output = Path.of(args[2])
    Files.createDirectories(output)
    val ownedRun = System.getenv("TIER_E_SPLIT_RUN_ID")?.takeIf { System.getenv("TIER_E_SPLIT_CREATE_LOCK") != null }
    TierESplitFixtureController.run(
        launch.configuration,
        endpoint,
        Path.of(args[1]),
        output,
        launch.configuration.build.nativeBuildDir,
        launch.seed,
        launch.pinCpus,
        launch.benchmarkPhases,
        launch.workloadProfile,
        ownedRunId = ownedRun,
        ownedShared = System.getenv("TIER_E_SPLIT_SHARED_DIR")?.let(Path::of),
        creationLock = System.getenv("TIER_E_SPLIT_CREATE_LOCK")?.let(Path::of),
        creationState = System.getenv("TIER_E_SPLIT_CREATE_STATE")?.let(Path::of),
    )
    println("JVMTI-eBPF Stack Profiler Kotlin fixture artifacts: $output")
}

private fun runRootfulGate(args: Array<String>) {
    if (args.size != 3) failUsage()
    val engine = ContainerEngine.valueOf((System.getenv("TIER_E_CONTAINER_ENGINE") ?: "docker").uppercase())
    val uri =
        if (engine == ContainerEngine.PODMAN) {
            System.getenv("MAZEWALL_CONTAINER_HOST")
        } else {
            System.getenv("MAZEWALL_DOCKER_HOST") ?: "unix:///var/run/docker.sock"
        }
    val endpoint = discoverEndpoint(engine, uri, "Tier E rootful gate requires local rootful engine")
    TierERootfulGateRunner.run(
        Path.of(args[1]),
        Path.of(args[2]),
        endpoint,
        System.getenv("TIER_E_DOCKER_IMAGE") ?: "mazewall-tier-e-rootful:latest",
    )
}

private fun runFingerprint(args: Array<String>) {
    if (args.size != 2 && !(args.size == 4 && args[2] == "--verify")) failUsage()
    val previous = if (args.size == 4) Json.parseToJsonElement(Files.readString(Path.of(args[3]))).jsonObject else null
    val fingerprint = TierESourceFingerprint.read(Path.of(args[1]), previous)
    println(Json.encodeToString(JsonElement.serializer(), fingerprint))
    if (previous != null && fingerprint.getValue("unchanged").jsonPrimitive.content != "true") exitProcess(1)
}

private fun discoverEndpoint(
    engine: ContainerEngine,
    uri: String?,
    message: String,
) = when (val selected = ContainerEndpointDiscovery().discover(EndpointConfig(engine, uri))) {
    is EndpointSelection.Ready -> selected.endpoint
    is EndpointSelection.Skipped -> error("$message: ${selected.reason}")
}

private fun failUsage(): Nothing {
    System.err.println(USAGE)
    exitProcess(2)
}

internal data class AgentCliRequest(
    val agentLibrary: Path,
    val definitions: Path?,
    val output: Path,
    val command: List<String>,
    val captureProfile: String = "full",
    val classpathEntries: List<Path> = emptyList(),
)

internal fun parseAgentRunArgs(args: List<String>): AgentCliRequest {
    val separator = args.indexOf("--")
    require(separator > 0 && separator < args.lastIndex) { "agent-run requires --agent, --out, and a command after --" }
    val command = args.drop(separator + 1)
    require(command.isNotEmpty() && command.none { it.isEmpty() }) { "agent-run command must be non-empty" }
    val values = linkedMapOf<String, String>()
    val classpathEntries = ArrayList<Path>()
    var index = 0
    while (index < separator) {
        val key = args[index]
        when (key) {
            "--classpath" -> {
                require(index + 1 < separator) { "missing value for $key" }
                val raw = args[index + 1]
                require(raw.isNotBlank()) { "agent-run --classpath entry must not be blank" }
                classpathEntries.add(Path.of(raw))
                index += 2
            }
            "--agent", "--definitions", "--out", "--capture-profile" -> {
                require(index + 1 < separator) { "missing value for $key" }
                require(values.put(key, args[index + 1]) == null) { "duplicate agent-run option: $key" }
                index += 2
            }
            else -> throw IllegalArgumentException("unknown agent-run option: $key")
        }
    }
    require(values.containsKey("--agent") && values.containsKey("--out")) { "agent-run requires --agent and --out" }
    return AgentCliRequest(
        agentLibrary = Path.of(values.getValue("--agent")),
        definitions = values["--definitions"]?.let(Path::of),
        output = Path.of(values.getValue("--out")),
        command = command,
        captureProfile = values["--capture-profile"] ?: "full",
        classpathEntries = classpathEntries,
    )
}

private fun writeAgentDocument(
    output: Path,
    document: String,
) {
    require(output.isAbsolute) { "report output must be absolute" }
    require(!Files.exists(output)) { "report output already exists" }
    require(output.parent != null && Files.isDirectory(output.parent)) { "report output directory must exist" }
    val temporary = Files.createTempFile(output.parent, ".tier-e-agent-", ".json")
    var moved = false
    try {
        Files.writeString(temporary, document)
        Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE)
        moved = true
    } finally {
        if (!moved) Files.deleteIfExists(temporary)
    }
}
