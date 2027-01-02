@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.jvmtiebpf.tools

import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.api.CorridorCheckUpgradeCommand
import dev.mazewall.profiler.api.CorridorDiffCommand
import dev.mazewall.profiler.api.CorridorSeedCommand
import dev.mazewall.profiler.api.CorridorXrayCommand
import dev.mazewall.profiler.jvmtiebpf.api.AgentCollectionMode
import dev.mazewall.profiler.jvmtiebpf.api.AgentOptions
import dev.mazewall.profiler.jvmtiebpf.api.JvmtiEbpfProfiler
import dev.mazewall.profiler.jvmtiebpf.tools.controller.TierESplitFixtureController
import dev.mazewall.testing.containers.ContainerEndpointDiscovery
import dev.mazewall.testing.containers.ContainerEngine
import dev.mazewall.testing.containers.EndpointConfig
import dev.mazewall.testing.containers.EndpointSelection
import kotlinx.serialization.SerializationException
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.Locale
import kotlin.system.exitProcess

private const val EXIT_INVALID_ARGUMENT = 2
private const val EXIT_IO_ERROR = 3
private const val EXIT_SERIALIZATION_ERROR = 4
private const val EXIT_ILLEGAL_STATE = 5

private const val USAGE: String =
    "usage: artifacts-lock --entry <owner#name(desc)ret> [--read-root <dir>] [--write-root <dir>] [--live-dir <dir>] " +
        "[--module-jar <role=abs-path>]... --class-jar <role=abs-path>... --out <pinned-artifacts.json>" +
        " | agent-run --agent <so> [--artifacts <pinned-artifacts.json>] [--mode <ebpf|jvmti-only|jvmti-usernotif>] " +
        "[--definitions <file>] [--capture-profile <profile>] [--classpath <entry>]... --out <report.json> -- <java> [args]" +
        " | corridor-seed --agent <abs-libmazewall_stack_slot.so> [--artifacts <pinned-artifacts.json>] " +
        "[--classpath <abs-entry>]... [--working-dir <abs-dir>] [--timeout-seconds <1..3600>] " +
        "--out <abs-profile.json> -- <abs-executable> [args...]" +
        " | corridor-plan --profile <doc.json> " +
        "(--artifacts <pinned-artifacts.json> | --entry <owner#name(desc)ret> --pin-jar <[label=]jar>... [--read-root <dir>] [--write-root <dir>]) " +
        "[--no-canonical-path] --out <plan.json>" +
        " | corridor-plan --verify <plan.json> " +
        "(--artifacts <pinned-artifacts.json> [--sha256 <hex> | --sha256-file <abs>] " +
        "| (--sha256 <hex> | --sha256-file <abs>) --pin-jar <[label=]jar>...) " +
        "[--no-canonical-path] [--review-file <abs>] [--verify-review]" +
        " | corridor-seal --artifacts <pinned-artifacts.json> --plan <plan.json> --approve-review <hex-prefix-min-12> " +
        "--target-main <Main> --target-agent <abs-so> --probe-agent <abs-so> [--out-dir <abs>] [--source <label>] " +
        "[--target-arg <arg>]... [--witness <cls=role>]... [--java <abs>] [--review-file <abs>] " +
        "[--sha256-file <abs>] [--dry-run]" +
        " | corridor-check-upgrade --plan <plan.json> (--artifacts <new-pinned-artifacts.json> | --pin-jar <[label=]jar>...) " +
        "[--old-artifacts <old-pinned-artifacts.json>] [--java-home <abs>] [--target-jdk-feature <int>] [--json]" +
        " | corridor-diff --baseline <plan.json> (--candidate <plan.json> | --profile <staging-profile.json> " +
        "--artifacts <pinned-artifacts.json> [--allow-degraded-stack-slots]) [--fail-on-expansion] [--fail-on-additions] " +
        "[--fail-on-write-additions] [--fail-on-unmediated-drift] [--json]" +
        " | corridor-xray (--profile <doc.json> | --plan <plan.json> | --entry <owner#name(desc)ret>) " +
        "(--artifacts <pinned-artifacts.json> | --pin-jar <[label=]jar>...) [--app-role <role>]... " +
        "[--include-jvm-baseline] [--fail-on-native-bypass] [--fail-on-aliasing] [--json]" +
        " | version" +
        " | fixture-run-env <repo> <out-dir>"

public fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "artifacts-lock" -> runArtifactsLockCommand(args.drop(1))
        "agent-run" -> runAgentCommand(args.drop(1))
        "corridor-seed" -> runCorridorSeedCommand(args.drop(1))
        "corridor-plan" -> runCorridorPlanCommand(args.drop(1))
        "corridor-seal" -> runCorridorSealCommand(args.drop(1))
        "corridor-check-upgrade" -> runCliAction { CorridorCheckUpgradeCommand.execute(args.drop(1)) }
        "corridor-diff" -> runCliAction { CorridorDiffCommand.execute(args.drop(1)) }
        "corridor-xray" -> runCliAction { CorridorXrayCommand.execute(args.drop(1)) }
        "version" -> {
            if (args.size != 1) failUsage()
            println("jvmti-ebpf-tools-1")
        }
        "fixture-run-env" -> runFixtureEnv(args)
        else -> failUsage()
    }
}

private fun runCliAction(action: () -> Int) {
    try {
        exitProcess(action())
    } catch (failure: SerializationException) {
        System.err.println(conciseErrorMessage(failure))
        exitProcess(EXIT_SERIALIZATION_ERROR)
    } catch (failure: IllegalArgumentException) {
        System.err.println(conciseErrorMessage(failure))
        exitProcess(EXIT_INVALID_ARGUMENT)
    } catch (failure: IOException) {
        System.err.println(conciseErrorMessage(failure))
        exitProcess(EXIT_IO_ERROR)
    } catch (failure: IllegalStateException) {
        System.err.println(conciseErrorMessage(failure))
        exitProcess(EXIT_ILLEGAL_STATE)
    }
}

private fun conciseErrorMessage(failure: Throwable): String = failure.message?.takeIf { it.isNotBlank() } ?: failure.javaClass.simpleName

private fun runArtifactsLockCommand(args: List<String>) = runCliAction { ArtifactsLockCommand.execute(args) }

private fun runAgentCommand(args: List<String>) =
    runCliAction {
        val request = parseAgentRunArgs(args)
        val result =
            JvmtiEbpfProfiler
                .open(
                    AgentOptions(
                        agentLibrary = request.agentLibrary,
                        definitions = request.definitions,
                        classpathEntries = request.classpathEntries,
                        captureProfile = request.captureProfile,
                        collectionMode = request.collectionMode,
                    ),
                ).use { it.profileCommand(request.command) }
        writeAgentDocument(request.output, result.toProfileDocumentJson())
        result.value
    }

private fun runCorridorSeedCommand(args: List<String>) = runCliAction { CorridorSeedCommand.execute(args) }

private fun runCorridorPlanCommand(args: List<String>) = runCliAction { CorridorPlanCommand.execute(args) }

private fun runCorridorSealCommand(args: List<String>) = runCliAction { CorridorSealCommand.execute(args) }

private fun runFixtureEnv(args: Array<String>) {
    if (args.size != 3) failUsage()
    val launch = TierELegacyFixtureLaunch.translate(System.getenv())
    val endpoint =
        discoverEndpoint(
            ContainerEngine.valueOf(
                launch.configuration.container.engine
                    .uppercase(Locale.ROOT),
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
    val captureProfile: String = AgentOptions.DEFAULT_EBPF_CAPTURE_PROFILE,
    val classpathEntries: List<Path> = emptyList(),
    val collectionMode: AgentCollectionMode = AgentCollectionMode.JVMTI_EBPF,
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
            "--agent", "--artifacts", "--mode", "--definitions", "--out", "--capture-profile" -> {
                require(index + 1 < separator) { "missing value for $key" }
                require(values.put(key, args[index + 1]) == null) { "duplicate agent-run option: $key" }
                index += 2
            }
            else -> throw IllegalArgumentException("unknown agent-run option: $key")
        }
    }
    require(values.containsKey("--agent") && values.containsKey("--out")) { "agent-run requires --agent and --out" }
    val agentLibrary = Path.of(values.getValue("--agent"))
    val artifactsPath = values["--artifacts"]?.let(Path::of)
    val manifest =
        artifactsPath?.let { path ->
            PinnedArtifactsManifest.load(path).also(PinnedArtifactsManifest::verifyFilesOnDisk)
        }
    val collectionMode = parseCollectionMode(values["--mode"], agentLibrary = agentLibrary, hasArtifacts = manifest != null)
    validateAgentModePairing(agentLibrary, collectionMode)
    val mergedClasspath =
        if (manifest != null) {
            (classpathEntries + manifest.classPath.map { it.path }).distinct()
        } else {
            classpathEntries
        }
    return AgentCliRequest(
        agentLibrary = agentLibrary,
        definitions = values["--definitions"]?.let(Path::of),
        output = Path.of(values.getValue("--out")),
        command = command,
        captureProfile = values["--capture-profile"] ?: AgentOptions.defaultCaptureProfile(collectionMode),
        classpathEntries = mergedClasspath,
        collectionMode = collectionMode,
    )
}

private const val STACK_SLOT_AGENT_NAME = "libmazewall_stack_slot.so"
private const val EBPF_AGENT_NAME = "libmazewall_jvmti_ebpf_profiler.so"

private fun parseCollectionMode(
    raw: String?,
    agentLibrary: Path,
    hasArtifacts: Boolean = false,
): AgentCollectionMode =
    when (raw) {
        null ->
            when {
                !hasArtifacts -> AgentCollectionMode.JVMTI_EBPF
                agentLibrary.fileName?.toString() == STACK_SLOT_AGENT_NAME -> AgentCollectionMode.JVMTI_USER_NOTIF
                else -> AgentCollectionMode.JVMTI_ONLY
            }
        "ebpf" -> AgentCollectionMode.JVMTI_EBPF
        "jvmti-only" -> AgentCollectionMode.JVMTI_ONLY
        "jvmti-usernotif" -> AgentCollectionMode.JVMTI_USER_NOTIF
        else -> throw IllegalArgumentException("unknown agent-run --mode: $raw (expected ebpf, jvmti-only, or jvmti-usernotif)")
    }

private fun validateAgentModePairing(
    agentLibrary: Path,
    collectionMode: AgentCollectionMode,
) {
    val fileName = agentLibrary.fileName?.toString()
    if (fileName == STACK_SLOT_AGENT_NAME && collectionMode != AgentCollectionMode.JVMTI_USER_NOTIF) {
        throw IllegalArgumentException(
            "$STACK_SLOT_AGENT_NAME requires --mode jvmti-usernotif (got $collectionMode); " +
                "use $EBPF_AGENT_NAME for --mode ebpf or --mode jvmti-only",
        )
    }
    if (fileName == EBPF_AGENT_NAME && collectionMode == AgentCollectionMode.JVMTI_USER_NOTIF) {
        throw IllegalArgumentException(
            "$EBPF_AGENT_NAME cannot be used with --mode jvmti-usernotif; " +
                "use $STACK_SLOT_AGENT_NAME for --mode jvmti-usernotif, or pass --mode ebpf / --mode jvmti-only",
        )
    }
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
