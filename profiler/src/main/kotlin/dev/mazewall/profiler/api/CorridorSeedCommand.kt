@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.profiler.internal.corridor.CorridorCliFiles
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Duration

internal data class CorridorSeedCliRequest(
    val agentLibrary: Path,
    val artifactsPath: Path?,
    val classpathEntries: List<Path>,
    val workingDir: Path?,
    val timeoutSeconds: Long,
    val outputPath: Path,
    val command: List<String>,
)

/**
 * Zero-eBPF seeding CLI command that runs a target executable under ephemeral `USER_NOTIF`
 * containment with `libmazewall_stack_slot.so` and writes a portable [ProfileDocument] JSON.
 */
@MazewallExperimental
public object CorridorSeedCommand {
    private const val STACK_SLOT_AGENT_NAME = "libmazewall_stack_slot.so"
    private const val DEFAULT_TIMEOUT_SECONDS = 60L
    private const val MIN_TIMEOUT_SECONDS = 1L
    private const val MAX_TIMEOUT_SECONDS = 3600L

    public fun execute(
        args: List<String>,
        stdout: PrintStream = System.out,
        stderr: PrintStream = System.err,
    ): Int {
        val request = parseArgs(args)
        validateAgentLibrary(request.agentLibrary)
        request.workingDir?.let(::validateWorkingDir)
        val _ = CorridorCliFiles.requireAbsentOutput(request.outputPath, "corridor-seed output")
        val mergedClasspath = loadAndMergeClasspath(request)
        val spec =
            MazewallProcess
                .builder(Path.of(request.command[0]), request.command.drop(1))
                .apply { request.workingDir?.let(::workingDir) }
                .buildSpec()
        val options =
            SubprocessProfileOptions
                .builder()
                .timeout(Duration.ofSeconds(request.timeoutSeconds))
                .jvmtiStackSlotAgent(request.agentLibrary)
                .jvmtiStackSlotClasspath(mergedClasspath)
                .build()
        val result = MazewallProfiler.profileProcess(spec, options)
        val doc = ProfileDocument.from(result)
        CorridorCliFiles.writeNewFileAtomic(
            output = request.outputPath,
            content = doc.toJson(),
            tempPrefix = ".live-corridor-seed-",
            tempSuffix = ".json",
            description = "corridor-seed output",
        )
        stdout.println(
            "SEEDED profile=${request.outputPath} exit_code=${result.value.exitCode ?: "none"} " +
                "opens=${doc.behavior.opens.size} stack_events=${doc.behavior.stackProfile.size}",
        )
        formatStackSlotDiagnostics(doc)?.let(stdout::println)
        val exitCode = result.value.exitCode
        return if (exitCode != 0) {
            val childStderr = result.value.stderr.decodeToString()
            if (childStderr.isNotBlank()) {
                stderr.print(childStderr)
                if (!childStderr.endsWith('\n')) stderr.println()
            }
            if (exitCode == null || exitCode < 0) 1 else exitCode
        } else {
            0
        }
    }

    internal fun parseArgs(args: List<String>): CorridorSeedCliRequest {
        val separator = args.indexOf("--")
        require(separator > 0 && separator < args.lastIndex) {
            "corridor-seed requires --agent, --out, and a command after --"
        }
        val command = args.drop(separator + 1)
        require(command.isNotEmpty() && command.none { it.isEmpty() || it.indexOf('\u0000') >= 0 }) {
            "corridor-seed command must be non-empty with no empty or NUL-containing arguments"
        }
        require(Path.of(command[0]).isAbsolute) {
            "corridor-seed executable must be an absolute path: ${command[0]}"
        }

        val singleValues = LinkedHashMap<String, String>()
        val classpathEntries = ArrayList<Path>()
        var index = 0
        while (index < separator) {
            when (val flag = args[index]) {
                "--classpath" -> {
                    require(index + 1 < separator) { "missing value for --classpath" }
                    classpathEntries.add(parseAbsoluteFlagPath("--classpath", args[index + 1]))
                    index += 2
                }
                "--agent", "--artifacts", "--working-dir", "--timeout-seconds", "--out" -> {
                    require(index + 1 < separator) { "missing value for $flag" }
                    require(singleValues.put(flag, args[index + 1]) == null) {
                        "duplicate corridor-seed option: $flag"
                    }
                    index += 2
                }
                else -> throw IllegalArgumentException("unknown corridor-seed option: $flag")
            }
        }

        val agentLibrary = parseAbsoluteFlagPath("--agent", requireNotNull(singleValues["--agent"]) { "corridor-seed requires --agent" })
        val artifactsPath = singleValues["--artifacts"]?.let { parseAbsoluteFlagPath("--artifacts", it) }
        val workingDir = singleValues["--working-dir"]?.let { parseAbsoluteFlagPath("--working-dir", it) }
        val timeoutSeconds = parseTimeoutSeconds(singleValues["--timeout-seconds"])
        val outputPath = parseAbsoluteFlagPath("--out", requireNotNull(singleValues["--out"]) { "corridor-seed requires --out" })

        return CorridorSeedCliRequest(
            agentLibrary = agentLibrary,
            artifactsPath = artifactsPath,
            classpathEntries = classpathEntries,
            workingDir = workingDir,
            timeoutSeconds = timeoutSeconds,
            outputPath = outputPath,
            command = command,
        )
    }

    private fun parseAbsoluteFlagPath(
        flag: String,
        raw: String,
    ): Path {
        require(raw.isNotBlank() && raw.indexOf('\u0000') < 0) {
            "corridor-seed $flag must be a non-blank path without NUL bytes"
        }
        val path = Path.of(raw)
        require(path.isAbsolute) { "corridor-seed $flag path must be absolute: $path" }
        return path
    }

    private fun parseTimeoutSeconds(raw: String?): Long {
        if (raw == null) return DEFAULT_TIMEOUT_SECONDS
        val parsed =
            raw.toLongOrNull()
                ?: throw IllegalArgumentException(
                    "corridor-seed --timeout-seconds must be an integer in $MIN_TIMEOUT_SECONDS..$MAX_TIMEOUT_SECONDS: $raw",
                )
        require(parsed in MIN_TIMEOUT_SECONDS..MAX_TIMEOUT_SECONDS) {
            "corridor-seed --timeout-seconds must be in $MIN_TIMEOUT_SECONDS..$MAX_TIMEOUT_SECONDS: $parsed"
        }
        return parsed
    }

    private fun validateAgentLibrary(agentLibrary: Path) {
        val fileName = agentLibrary.fileName?.toString()
        require(fileName == STACK_SLOT_AGENT_NAME) {
            "corridor-seed requires $STACK_SLOT_AGENT_NAME (got ${fileName.orEmpty()}) for zero-eBPF USER_NOTIF seeding"
        }
        require(Files.isRegularFile(agentLibrary, LinkOption.NOFOLLOW_LINKS)) {
            "corridor-seed --agent must be an existing regular file: $agentLibrary"
        }
    }

    private fun validateWorkingDir(workingDir: Path) {
        require(Files.isDirectory(workingDir, LinkOption.NOFOLLOW_LINKS)) {
            "corridor-seed --working-dir must be an existing directory: $workingDir"
        }
    }

    private fun loadAndMergeClasspath(request: CorridorSeedCliRequest): List<Path> {
        val manifestPaths =
            request.artifactsPath
                ?.let { path ->
                    val manifest = PinnedArtifactsManifest.load(path)
                    manifest.verifyFilesOnDisk()
                    manifest.verifyPinnedNativeAgent("stack_slot_agent", request.agentLibrary)
                    manifest.classPath.map { it.path }
                }.orEmpty()
        return (manifestPaths + request.classpathEntries).distinct()
    }

    private fun formatStackSlotDiagnostics(document: ProfileDocument): String? {
        val originLine = document.coverage.warnings.firstOrNull { it.startsWith("stack_origin_counts=") } ?: return null
        return "stack_slot_diagnostics: ${originLine.removePrefix("stack_origin_counts=")}"
    }
}
