@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.jvmtiebpf.agent

import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.ProfilingResult
import dev.mazewall.profiler.api.SandboxedProcessOutcome
import dev.mazewall.profiler.api.SubprocessProfileOptions
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

/**
 * Unprivileged Architecture B runner combining `libmazewall_stack_slot.so` (per-thread seqlock TLS
 * slot + append-only dictionary) with `:profiler`'s public `MazewallProfiler.profileProcess` API
 * (`SUBPROCESS_USER_NOTIF` supervisor).
 *
 * Requires no eBPF, no `CAP_BPF`, and no root. Syscall evidence in [ProfilingResult.behavior] is
 * kernel-authoritative; TLS stack descriptors are untrusted tracee memory requiring offline
 * `ADR-008` `corridor-plan` verification before enforcement.
 */
internal object JvmtiUserNotifProfiler {
    private const val MAX_STDERR_SNIPPET_CHARS: Int = 2048

    internal fun agentPathArgument(
        agentLibrary: Path,
        bootstrapPath: Path,
    ): String {
        requireTokenPath(agentLibrary, "agent library")
        requireTokenPath(bootstrapPath, "bootstrap path")
        return "-agentpath:$agentLibrary=bootstrap=$bootstrapPath"
    }

    internal fun run(
        agentLibrary: Path,
        command: List<String>,
        classpathEntries: List<Path> = emptyList(),
    ): ProfilingResult<Int> {
        val options =
            SubprocessProfileOptions
                .builder()
                .jvmtiStackSlotAgent(agentLibrary.toAbsolutePath().normalize())
                .jvmtiStackSlotClasspath(classpathEntries)
                .build()
        return run(agentLibrary, command, options)
    }

    internal fun run(
        agentLibrary: Path,
        command: List<String>,
        options: SubprocessProfileOptions,
    ): ProfilingResult<Int> {
        val result = runProcess(agentLibrary, command, options)
        val outcome = result.value
        if (outcome.timedOut) {
            val stderrSnippet = formatStderrSnippet(outcome.stderr)
            throw IllegalStateException(
                "JVMTI_USER_NOTIF child timed out" +
                    if (stderrSnippet.isNotEmpty()) "; stderr:\n$stderrSnippet" else "",
            )
        }
        val exitCode = outcome.exitCode ?: -1
        if (exitCode != 0 && result.stackProfile.isEmpty()) {
            val stderrSnippet = formatStderrSnippet(outcome.stderr)
            if (stderrSnippet.isNotEmpty()) {
                System.err.println(
                    "JVMTI_USER_NOTIF child exited with code $exitCode and empty stack profile; stderr:\n$stderrSnippet",
                )
            }
        }
        return result.withValue(exitCode)
    }

    internal fun runProcess(
        agentLibrary: Path,
        command: List<String>,
        options: SubprocessProfileOptions =
            SubprocessProfileOptions
                .builder()
                .jvmtiStackSlotAgent(agentLibrary.toAbsolutePath().normalize())
                .build(),
    ): ProfilingResult<SandboxedProcessOutcome> {
        require(command.isNotEmpty()) { "agent command must be non-empty" }
        require(Files.isRegularFile(agentLibrary)) { "agent library must be an existing file: $agentLibrary" }
        val normalizedAgent = agentLibrary.toAbsolutePath().normalize()
        val effectiveOptions =
            if (options.jvmtiStackSlotAgent == normalizedAgent) {
                options
            } else {
                SubprocessProfileOptions
                    .builder()
                    .timeout(options.timeout)
                    .postExitDrainGrace(options.postExitDrainGrace)
                    .maxObservations(options.maxObservations)
                    .maxOutputBytes(options.maxOutputBytes)
                    .stdinBytes(options.stdinBytes)
                    .ioUringMode(options.ioUringMode)
                    .jvmtiStackSlotAgent(normalizedAgent)
                    .jvmtiStackSlotClasspath(options.jvmtiStackSlotClasspath)
                    .build()
            }
        val executable = resolveAbsoluteExecutable(command.first())
        val spec =
            MazewallProcess
                .builder(executable, command.drop(1))
                .buildSpec()
        return MazewallProfiler.profileProcess(spec, effectiveOptions)
    }

    private fun formatStderrSnippet(stderr: ByteArray): String {
        if (stderr.isEmpty()) return ""
        return stderr
            .toString(StandardCharsets.UTF_8)
            .trim()
            .take(MAX_STDERR_SNIPPET_CHARS)
    }

    private fun resolveAbsoluteExecutable(raw: String): Path {
        val path = Path.of(raw)
        if (path.isAbsolute) return path.normalize()
        val pathEnv = System.getenv("PATH").orEmpty()
        for (dir in pathEnv.split(java.io.File.pathSeparatorChar)) {
            if (dir.isBlank()) continue
            val candidate = Path.of(dir).resolve(raw)
            if (Files.isExecutable(candidate) && Files.isRegularFile(candidate)) {
                return candidate.toAbsolutePath().normalize()
            }
        }
        throw IllegalArgumentException("executable must be an absolute path or resolvable on PATH: $raw")
    }

    private fun requireTokenPath(
        path: Path,
        label: String,
    ) {
        require(path.isAbsolute) { "$label must be absolute: $path" }
        val text = path.toString()
        require(!text.contains(',') && !text.contains('%') && text.none(Char::isWhitespace)) {
            "$label must not contain a comma, percent, or whitespace: $text"
        }
    }
}
