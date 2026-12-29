@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.profiler.jvmtiebpf.agent

import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.profiler.api.ProfilingResult
import io.mazewall.profiler.api.SandboxedProcessOutcome
import io.mazewall.profiler.api.SubprocessProfileOptions
import io.mazewall.profiler.internal.engine.SubprocessProfileRunner
import java.nio.file.Files
import java.nio.file.Path
import java.util.Comparator

/**
 * Unprivileged Architecture B runner combining `libmazewall_stack_slot.so` (per-thread seqlock TLS
 * slot + append-only dictionary) with `:profiler`'s `SUBPROCESS_USER_NOTIF` supervisor.
 *
 * Requires no eBPF, no `CAP_BPF`, and no root. Syscall evidence in [ProfilingResult.behavior] is
 * kernel-authoritative; TLS stack descriptors are untrusted tracee memory requiring offline
 * `ADR-008` `corridor-plan` verification before enforcement.
 */
internal object JvmtiUserNotifProfiler {
    private const val BOOTSTRAP_FILE_NAME: String = "bootstrap.mwss"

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
    ): ProfilingResult<Int> = run(agentLibrary, command, SubprocessProfileOptions.defaults())

    internal fun run(
        agentLibrary: Path,
        command: List<String>,
        options: SubprocessProfileOptions,
    ): ProfilingResult<Int> {
        val result = runProcess(agentLibrary, command, options)
        return result.withValue(result.value.exitCode ?: -1)
    }

    // SUPPRESSION-RATIONALE: Captures primary failure (including Error) to attach temp-dir cleanup failures as suppressed before rethrowing.
    @Suppress("TooGenericExceptionCaught")
    internal fun runProcess(
        agentLibrary: Path,
        command: List<String>,
        options: SubprocessProfileOptions = SubprocessProfileOptions.defaults(),
    ): ProfilingResult<SandboxedProcessOutcome> {
        require(command.isNotEmpty()) { "agent command must be non-empty" }
        require(Files.isRegularFile(agentLibrary)) { "agent library must be an existing file: $agentLibrary" }
        val executable = resolveAbsoluteExecutable(command.first())
        val ownedDir = Files.createTempDirectory("mazewall-stack-slot-")
        val bootstrapPath = ownedDir.resolve(BOOTSTRAP_FILE_NAME)
        var primaryFailure: Throwable? = null
        try {
            val agentArg = agentPathArgument(agentLibrary.toAbsolutePath().normalize(), bootstrapPath)
            val fullArgs = listOf(agentArg) + command.drop(1)
            val spec =
                MazewallProcess
                    .builder(executable, fullArgs)
                    .buildSpec()
            return SubprocessProfileRunner.runWithStackSlot(spec, options, bootstrapPath)
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            deleteOwnedTempDir(ownedDir, primaryFailure)
        }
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

    private fun deleteOwnedTempDir(
        ownedDir: Path,
        primaryFailure: Throwable?,
    ) {
        val cleanupFailure =
            io.mazewall.platform.fd.FailureBoundary.captureThrowable {
                Files.walk(ownedDir).use { paths ->
                    paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
                }
            } ?: return
        if (primaryFailure == null) throw cleanupFailure
        primaryFailure.addSuppressed(cleanupFailure)
    }
}
