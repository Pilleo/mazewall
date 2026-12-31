package dev.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path
import java.util.Objects

/**
 * Optional delegated cgroup v2 resource limits applied to a [MazewallProcess] child.
 *
 * Requires [delegatedRoot] to be a real (non-symlink) directory with writable
 * `cgroup.subtree_control` enabling the controllers needed by configured limits
 * (`pids` for [pidsMax], `memory` for [memoryMaxBytes]).
 */
@ApiStatus.Experimental
@MazewallExperimental
public class ProcessCgroupLimits(
    public val delegatedRoot: Path,
    public val pidsMax: Long? = null,
    public val memoryMaxBytes: Long? = null,
) {
    init {
        require(delegatedRoot.toString().indexOf('\u0000') < 0) { "delegatedRoot must not contain NUL bytes" }
        require(delegatedRoot.isAbsolute) { "delegatedRoot must be an absolute path: $delegatedRoot" }
        if (pidsMax != null) {
            require(pidsMax > 0L) { "pidsMax must be positive: $pidsMax" }
        }
        if (memoryMaxBytes != null) {
            require(memoryMaxBytes > 0L) { "memoryMaxBytes must be positive: $memoryMaxBytes" }
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is ProcessCgroupLimits &&
                    delegatedRoot == other.delegatedRoot &&
                    pidsMax == other.pidsMax &&
                    memoryMaxBytes == other.memoryMaxBytes
            )

    override fun hashCode(): Int = Objects.hash(delegatedRoot, pidsMax, memoryMaxBytes)

    override fun toString(): String = "ProcessCgroupLimits(delegatedRoot=$delegatedRoot, pidsMax=${pidsMax ?: "none"}, memoryMaxBytes=${memoryMaxBytes ?: "none"})"
}

@OptIn(MazewallExperimental::class)
internal data class ProcessPolicyOptions(
    val includeSystemLibraries: Boolean,
    val procAccess: ProcAccess,
    val networkPolicy: ProcessNetworkPolicy,
    val degradedPolicy: ProcessDegradedPolicy,
    val denyChildProcessFork: Boolean = false,
    val cgroupLimits: ProcessCgroupLimits? = null,
)

internal data class ProcessRedirects(
    val stdinRedirect: Redirect,
    val stdoutRedirect: Redirect,
    val stderrRedirect: Redirect,
    val redirectErrorStream: Boolean,
)

/**
 * Immutable sandbox specification for launching an isolated external OS process via [MazewallProcess].
 *
 * Instances defensively copy collections at construction and redact environment values in [toString].
 */
@ApiStatus.Experimental
@MazewallExperimental
public class ProcessSandboxSpec internal constructor(
    command: List<String>,
    public val workingDir: Path,
    readOnlyPaths: Set<Path>,
    readWritePaths: Set<Path>,
    extraExecutables: Set<Path>,
    environment: Map<String, String>,
    options: ProcessPolicyOptions,
    redirects: ProcessRedirects,
) {
    public val command: List<String> = command.toList()
    public val readOnlyPaths: Set<Path> = readOnlyPaths.toSet()
    public val readWritePaths: Set<Path> = readWritePaths.toSet()
    public val extraExecutables: Set<Path> = extraExecutables.toSet()
    public val environment: Map<String, String> = environment.toMap()
    public val includeSystemLibraries: Boolean = options.includeSystemLibraries
    public val procAccess: ProcAccess = options.procAccess
    public val networkPolicy: ProcessNetworkPolicy = options.networkPolicy
    public val degradedPolicy: ProcessDegradedPolicy = options.degradedPolicy
    public val denyChildProcessFork: Boolean = options.denyChildProcessFork
    public val cgroupLimits: ProcessCgroupLimits? = options.cgroupLimits
    public val stdinRedirect: Redirect = redirects.stdinRedirect
    public val stdoutRedirect: Redirect = redirects.stdoutRedirect
    public val stderrRedirect: Redirect = redirects.stderrRedirect
    public val redirectErrorStream: Boolean = redirects.redirectErrorStream

    init {
        require(this.command.isNotEmpty()) { "command must not be empty" }
        val executablePath = Path.of(this.command.first())
        requireNoNul(this.command.first(), "executable")
        require(executablePath.isAbsolute) { "executable must be an absolute path: ${this.command.first()}" }
        this.command.forEachIndexed { index, arg ->
            requireNoNul(arg, "command[$index]")
        }
        requireNoNul(workingDir.toString(), "workingDir")
        require(workingDir.isAbsolute) { "workingDir must be an absolute path: $workingDir" }
        this.readOnlyPaths.forEach { validateAbsolutePath(it, "readOnlyPath") }
        this.readWritePaths.forEach { validateAbsolutePath(it, "readWritePath") }
        this.extraExecutables.forEach { validateAbsolutePath(it, "extraExecutable") }
        this.environment.forEach { (key, value) ->
            require(key.isNotEmpty()) { "environment key must not be empty" }
            require(!key.contains('=')) { "environment key must not contain '=': $key" }
            requireNoNul(key, "environment key")
            requireNoNul(value, "environment value for $key")
        }
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    public fun withPrependedArg(arg: String): ProcessSandboxSpec {
        requireNoNul(arg, "arg")
        return ProcessSandboxSpec(
            command = listOf(command.first(), arg) + command.drop(1),
            workingDir = workingDir,
            readOnlyPaths = readOnlyPaths,
            readWritePaths = readWritePaths,
            extraExecutables = extraExecutables,
            environment = environment,
            options =
                ProcessPolicyOptions(
                    includeSystemLibraries = includeSystemLibraries,
                    procAccess = procAccess,
                    networkPolicy = networkPolicy,
                    degradedPolicy = degradedPolicy,
                    denyChildProcessFork = denyChildProcessFork,
                    cgroupLimits = cgroupLimits,
                ),
            redirects =
                ProcessRedirects(
                    stdinRedirect = stdinRedirect,
                    stdoutRedirect = stdoutRedirect,
                    stderrRedirect = stderrRedirect,
                    redirectErrorStream = redirectErrorStream,
                ),
        )
    }

    @dev.mazewall.platform.lifecycle.MazewallInternal
    public fun withCompiledRules(
        readOnlyPaths: Set<Path>,
        readWritePaths: Set<Path>,
        extraExecutables: Set<Path>,
        procAccess: ProcAccess,
        networkPolicy: ProcessNetworkPolicy,
    ): ProcessSandboxSpec =
        ProcessSandboxSpec(
            command = command,
            workingDir = workingDir,
            readOnlyPaths = readOnlyPaths,
            readWritePaths = readWritePaths,
            extraExecutables = extraExecutables,
            environment = environment,
            options =
                ProcessPolicyOptions(
                    includeSystemLibraries = includeSystemLibraries,
                    procAccess = procAccess,
                    networkPolicy = networkPolicy,
                    degradedPolicy = degradedPolicy,
                    denyChildProcessFork = denyChildProcessFork,
                    cgroupLimits = cgroupLimits,
                ),
            redirects =
                ProcessRedirects(
                    stdinRedirect = stdinRedirect,
                    stdoutRedirect = stdoutRedirect,
                    stderrRedirect = stderrRedirect,
                    redirectErrorStream = redirectErrorStream,
                ),
        )

    override fun equals(other: Any?): Boolean = this === other || (other is ProcessSandboxSpec && matchesPaths(other) && matchesOptionsAndRedirects(other))

    private fun matchesPaths(other: ProcessSandboxSpec): Boolean =
        command == other.command &&
            workingDir == other.workingDir &&
            readOnlyPaths == other.readOnlyPaths &&
            readWritePaths == other.readWritePaths &&
            extraExecutables == other.extraExecutables &&
            environment == other.environment

    private fun matchesOptionsAndRedirects(other: ProcessSandboxSpec): Boolean =
        includeSystemLibraries == other.includeSystemLibraries &&
            procAccess == other.procAccess &&
            networkPolicy == other.networkPolicy &&
            degradedPolicy == other.degradedPolicy &&
            denyChildProcessFork == other.denyChildProcessFork &&
            cgroupLimits == other.cgroupLimits &&
            stdinRedirect == other.stdinRedirect &&
            stdoutRedirect == other.stdoutRedirect &&
            stderrRedirect == other.stderrRedirect &&
            redirectErrorStream == other.redirectErrorStream

    override fun hashCode(): Int =
        Objects.hash(
            command,
            workingDir,
            readOnlyPaths,
            readWritePaths,
            extraExecutables,
            environment,
            includeSystemLibraries,
            procAccess,
            networkPolicy,
            degradedPolicy,
            denyChildProcessFork,
            cgroupLimits,
            stdinRedirect,
            stdoutRedirect,
            stderrRedirect,
            redirectErrorStream,
        )

    override fun toString(): String =
        "ProcessSandboxSpec(" +
            "command=${command.firstOrNull() ?: "<empty>"}, " +
            "argCount=${(command.size - 1).coerceAtLeast(0)}, " +
            "workingDir=$workingDir, " +
            "readOnlyPaths=$readOnlyPaths, " +
            "readWritePaths=$readWritePaths, " +
            "extraExecutables=$extraExecutables, " +
            "environmentKeys=${environment.keys}, " +
            "includeSystemLibraries=$includeSystemLibraries, " +
            "procAccess=$procAccess, " +
            "networkPolicy=$networkPolicy, " +
            "degradedPolicy=$degradedPolicy, " +
            "denyChildProcessFork=$denyChildProcessFork, " +
            "cgroupLimits=${cgroupLimits?.toString() ?: "none"}, " +
            "redirectErrorStream=$redirectErrorStream" +
            ")"

    private companion object {
        fun requireNoNul(
            value: String,
            label: String,
        ) {
            require(value.indexOf('\u0000') < 0) { "$label must not contain NUL bytes" }
        }

        fun validateAbsolutePath(
            path: Path,
            label: String,
        ) {
            val raw = path.toString()
            requireNoNul(raw, label)
            require(path.isAbsolute) { "$label must be an absolute path: $path" }
        }
    }
}
