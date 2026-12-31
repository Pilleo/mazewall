package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.subprocess.SubprocessLauncher
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Path

/**
 * Explicit pinning contract for a Landlock `O_PATH` descriptor rule.
 * Every rule must declare either an exact `(device, inode)` pin verified via `fstat(2)`
 * before `landlock_add_rule` or an explicit [UnpinnedDirectory].
 */
@MazewallInternal
public sealed interface PathPin {
    @MazewallInternal
    public data class Pinned(
        public val device: Long,
        public val inode: Long,
    ) : PathPin {
        init {
            require(device >= 0L) { "PathPin device must be non-negative: $device" }
            require(inode > 0L) { "PathPin inode must be positive: $inode" }
        }
    }

    @MazewallInternal
    public data object UnpinnedDirectory : PathPin
}

/**
 * Validated request to spawn a worker process with pre-exec Landlock inheritance only.
 *
 * Unlike `MazewallProcess`, this preserves the exact caller-prepared environment map so
 * portal worker launch contracts (`STRICT` empty env, `OPERATOR` markers, `INHERITED`)
 * remain verifiable before post-boot `TSYNC` Seccomp installation.
 *
 * When [inheritedFd3] is supplied, ownership transfers to [PreExecLandlockLauncher.start]: the
 * descriptor is normalized to a safe slot (`>= 4`), duplicated onto child FD 3 without
 * `FD_CLOEXEC`, and closed in the parent on both success and failure.
 */
@MazewallInternal
public class PreExecLandlockLaunchRequest(
    command: List<String>,
    public val workingDir: Path,
    readOnlyPaths: Set<Path>,
    environment: Map<String, String>,
    public val redirectErrorStream: Boolean = true,
    public val logNewExec: Boolean = false,
    readWritePaths: Set<Path> = emptySet(),
    public val inheritedFd3: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>? = null,
    extraExecutables: Set<Path> = emptySet(),
    pinnedReadOnlyPaths: Map<Path, PathPin> = emptyMap(),
) {
    public val command: List<String> = java.util.List.copyOf(command)
    public val readOnlyPaths: Set<Path> = java.util.Set.copyOf(readOnlyPaths)
    public val readWritePaths: Set<Path> = java.util.Set.copyOf(readWritePaths)
    public val extraExecutables: Set<Path> = java.util.Set.copyOf(extraExecutables)
    public val pinnedReadOnlyPaths: Map<Path, PathPin> = java.util.Map.copyOf(pinnedReadOnlyPaths)
    public val environment: Map<String, String> = java.util.Map.copyOf(environment)
    private var internalReadExecutePaths: Set<Path> = emptySet()
    public val readExecutePaths: Set<Path>
        get() = internalReadExecutePaths

    /** Returns a copy granting Landlock read+execute (never write) to immutable [paths]. */
    public fun withReadExecutePaths(paths: Set<Path>): PreExecLandlockLaunchRequest =
        PreExecLandlockLaunchRequest(
            command = command,
            workingDir = workingDir,
            readOnlyPaths = readOnlyPaths,
            environment = environment,
            redirectErrorStream = redirectErrorStream,
            logNewExec = logNewExec,
            readWritePaths = readWritePaths,
            inheritedFd3 = inheritedFd3,
            extraExecutables = extraExecutables,
            pinnedReadOnlyPaths = pinnedReadOnlyPaths,
        ).also { it.internalReadExecutePaths = java.util.Set.copyOf(paths) }

    init {
        require(this.command.isNotEmpty()) { "command must not be empty" }
    }
}

/** Spawned process handle plus kernel-observed pre-exec Landlock metadata. */
@MazewallInternal
public class PreExecLandlockLaunchResult internal constructor(
    public val process: Process,
    public val landlockAbi: Int,
    public val signalScopedByLandlock: Boolean,
) {
    /**
     * Detaches parent-side process monitoring (`pidfd` reaper) and closes stdio streams
     * without signaling the child process.
     */
    @MazewallInternal
    public fun detachMonitoringAndCloseStreams() {
        val sandboxed = process as? dev.mazewall.enforcer.subprocess.RealSandboxedProcess
        if (sandboxed != null) {
            sandboxed.detachMonitoringAndCloseStreams()
        } else {
            (process as? AutoCloseable)?.close()
        }
    }
}

/**
 * Internal pre-exec Landlock spawner shared by `:portals:runtime` without exposing
 * internal `:enforcer` or `:platform` packages across JPMS module boundaries.
 */
@MazewallInternal
@OptIn(MazewallExperimental::class)
public object PreExecLandlockLauncher {
    public fun start(request: PreExecLandlockLaunchRequest): PreExecLandlockLaunchResult {
        var canonicalPins: Map<Path, PathPin> = emptyMap()
        val spec =
            dev.mazewall.platform.fd.ResourceRetirement.runWithRollback(
                action = {
                    request.readWritePaths.forEach { path ->
                        val real = path.toRealPath()
                        require(real != real.root) { "Pre-exec Landlock refuses readWritePath at filesystem root: $path" }
                    }
                    canonicalPins = canonicalizePins(request.pinnedReadOnlyPaths, request.readOnlyPaths + request.readExecutePaths)
                    ProcessSandboxSpec(
                        command = request.command,
                        workingDir = request.workingDir,
                        readOnlyPaths = request.readOnlyPaths,
                        readWritePaths = request.readWritePaths,
                        extraExecutables = request.extraExecutables,
                        environment = request.environment,
                        options =
                            ProcessPolicyOptions(
                                includeSystemLibraries = true,
                                procAccess = ProcAccess.NONE,
                                networkPolicy = ProcessNetworkPolicy.DenyAll,
                                degradedPolicy = ProcessDegradedPolicy.STRICT,
                            ),
                        redirects =
                            ProcessRedirects(
                                stdinRedirect = Redirect.PIPE,
                                stdoutRedirect = Redirect.PIPE,
                                stderrRedirect = Redirect.PIPE,
                                redirectErrorStream = request.redirectErrorStream,
                            ),
                    )
                },
                rollback = {
                    val fd3 = request.inheritedFd3
                    if (fd3 != null && fd3.isLiveForIo()) {
                        fd3.close(
                            dev.mazewall.platform.engine.LinuxNative
                                .snapshot()
                                .fileSystem,
                        )
                    }
                },
            )
        val outcome =
            SubprocessLauncher.startLandlockOnly(
                spec = spec,
                logNewExec = request.logNewExec,
                inheritedFd3 = request.inheritedFd3,
                pinnedPaths = canonicalPins,
                readExecutePaths = request.readExecutePaths,
            )
        return PreExecLandlockLaunchResult(
            process = outcome.process,
            landlockAbi = outcome.landlockAbi,
            signalScopedByLandlock = outcome.signalScopedByLandlock,
        )
    }

    private fun canonicalizePins(
        rawPins: Map<Path, PathPin>,
        readOnlyPaths: Set<Path>,
    ): Map<Path, PathPin> {
        if (rawPins.isEmpty()) return emptyMap()
        val canonicalReadOnly = readOnlyPaths.mapTo(LinkedHashSet()) { it.toRealPath() }
        val resolved = LinkedHashMap<Path, PathPin>()
        rawPins.forEach { (path, pin) ->
            val real = path.toRealPath()
            require(real in canonicalReadOnly) {
                "Pinned path must be included in readOnlyPaths: $path"
            }
            val existing = resolved[real]
            resolved[real] =
                if (existing == null) {
                    pin
                } else {
                    dev.mazewall.landlock.mergeLandlockPathPin(real, existing, pin)
                }
        }
        return resolved
    }
}
