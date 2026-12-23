package io.mazewall.platform.subprocess

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.ffi.networking.SupervisorSocketUtils
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.isSuccess
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.RollbackScope
import io.mazewall.platform.fd.close
import io.mazewall.platform.fd.use
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.lifecycle.OpenFlags
import io.mazewall.platform.syscall.ErrnoMapping
import java.io.IOException

@MazewallInternal
public const val MIN_SAFE_CHILD_FD: Int = 3

@MazewallInternal
public const val STDERR_FD: Int = 2

/** Mapping of a normalized child descriptor (`sourceFd >= MIN_SAFE_CHILD_FD`) to a lower child slot (`< minUnreservedFd`). */
@MazewallInternal
public data class Dup2Binding(
    val sourceFd: Int,
    val targetFd: Int,
) {
    init {
        require(targetFd >= 0) { "targetFd must be >= 0: $targetFd" }
        require(sourceFd >= MIN_SAFE_CHILD_FD) {
            "sourceFd must be >= $MIN_SAFE_CHILD_FD to avoid stdio clobber/FD_CLOEXEC hazard: $sourceFd"
        }
        require(sourceFd != targetFd) { "sourceFd ($sourceFd) must differ from targetFd ($targetFd)" }
    }
}

/** Strategy to close non-`O_CLOEXEC` descriptors above FD 2 strictly after all `adddup2` actions. */
@MazewallInternal
public sealed interface ChildCloseStrategy {
    public data class CloseFrom(
        val lowFd: Int = MIN_SAFE_CHILD_FD,
    ) : ChildCloseStrategy {
        init {
            require(lowFd >= MIN_SAFE_CHILD_FD) { "lowFd must be >= $MIN_SAFE_CHILD_FD: $lowFd" }
        }
    }

    public data class ExplicitCloses(
        val fds: List<Int>,
    ) : ChildCloseStrategy {
        init {
            require(fds.all { it >= MIN_SAFE_CHILD_FD }) { "Explicit close FDs must be >= $MIN_SAFE_CHILD_FD" }
        }
    }

    public data class CloseRangeUnshare(
        val lowFd: Int = MIN_SAFE_CHILD_FD,
    ) : ChildCloseStrategy {
        init {
            require(lowFd >= MIN_SAFE_CHILD_FD) { "lowFd must be >= $MIN_SAFE_CHILD_FD: $lowFd" }
        }
    }
}

/**
 * Ordered `posix_spawn_file_actions_t` plan.
 *
 * Guarantees `addchdir_np` and every `adddup2` action are registered **before**
 * `addclosefrom_np` or explicit `addclose` actions, and all temporary source FDs sit at
 * `>= minUnreservedFd` so child target slots `0 until minUnreservedFd` are never clobbered.
 */
@MazewallInternal
public data class SubprocessFileActionsPlan(
    val workingDir: String,
    val dup2Bindings: List<Dup2Binding>,
    val closeStrategy: ChildCloseStrategy,
    val minUnreservedFd: Int = MIN_SAFE_CHILD_FD,
) {
    init {
        require(minUnreservedFd >= MIN_SAFE_CHILD_FD) {
            "minUnreservedFd must be >= $MIN_SAFE_CHILD_FD: $minUnreservedFd"
        }
        val seenTargets = HashSet<Int>(dup2Bindings.size)
        for (binding in dup2Bindings) {
            require(binding.targetFd in 0 until minUnreservedFd) {
                "targetFd (${binding.targetFd}) must be in 0 until $minUnreservedFd"
            }
            require(seenTargets.add(binding.targetFd)) {
                "duplicate targetFd in Dup2Binding list: ${binding.targetFd}"
            }
            require(binding.sourceFd >= minUnreservedFd) {
                "sourceFd (${binding.sourceFd}) must be >= minUnreservedFd ($minUnreservedFd)"
            }
        }
        when (closeStrategy) {
            is ChildCloseStrategy.CloseFrom ->
                require(closeStrategy.lowFd >= minUnreservedFd) {
                    "CloseFrom lowFd (${closeStrategy.lowFd}) must be >= minUnreservedFd ($minUnreservedFd)"
                }
            is ChildCloseStrategy.ExplicitCloses ->
                require(closeStrategy.fds.all { it >= minUnreservedFd }) {
                    "Explicit close FDs must be >= minUnreservedFd ($minUnreservedFd)"
                }
            is ChildCloseStrategy.CloseRangeUnshare ->
                require(closeStrategy.lowFd >= minUnreservedFd) {
                    "CloseRangeUnshare lowFd (${closeStrategy.lowFd}) must be >= minUnreservedFd ($minUnreservedFd)"
                }
        }
    }

    public fun applyTo(
        engine: NativeEngine,
        arena: NativeArena,
        actions: ManagedSegment,
    ) {
        val subprocess = engine.subprocess
        val workingDirSeg = arena.allocateFrom(workingDir)
        subprocess
            .posixSpawnFileActionsAddChdirNp(actions, workingDirSeg)
            .getOrThrow("posix_spawn_file_actions_addchdir_np")
        for (binding in dup2Bindings) {
            subprocess
                .posixSpawnFileActionsAddDup2(actions, binding.sourceFd, binding.targetFd)
                .getOrThrow("posix_spawn_file_actions_adddup2")
        }
        when (closeStrategy) {
            is ChildCloseStrategy.CloseFrom ->
                subprocess
                    .posixSpawnFileActionsAddCloseFromNp(actions, closeStrategy.lowFd)
                    .getOrThrow("posix_spawn_file_actions_addclosefrom_np")
            is ChildCloseStrategy.ExplicitCloses ->
                for (fd in closeStrategy.fds) {
                    subprocess
                        .posixSpawnFileActionsAddClose(actions, fd)
                        .getOrThrow("posix_spawn_file_actions_addclose")
                }
            is ChildCloseStrategy.CloseRangeUnshare -> Unit
        }
    }
}

/**
 * Atomically normalizes [fd] to a descriptor >= [minSafeFd] (closing the original immediately
 * if duplicated) and binds the normalized descriptor to this [RollbackScope].
 */
@MazewallInternal
public fun <R : FileDescriptorRole> RollbackScope.normalizeFd(
    engine: NativeEngine,
    fd: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
    role: R,
    minSafeFd: Int = MIN_SAFE_CHILD_FD,
): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
    if (fd.value >= minSafeFd) {
        return bindFd(fd, engine.fileSystem)
    }
    val duplicated =
        bindFd(
            engine.raw
                .fcntl(fd, NativeConstants.F_DUPFD_CLOEXEC, minSafeFd.toLong())
                .getFdOrThrow("fcntl(F_DUPFD_CLOEXEC)", role),
            engine.fileSystem,
        )
    val closeResult = engine.fileSystem.close(fd)
    fd.markClosed()
    closeResult.getOrThrow("close original fd after normalize")
    return duplicated
}

/**
 * Normalizes a child descriptor so its numeric FD is `>= minSafeFd`, preventing target-slot
 * clobbering across multiple `adddup2` calls and guaranteeing `oldfd != newfd` (so `dup2`
 * clears `FD_CLOEXEC`).
 */
@MazewallInternal
public fun <R : FileDescriptorRole> normalizeChildStdioFd(
    engine: NativeEngine,
    fd: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
    role: R,
    minSafeFd: Int = MIN_SAFE_CHILD_FD,
): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
    if (fd.value >= minSafeFd) return fd
    val duplicated = engine.raw
        .fcntl(fd, NativeConstants.F_DUPFD_CLOEXEC, minSafeFd.toLong())
        .getFdOrThrow("fcntl(F_DUPFD_CLOEXEC)", role)
    return closeOriginalAfterDup(engine, fd, duplicated)
}

private fun <R : FileDescriptorRole> closeOriginalAfterDup(
    engine: NativeEngine,
    original: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
    duplicated: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
): FileDescriptor<R, FdState.Open, FdOwnership.Owned> =
    ResourceRetirement.runWithRollback(
        action = {
            original.close(engine.fileSystem)
            duplicated
        },
        rollback = { duplicated.close(engine.fileSystem) },
    )

/** Probes whether host FD [fdNum] is currently open (`fcntl(fd, F_GETFD) >= 0`). */
@MazewallInternal
public fun isHostFdOpen(
    engine: NativeEngine,
    fdNum: Int,
): Boolean = engine.raw.fcntl(FileDescriptor.generic(fdNum), NativeConstants.F_GETFD, 0L).isSuccess()

/** Probes whether [fdNum] is currently open in this process without `FD_CLOEXEC`. */
@MazewallInternal
public fun isFdMissingCloseOnExec(
    engine: NativeEngine,
    fdNum: Int,
): Boolean {
    val res = engine.raw.fcntl(FileDescriptor.generic(fdNum), NativeConstants.F_GETFD, 0L)
    return res is io.mazewall.platform.engine.LinuxNative.SyscallResult.Success &&
        (res.value and NativeConstants.FD_CLOEXEC.toLong()) == 0L
}

/** Duplicates [hostFd] into an owned descriptor with `FD_CLOEXEC` at slot `>= minSafeFd`. */
@MazewallInternal
public fun duplicateHostFdToSafeSlot(
    engine: NativeEngine,
    hostFd: Int,
    minSafeFd: Int = MIN_SAFE_CHILD_FD,
): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
    engine.raw
        .fcntl(FileDescriptor.generic(hostFd), NativeConstants.F_DUPFD_CLOEXEC, minSafeFd.toLong())
        .getFdOrThrow("fcntl($hostFd, F_DUPFD_CLOEXEC)", FileDescriptorRole.Generic)

/** Marks a descriptor `O_NONBLOCK` for Loom-safe `epoll` I/O. */
@MazewallInternal
public fun <R : FileDescriptorRole> configureNonBlockingFd(
    engine: NativeEngine,
    fd: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
) {
    FdFlags
        .setNonBlocking(engine.raw, fd, enabled = true)
        .getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
}

/** Clears `O_NONBLOCK` on a descriptor handed to a child expecting standard blocking I/O. */
@MazewallInternal
public fun <R : FileDescriptorRole> clearNonBlockingFd(
    engine: NativeEngine,
    fd: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
) {
    val flags = engine.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL)")
    if ((flags and NativeConstants.O_NONBLOCK) != 0L) {
        engine.raw
            .fcntl(fd, NativeConstants.F_SETFL, flags and NativeConstants.O_NONBLOCK.inv())
            .getOrThrow("fcntl(F_SETFL, ~O_NONBLOCK)")
    }
}

/** Marks a parent pipe end `O_NONBLOCK` for Loom-safe `epoll` I/O. */
@MazewallInternal
public fun configureNonBlockingPipeFd(
    engine: NativeEngine,
    pipeFd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
) {
    configureNonBlockingFd(engine, pipeFd)
}

/**
 * Connects a fresh blocking-ready `AF_UNIX` `SOCK_STREAM` descriptor to [socketPath] without
 * following leaf symlinks (`O_PATH | O_NOFOLLOW`) or truncating long paths over 107 bytes.
 *
 * Uses `SOCK_NONBLOCK` during `connect()` (retrying `EINTR` only) so an unresponsive listener
 * fails fast instead of pinning a Virtual Thread carrier, then clears `O_NONBLOCK` before
 * child handoff.
 */
@MazewallInternal
public fun connectUnixSocketNoFollow(
    engine: NativeEngine,
    socketPath: String,
): FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned> {
    val opathFd = openUnixSocketPathNoFollow(engine, socketPath)
    return opathFd.use(engine.fileSystem) { pinned ->
        val procFdPath = "/proc/self/fd/${pinned.value}"
        val sockFlags = NativeConstants.SOCK_STREAM or NativeConstants.SOCK_CLOEXEC or NativeConstants.SOCK_NONBLOCK
        val clientFd =
            engine.networking
                .socket(NativeConstants.AF_UNIX, sockFlags, 0)
                .getFdOrThrow("socket(AF_UNIX)", FileDescriptorRole.UnixSocket)
        ResourceRetirement.runWithRollback(
            action = {
                connectOnceViaProcFd(engine, clientFd, procFdPath, socketPath)
                clearNonBlockingFd(engine, clientFd)
                clientFd
            },
            rollback = {
                if (clientFd.isLiveForIo()) {
                    clientFd.close(engine.fileSystem)
                }
            },
        )
    }
}

private fun openUnixSocketPathNoFollow(
    engine: NativeEngine,
    socketPath: String,
): FileDescriptor<FileDescriptorRole.OPath, FdState.Open, FdOwnership.Owned> {
    val flags = OpenFlags(NativeConstants.O_PATH or NativeConstants.O_NOFOLLOW or NativeConstants.O_CLOEXEC)
    return NativeArena.ofConfined().use { arena ->
        val pathSeg = arena.allocateFrom(socketPath)
        when (val res = engine.fileSystem.open(pathSeg, flags, 0)) {
            is LinuxNative.SyscallResult.Success -> res.takeDescriptorReceipt().consume(FileDescriptorRole.OPath)
            is LinuxNative.SyscallResult.Error -> {
                val symbol = ErrnoMapping.getSymbolicName(res.errno)?.let { " ($it)" }.orEmpty()
                throw IOException("Failed to open Unix proxy socket path '$socketPath': errno=${res.errno}$symbol")
            }
        }
    }
}

private fun connectOnceViaProcFd(
    engine: NativeEngine,
    clientFd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    procFdPath: String,
    displayPath: String,
) {
    NativeArena.ofConfined().use { arena ->
        val sockaddr = SupervisorSocketUtils.setupSockAddrUn(arena, procFdPath)
        while (true) {
            when (val res = engine.networking.connect(clientFd, sockaddr.managed, SupervisorSocketUtils.SOCKADDR_UN_SIZE)) {
                is LinuxNative.SyscallResult.Success -> return
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.EINTR) continue
                    val symbol = ErrnoMapping.getSymbolicName(res.errno)?.let { " ($it)" }.orEmpty()
                    throw IOException("connect($displayPath) failed with errno=${res.errno}$symbol")
                }
            }
        }
    }
}

/**
 * Configures `posix_spawnattr_t` for a sandboxed subprocess:
 * - puts child in its own process group (`pgroup = 0`)
 * - clears inherited signal mask (`sigemptyset`)
 * - restores `SIGPIPE` default disposition (`SIG_DFL`) so HotSpot's `SIG_IGN` does not leak
 */
@MazewallInternal
public fun configureDefaultSpawnAttr(
    engine: NativeEngine,
    arena: NativeArena,
    attr: ManagedSegment,
) {
    val subprocess = engine.subprocess
    val flags = (
        NativeConstants.POSIX_SPAWN_SETPGROUP.toInt() or
            NativeConstants.POSIX_SPAWN_SETSIGMASK.toInt() or
            NativeConstants.POSIX_SPAWN_SETSIGDEF.toInt()
    ).toShort()
    subprocess.posixSpawnAttrSetFlags(attr, flags).getOrThrow("posix_spawnattr_setflags")
    subprocess.posixSpawnAttrSetPgroup(attr, 0).getOrThrow("posix_spawnattr_setpgroup")

    val sigmask = arena.allocate(Layouts.SIGSET_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
    subprocess.sigEmptySet(sigmask).getOrThrow("sigemptyset(sigmask)")
    subprocess.posixSpawnAttrSetSigmask(attr, sigmask).getOrThrow("posix_spawnattr_setsigmask")

    val sigdefault = arena.allocate(Layouts.SIGSET_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
    subprocess.sigEmptySet(sigdefault).getOrThrow("sigemptyset(sigdefault)")
    subprocess.sigAddSet(sigdefault, NativeConstants.SIGPIPE).getOrThrow("sigaddset(SIGPIPE)")
    subprocess.posixSpawnAttrSetSigdefault(attr, sigdefault).getOrThrow("posix_spawnattr_setsigdefault")
}

/** Parameters for launching one child via [SubprocessSpawnHelper]. */
@MazewallInternal
public data class SubprocessSpawnRequest(
    val engine: NativeEngine,
    val executablePath: String,
    val argvStrings: List<String>,
    val envpStrings: List<String>,
    val fileActionsPlan: SubprocessFileActionsPlan,
)

/** Allows `beforeSpawn` callbacks to append extra child-close FDs under [ChildCloseStrategy.ExplicitCloses]. */
@MazewallInternal
public fun interface ExtraChildCloseSink {
    public fun addExtraClose(fd: Int)
}

/** Thread-confined native `posix_spawn` invocation helper. */
@MazewallInternal
public object SubprocessSpawnHelper {
    private const val PID_BYTES = 4L

    public fun spawn(
        engine: NativeEngine,
        executablePath: String,
        argvStrings: List<String>,
        envpStrings: List<String>,
        fileActionsPlan: SubprocessFileActionsPlan,
    ): Int =
        spawn(
            SubprocessSpawnRequest(engine, executablePath, argvStrings, envpStrings, fileActionsPlan),
        )

    public fun spawn(
        request: SubprocessSpawnRequest,
        beforeSpawn: () -> Unit = {},
    ): Int = spawnWithCloseSink(request) { _ -> beforeSpawn() }

    public fun spawnWithCloseSink(
        request: SubprocessSpawnRequest,
        beforeSpawn: (ExtraChildCloseSink) -> Unit,
    ): Int {
        require(request.argvStrings.isNotEmpty()) { "argvStrings must include argv[0]" }
        val engine = request.engine
        NativeArena.ofConfined().use { arena ->
            val subprocess = engine.subprocess
            val attr = arena.allocate(Layouts.POSIX_SPAWNATTR_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
            val actions = arena.allocate(Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, Layouts.OPAQUE_BUFFER_ALIGNMENT)
            var attrInitialized = false
            var actionsInitialized = false
            try {
                subprocess.posixSpawnAttrInit(attr).getOrThrow("posix_spawnattr_init")
                attrInitialized = true
                configureDefaultSpawnAttr(engine, arena, attr)

                subprocess.posixSpawnFileActionsInit(actions).getOrThrow("posix_spawn_file_actions_init")
                actionsInitialized = true
                request.fileActionsPlan.applyTo(engine, arena, actions)

                val pidOut = arena.allocate(PID_BYTES, PID_BYTES)
                val pathSeg = arena.allocateFrom(request.executablePath)
                val argvSegs = request.argvStrings.map(arena::allocateFrom)
                val envpSegs = request.envpStrings.map(arena::allocateFrom)
                val argvPtrs = arena.allocatePointerArray(argvSegs)
                val envpPtrs = arena.allocatePointerArray(envpSegs)

                beforeSpawn(
                    ExtraChildCloseSink { fd ->
                        if (request.fileActionsPlan.closeStrategy is ChildCloseStrategy.ExplicitCloses &&
                            fd >= request.fileActionsPlan.minUnreservedFd
                        ) {
                            subprocess
                                .posixSpawnFileActionsAddClose(actions, fd)
                                .getOrThrow("posix_spawn_file_actions_addclose")
                        }
                    },
                )

                if (request.fileActionsPlan.closeStrategy is ChildCloseStrategy.CloseRangeUnshare) {
                    subprocess
                        .closeRange(
                            request.fileActionsPlan.closeStrategy.lowFd,
                            -1,
                            NativeConstants.CLOSE_RANGE_UNSHARE or NativeConstants.CLOSE_RANGE_CLOEXEC,
                        ).getOrThrow("close_range(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)")
                }

                when (val result = subprocess.posixSpawn(pidOut, pathSeg, actions, attr, argvPtrs, envpPtrs)) {
                    is io.mazewall.platform.engine.LinuxNative.SyscallResult.Success -> return pidOut.readInt(0L)
                    is io.mazewall.platform.engine.LinuxNative.SyscallResult.Error -> {
                        val symbol = ErrnoMapping.getSymbolicName(result.errno)?.let { " ($it)" }.orEmpty()
                        throw IOException("posix_spawn(${request.executablePath}) failed with errno=${result.errno}$symbol")
                    }
                }
            } finally {
                if (actionsInitialized) {
                    val _ = subprocess.posixSpawnFileActionsDestroy(actions)
                }
                if (attrInitialized) {
                    val _ = subprocess.posixSpawnAttrDestroy(attr)
                }
            }
        }
    }
}
