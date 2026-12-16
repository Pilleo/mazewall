package io.mazewall.platform.subprocess

import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.ffi.memory.readInt
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdOrThrow
import io.mazewall.platform.engine.isSuccess
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.syscall.ErrnoMapping
import java.io.IOException

internal const val MIN_SAFE_CHILD_FD: Int = 3
internal const val STDERR_FD: Int = 2

/** Mapping of a normalized child descriptor (`sourceFd >= 3`) to stdio slot `0`, `1`, or `2`. */
internal data class Dup2Binding(
    val sourceFd: Int,
    val targetFd: Int,
) {
    init {
        require(targetFd in 0..STDERR_FD) { "targetFd must be in 0..2: $targetFd" }
        require(sourceFd >= MIN_SAFE_CHILD_FD) {
            "sourceFd must be >= $MIN_SAFE_CHILD_FD to avoid stdio clobber/FD_CLOEXEC hazard: $sourceFd"
        }
    }
}

/** Strategy to close non-`O_CLOEXEC` descriptors above FD 2 strictly after all `adddup2` actions. */
internal sealed interface ChildCloseStrategy {
    data class CloseFrom(
        val lowFd: Int = MIN_SAFE_CHILD_FD,
    ) : ChildCloseStrategy {
        init {
            require(lowFd >= MIN_SAFE_CHILD_FD) { "lowFd must be >= $MIN_SAFE_CHILD_FD: $lowFd" }
        }
    }

    data class ExplicitCloses(
        val fds: List<Int>,
    ) : ChildCloseStrategy {
        init {
            require(fds.all { it >= MIN_SAFE_CHILD_FD }) { "Explicit close FDs must be >= $MIN_SAFE_CHILD_FD" }
        }
    }
}

/**
 * Ordered `posix_spawn_file_actions_t` plan.
 *
 * Guarantees `addchdir_np` and every `adddup2` action are registered **before**
 * `addclosefrom_np` or explicit `addclose` actions.
 */
internal data class SubprocessFileActionsPlan(
    val workingDir: String,
    val dup2Bindings: List<Dup2Binding>,
    val closeStrategy: ChildCloseStrategy,
) {
    fun applyTo(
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
        }
    }
}

/**
 * Normalizes a child stdio descriptor so its numeric FD is `>= 3`, preventing stdio-slot
 * clobbering across multiple `adddup2` calls and guaranteeing `oldfd != newfd` (so `dup2`
 * clears `FD_CLOEXEC`).
 */
internal fun <R : FileDescriptorRole> normalizeChildStdioFd(
    engine: NativeEngine,
    fd: FileDescriptor<R, FdState.Open, FdOwnership.Owned>,
    role: R,
): FileDescriptor<R, FdState.Open, FdOwnership.Owned> {
    if (fd.value >= MIN_SAFE_CHILD_FD) return fd
    val duplicated = engine.raw
        .fcntl(fd, NativeConstants.F_DUPFD_CLOEXEC, MIN_SAFE_CHILD_FD.toLong())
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
internal fun isHostFdOpen(
    engine: NativeEngine,
    fdNum: Int,
): Boolean = engine.raw.fcntl(FileDescriptor.generic(fdNum), NativeConstants.F_GETFD, 0L).isSuccess()

/** Probes whether [fdNum] is currently open in this process without `FD_CLOEXEC`. */
internal fun isFdMissingCloseOnExec(
    engine: NativeEngine,
    fdNum: Int,
): Boolean {
    val res = engine.raw.fcntl(FileDescriptor.generic(fdNum), NativeConstants.F_GETFD, 0L)
    return res is io.mazewall.platform.engine.LinuxNative.SyscallResult.Success &&
        (res.value and NativeConstants.FD_CLOEXEC.toLong()) == 0L
}

/** Duplicates [hostFd] into an owned descriptor with `FD_CLOEXEC` at slot `>= MIN_SAFE_CHILD_FD`. */
internal fun duplicateHostFdToSafeSlot(
    engine: NativeEngine,
    hostFd: Int,
): FileDescriptor<FileDescriptorRole.Generic, FdState.Open, FdOwnership.Owned> =
    engine.raw
        .fcntl(FileDescriptor.generic(hostFd), NativeConstants.F_DUPFD_CLOEXEC, MIN_SAFE_CHILD_FD.toLong())
        .getFdOrThrow("fcntl($hostFd, F_DUPFD_CLOEXEC)", FileDescriptorRole.Generic)

/** Marks a parent pipe end `O_NONBLOCK` for Loom-safe `epoll` I/O. */
internal fun configureNonBlockingPipeFd(
    engine: NativeEngine,
    pipeFd: FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>,
) {
    val flags = engine.raw.fcntl(pipeFd, NativeConstants.F_GETFL, 0L).getOrThrow("fcntl(F_GETFL)")
    engine.raw
        .fcntl(pipeFd, NativeConstants.F_SETFL, flags or NativeConstants.O_NONBLOCK)
        .getOrThrow("fcntl(F_SETFL, O_NONBLOCK)")
}

/**
 * Configures `posix_spawnattr_t` for a sandboxed subprocess:
 * - puts child in its own process group (`pgroup = 0`)
 * - clears inherited signal mask (`sigemptyset`)
 * - restores `SIGPIPE` default disposition (`SIG_DFL`) so HotSpot's `SIG_IGN` does not leak
 */
internal fun configureDefaultSpawnAttr(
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
internal data class SubprocessSpawnRequest(
    val engine: NativeEngine,
    val executablePath: String,
    val argvStrings: List<String>,
    val envpStrings: List<String>,
    val fileActionsPlan: SubprocessFileActionsPlan,
)

/** Allows `beforeSpawn` callbacks to append extra child-close FDs under [ChildCloseStrategy.ExplicitCloses]. */
internal fun interface ExtraChildCloseSink {
    fun addExtraClose(fd: Int)
}

/** Thread-confined native `posix_spawn` invocation helper. */
internal object SubprocessSpawnHelper {
    private const val PID_BYTES = 4L

    fun spawn(
        engine: NativeEngine,
        executablePath: String,
        argvStrings: List<String>,
        envpStrings: List<String>,
        fileActionsPlan: SubprocessFileActionsPlan,
    ): Int =
        spawn(
            SubprocessSpawnRequest(engine, executablePath, argvStrings, envpStrings, fileActionsPlan),
        )

    fun spawn(
        request: SubprocessSpawnRequest,
        beforeSpawn: () -> Unit = {},
    ): Int = spawnWithCloseSink(request) { _ -> beforeSpawn() }

    fun spawnWithCloseSink(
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
                        if (request.fileActionsPlan.closeStrategy is ChildCloseStrategy.ExplicitCloses && fd >= MIN_SAFE_CHILD_FD) {
                            subprocess
                                .posixSpawnFileActionsAddClose(actions, fd)
                                .getOrThrow("posix_spawn_file_actions_addclose")
                        }
                    },
                )

                when (val result = subprocess.posixSpawn(pidOut, pathSeg, actions, attr, argvPtrs, envpPtrs)) {
                    is io.mazewall.platform.engine.LinuxNative.SyscallResult.Success -> return pidOut.readInt(0L)
                    is io.mazewall.platform.engine.LinuxNative.SyscallResult.Error -> {
                        val symbol = ErrnoMapping.getSymbolicName(result.errno)?.let { " ($it)" }.orEmpty()
                        throw IOException("posix_spawn(${request.executablePath}) failed with errno=${result.errno}$symbol")
                    }
                }
            } finally {
                if (actionsInitialized) {
                    subprocess.posixSpawnFileActionsDestroy(actions)
                }
                if (attrInitialized) {
                    subprocess.posixSpawnAttrDestroy(attr)
                }
            }
        }
    }
}
