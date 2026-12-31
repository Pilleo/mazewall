package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdPairOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import java.io.IOException

/**
 * Shared `posix_spawn(3)` setup helpers (close strategy selection, CLOEXEC pipe pairs,
 * best-effort descriptor cleanup) reused across `InheritedFdChildProcess` and
 * `SubprocessLauncher`.
 */
@MazewallInternal
public object PosixSpawnCore {
    /** Selects `posix_spawn_file_actions_addclosefrom_np` when available, otherwise `close_range`. */
    public fun selectCloseStrategy(
        engine: NativeEngine,
        minUnreservedFd: Int,
    ): ChildCloseStrategy =
        if (engine.subprocess.spawnCapabilities().hasAddCloseFromNp) {
            ChildCloseStrategy.CloseFrom(minUnreservedFd)
        } else {
            ChildCloseStrategy.CloseRangeUnshare(minUnreservedFd)
        }

    /** Creates a `pipe2(O_CLOEXEC)` pair returning `(readEnd, writeEnd)`. */
    public fun createPipe(
        engine: NativeEngine,
        label: String,
    ): Pair<FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>, FileDescriptor<FileDescriptorRole.Pipe, FdState.Open, FdOwnership.Owned>> =
        NativeArena.ofConfined().use { arena ->
            val pipeFds = arena.allocate(2L * Int.SIZE_BYTES, Int.SIZE_BYTES.toLong())
            engine.subprocess
                .pipe2(pipeFds, NativeConstants.O_CLOEXEC)
                .getFdPairOrThrow("pipe2($label)", FileDescriptorRole.Pipe)
        }

    /** Closes each live descriptor in [fds], ignoring [IOException] during rollback cleanup. */
    public fun closeQuietly(
        engine: NativeEngine,
        fds: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    ) {
        for (fd in fds) {
            if (fd.isLiveForIo()) {
                try {
                    fd.close(engine.fileSystem)
                } catch (_: IOException) {
                    // Best-effort cleanup of already-failing spawn descriptors.
                }
            }
        }
    }
}
