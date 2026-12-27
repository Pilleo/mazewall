package io.mazewall.platform.subprocess

import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.engine.getFdPairOrThrow
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.close
import io.mazewall.platform.lifecycle.MazewallInternal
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
