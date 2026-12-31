package dev.mazewall.platform.subprocess

import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readShort
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.Pid

/**
 * Race-free parent lifetime pinning via `getppid()` -> `pidfd_open(ppid, 0)` -> `getppid()`.
 *
 * Unlike `PR_SET_PDEATHSIG`, a pinned `pidfd` tracks the parent *process* (not the spawning
 * thread), so helpers spawned from ephemeral threads stay bound to the JVM process lifetime.
 * Must be called strictly before Seccomp denies `pidfd_open(2)`.
 */
@MazewallInternal
public object ParentPidfd {
    public const val OWNER_EXIT_CODE: Int = 125

    public data class PinnedParent(
        val pid: Int,
        val pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, FdOwnership.Owned>,
    ) {
        public fun isAlive(engine: NativeEngine): Boolean = isParentAlive(engine, pidfd)

        public fun close(engine: NativeEngine) {
            if (pidfd.isLiveForIo()) {
                pidfd.close(engine.fileSystem)
            }
        }
    }

    public fun pinCurrentParent(engine: NativeEngine): PinnedParent {
        val ppidBefore =
            engine.process
                .getppid()
                .getOrThrow("getppid(before pidfd)")
                .toInt()
        val pidfd =
            engine.process
                .pidfdOpen(Pid(ppidBefore), 0)
                .getFdOrThrow("pidfd_open(parent=$ppidBefore)", FileDescriptorRole.Pid)
        return ResourceRetirement.runWithRollback(
            action = {
                val ppidAfter =
                    engine.process
                        .getppid()
                        .getOrThrow("getppid(after pidfd)")
                        .toInt()
                check(ppidAfter == ppidBefore) {
                    "Parent PID changed while pinning parent pidfd: expected=$ppidBefore, actual=$ppidAfter"
                }
                PinnedParent(pid = ppidBefore, pidfd = pidfd)
            },
            rollback = {
                if (pidfd.isLiveForIo()) {
                    pidfd.close(engine.fileSystem)
                }
            },
        )
    }

    public fun pinExpectedParent(
        engine: NativeEngine,
        expectedPid: Int,
    ): PinnedParent? {
        require(expectedPid > 0) { "expectedPid must be positive: $expectedPid" }
        val ppidBefore =
            engine.process
                .getppid()
                .getOrThrow("getppid(before pidfd)")
                .toInt()
        if (ppidBefore != expectedPid) {
            return null
        }
        val pidfd =
            when (val res = engine.process.pidfdOpen(Pid(expectedPid), 0)) {
                is LinuxNative.SyscallResult.Success -> res.takeDescriptorReceipt().consume(FileDescriptorRole.Pid)
                is LinuxNative.SyscallResult.Error -> {
                    if (res.errno == NativeConstants.ESRCH) {
                        return null
                    }
                    res.throwErrno("pidfd_open(expectedParent=$expectedPid)")
                }
            }
        return ResourceRetirement.runWithRollback(
            action = {
                val ppidAfter =
                    engine.process
                        .getppid()
                        .getOrThrow("getppid(after pidfd)")
                        .toInt()
                if (ppidAfter != expectedPid) {
                    if (pidfd.isLiveForIo()) pidfd.close(engine.fileSystem)
                    null
                } else {
                    PinnedParent(pid = expectedPid, pidfd = pidfd)
                }
            },
            rollback = {
                if (pidfd.isLiveForIo()) pidfd.close(engine.fileSystem)
            },
        )
    }

    public fun isParentAlive(
        engine: NativeEngine,
        pidfd: FileDescriptor<FileDescriptorRole.Pid, FdState.Open, *>,
    ): Boolean {
        NativeArena.ofConfined().use { arena ->
            val pollFd = arena.allocate(Layouts.POLLFD)
            pollFd.writeInt(Layouts.POLLFD_FD_OFFSET, pidfd.value)
            pollFd.writeShort(Layouts.POLLFD_EVENTS_OFFSET, NativeConstants.POLLIN)
            pollFd.writeShort(Layouts.POLLFD_REVENTS_OFFSET, 0)
            while (true) {
                when (val res = engine.raw.poll(pollFd, 1L, 0)) {
                    is LinuxNative.SyscallResult.Success -> {
                        if (res.value == 0L) return true
                        val revents = pollFd.readShort(Layouts.POLLFD_REVENTS_OFFSET)
                        return revents.toInt() == 0
                    }
                    is LinuxNative.SyscallResult.Error -> {
                        if (res.errno == NativeConstants.EINTR) continue
                        res.throwErrno("poll(parent pidfd)")
                    }
                }
            }
        }
    }
}
