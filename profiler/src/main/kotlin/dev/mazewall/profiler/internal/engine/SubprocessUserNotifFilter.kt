package dev.mazewall.profiler.internal.engine

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.BpfActionGroup
import dev.mazewall.seccomp.BpfProgram
import dev.mazewall.seccomp.BpfRuleCompiler
import dev.mazewall.seccomp.BpfRuleSet
import dev.mazewall.seccomp.BpfStatus

/**
 * Pure seccomp-BPF filter compiler for `SUBPROCESS_USER_NOTIF` profiling.
 *
 * Traps filesystem opens/mutations, execs, sockets/connect/bind, and `io_uring` control syscalls
 * for userspace observation while allowing benign non-effect syscalls (`stat*`, `access*`,
 * `readlink*`, `futex`, `read`, `write`, `clone`, etc.) at zero notification overhead.
 */
internal object SubprocessUserNotifFilter {
    val TRAPPED_SYSCALLS: Set<Syscall> =
        setOf(
            // File opens
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
            Syscall.CREAT,
            // Filesystem mutations
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            Syscall.TRUNCATE,
            Syscall.FTRUNCATE,
            Syscall.CHMOD,
            Syscall.FCHMOD,
            Syscall.FCHMODAT,
            Syscall.CHOWN,
            Syscall.LCHOWN,
            Syscall.FCHOWN,
            Syscall.FCHOWNAT,
            Syscall.UTIME,
            Syscall.UTIMES,
            Syscall.UTIMENSAT,
            // Process execution
            Syscall.EXECVE,
            Syscall.EXECVEAT,
            // Networking (BIND/SOCKET/CONNECT only; io_uring handled below)
            Syscall.SOCKET,
            Syscall.CONNECT,
            Syscall.BIND,
            // Async I/O rings (mediated in collector according to SubprocessIoUringMode)
            Syscall.IO_URING_SETUP,
            Syscall.IO_URING_ENTER,
            Syscall.IO_URING_REGISTER,
        )

    fun compile(arch: Arch): BpfProgram<BpfStatus.Verified> =
        BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                defaultAction = SeccompAction.ACT_ALLOW,
                actionGroups =
                    listOf(
                        BpfActionGroup(
                            action = SeccompAction.ACT_NOTIFY,
                            syscalls = TRAPPED_SYSCALLS.toList(),
                            labelPrefix = "subprocess_notif",
                        ),
                    ),
                enforceJvmFloorDisjointness = true,
            ),
        )
}
