package io.mazewall.profiler.internal.engine

import io.mazewall.ffi.Layouts
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.seccomp.BpfProgram
import io.mazewall.seccomp.BpfStaticVerifier
import io.mazewall.seccomp.BpfStatus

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

    fun compile(arch: Arch): BpfProgram<BpfStatus.Verified> {
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        val numbers =
            TRAPPED_SYSCALLS
                .map { it.numberFor(arch) }
                .filter { it >= 0 }
                .distinct()
                .sorted()

        val notifyLabel = builder.nextLabel("notify_trap")
        val allowLabel = builder.nextLabel("allow_rest")
        builder.loadAbsolute(Layouts.SECCOMP_DATA_NR_OFFSET.toInt())
        for (nr in numbers) {
            builder.jumpIfEqual(nr, jt = notifyLabel)
        }
        builder.jumpUnconditional(allowLabel)
        builder.mark(notifyLabel)
        builder.ret(SeccompAction.ACT_NOTIFY)
        builder.mark(allowLabel)
        val program = builder.ret(SeccompAction.ACT_ALLOW).build()
        return BpfStaticVerifier.verify(program)
    }
}
