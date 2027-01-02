package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall

// @ref: docs/architecture/proposal-testing-profiler.md

internal enum class TestSyscallCategory {
    NETWORK_SOCKET,
    FILESYSTEM,
    PROCESS_EXEC,
    BLOCKING_SYNC,
    SLEEP,
    IO_URING,
}

/**
 * `KernelHound`-specific subset and classification over `:platform`'s canonical [Syscall] enum.
 *
 * Syscall numbers and Linux names live solely in [Syscall] and are cross-checked against
 * `<sys/syscall.h>` by `CAbiLayoutOracleTest`.
 */
internal object TestSyscallCatalog {
    private val categories: Map<Syscall, TestSyscallCategory> =
        mapOf(
            // Process execution
            Syscall.EXECVE to TestSyscallCategory.PROCESS_EXEC,
            Syscall.EXECVEAT to TestSyscallCategory.PROCESS_EXEC,
            // Network & generic FD I/O
            Syscall.SOCKET to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.SOCKETPAIR to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.CONNECT to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.BIND to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.LISTEN to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.ACCEPT to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.ACCEPT4 to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.SENDTO to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.RECVFROM to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.SENDMSG to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.RECVMSG to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.SENDMMSG to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.RECVMMSG to TestSyscallCategory.NETWORK_SOCKET,
            Syscall.READ to TestSyscallCategory.FILESYSTEM,
            Syscall.WRITE to TestSyscallCategory.FILESYSTEM,
            Syscall.READV to TestSyscallCategory.FILESYSTEM,
            Syscall.WRITEV to TestSyscallCategory.FILESYSTEM,
            // Filesystem opens, positional I/O, metadata, durability, and mutation
            Syscall.OPEN to TestSyscallCategory.FILESYSTEM,
            Syscall.OPENAT to TestSyscallCategory.FILESYSTEM,
            Syscall.OPENAT2 to TestSyscallCategory.FILESYSTEM,
            Syscall.CREAT to TestSyscallCategory.FILESYSTEM,
            Syscall.ACCESS to TestSyscallCategory.FILESYSTEM,
            Syscall.FACCESSAT to TestSyscallCategory.FILESYSTEM,
            Syscall.FACCESSAT2 to TestSyscallCategory.FILESYSTEM,
            Syscall.PREAD64 to TestSyscallCategory.FILESYSTEM,
            Syscall.PWRITE64 to TestSyscallCategory.FILESYSTEM,
            Syscall.PREADV to TestSyscallCategory.FILESYSTEM,
            Syscall.PWRITEV to TestSyscallCategory.FILESYSTEM,
            Syscall.PREADV2 to TestSyscallCategory.FILESYSTEM,
            Syscall.PWRITEV2 to TestSyscallCategory.FILESYSTEM,
            Syscall.FSYNC to TestSyscallCategory.FILESYSTEM,
            Syscall.FDATASYNC to TestSyscallCategory.FILESYSTEM,
            Syscall.STATX to TestSyscallCategory.FILESYSTEM,
            Syscall.FSTATAT to TestSyscallCategory.FILESYSTEM,
            Syscall.UNLINK to TestSyscallCategory.FILESYSTEM,
            Syscall.UNLINKAT to TestSyscallCategory.FILESYSTEM,
            Syscall.SENDFILE to TestSyscallCategory.FILESYSTEM,
            Syscall.COPY_FILE_RANGE to TestSyscallCategory.FILESYSTEM,
            Syscall.SPLICE to TestSyscallCategory.FILESYSTEM,
            Syscall.VMSPLICE to TestSyscallCategory.FILESYSTEM,
            Syscall.RENAME to TestSyscallCategory.FILESYSTEM,
            Syscall.RENAMEAT to TestSyscallCategory.FILESYSTEM,
            Syscall.RENAMEAT2 to TestSyscallCategory.FILESYSTEM,
            Syscall.MKDIR to TestSyscallCategory.FILESYSTEM,
            Syscall.MKDIRAT to TestSyscallCategory.FILESYSTEM,
            Syscall.RMDIR to TestSyscallCategory.FILESYSTEM,
            Syscall.TRUNCATE to TestSyscallCategory.FILESYSTEM,
            Syscall.FTRUNCATE to TestSyscallCategory.FILESYSTEM,
            Syscall.FALLOCATE to TestSyscallCategory.FILESYSTEM,
            Syscall.CHMOD to TestSyscallCategory.FILESYSTEM,
            Syscall.FCHMOD to TestSyscallCategory.FILESYSTEM,
            Syscall.FCHMODAT to TestSyscallCategory.FILESYSTEM,
            Syscall.FCHMODAT2 to TestSyscallCategory.FILESYSTEM,
            Syscall.CHOWN to TestSyscallCategory.FILESYSTEM,
            Syscall.LCHOWN to TestSyscallCategory.FILESYSTEM,
            Syscall.FCHOWN to TestSyscallCategory.FILESYSTEM,
            Syscall.FCHOWNAT to TestSyscallCategory.FILESYSTEM,
            Syscall.LINK to TestSyscallCategory.FILESYSTEM,
            Syscall.LINKAT to TestSyscallCategory.FILESYSTEM,
            Syscall.SYMLINK to TestSyscallCategory.FILESYSTEM,
            Syscall.SYMLINKAT to TestSyscallCategory.FILESYSTEM,
            Syscall.GETDENTS64 to TestSyscallCategory.FILESYSTEM,
            Syscall.MMAP to TestSyscallCategory.FILESYSTEM,
            // io_uring blind-spot detection
            Syscall.IO_URING_SETUP to TestSyscallCategory.IO_URING,
            Syscall.IO_URING_ENTER to TestSyscallCategory.IO_URING,
            Syscall.IO_URING_REGISTER to TestSyscallCategory.IO_URING,
            // Blocking sync, sleep, and wait/poll syscalls
            Syscall.FUTEX to TestSyscallCategory.BLOCKING_SYNC,
            Syscall.FUTEX_WAITV to TestSyscallCategory.BLOCKING_SYNC,
            Syscall.NANOSLEEP to TestSyscallCategory.SLEEP,
            Syscall.CLOCK_NANOSLEEP to TestSyscallCategory.SLEEP,
            Syscall.POLL to TestSyscallCategory.BLOCKING_SYNC,
            Syscall.PPOLL to TestSyscallCategory.BLOCKING_SYNC,
            Syscall.SELECT to TestSyscallCategory.BLOCKING_SYNC,
            Syscall.PSELECT6 to TestSyscallCategory.BLOCKING_SYNC,
        )

    private val WRITE_LIKE: Set<Syscall> =
        setOf(
            Syscall.WRITE,
            Syscall.WRITEV,
            Syscall.PWRITE64,
            Syscall.PWRITEV,
            Syscall.PWRITEV2,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
            Syscall.SENDFILE,
            Syscall.COPY_FILE_RANGE,
            Syscall.SPLICE,
            Syscall.VMSPLICE,
            Syscall.FTRUNCATE,
            Syscall.FALLOCATE,
            Syscall.FCHMOD,
            Syscall.FCHOWN,
        )

    private val READ_LIKE: Set<Syscall> =
        setOf(
            Syscall.READ,
            Syscall.READV,
            Syscall.PREAD64,
            Syscall.PREADV,
            Syscall.PREADV2,
            Syscall.RECVFROM,
            Syscall.RECVMSG,
            Syscall.RECVMMSG,
        )

    val monitored: Set<Syscall> = categories.keys

    private val amd64ByNr: Map<Int, Syscall> =
        monitored.filter { it.numberFor(Arch.AMD64) >= 0 }.associateBy { it.numberFor(Arch.AMD64) }

    private val aarch64ByNr: Map<Int, Syscall> =
        monitored.filter { it.numberFor(Arch.AARCH64) >= 0 }.associateBy { it.numberFor(Arch.AARCH64) }

    fun categoryOf(syscall: Syscall): TestSyscallCategory = requireNotNull(categories[syscall]) { "Syscall $syscall is not in TestSyscallCatalog" }

    fun isWriteLike(syscall: Syscall): Boolean = syscall in WRITE_LIKE

    fun isReadLike(syscall: Syscall): Boolean = syscall in READ_LIKE

    fun byNumber(arch: Arch): Map<Int, Syscall> =
        when (arch) {
            Arch.AMD64 -> amd64ByNr
            Arch.AARCH64 -> aarch64ByNr
        }
}
