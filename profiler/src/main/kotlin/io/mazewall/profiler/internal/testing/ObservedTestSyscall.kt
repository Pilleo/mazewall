package io.mazewall.profiler.internal.testing

import io.mazewall.platform.syscall.Arch
import java.util.Locale

// @ref: docs/architecture/proposal-testing-profiler.md

internal enum class TestSyscallCategory {
    NETWORK_SOCKET,
    FILESYSTEM,
    BLOCKING_SYNC,
    SLEEP,
}

/**
 * Architecture-exact Linux UAPI syscall catalog monitored by `TestProfiler`.
 *
 * Kept inside `:profiler` so `:platform`'s `Syscall` enum stays untouched while
 * `ObservedTestSyscallOracleTest` cross-checks every entry against `<sys/syscall.h>`.
 */
internal enum class ObservedTestSyscall(
    private val amd64: Int,
    private val aarch64: Int,
    val category: TestSyscallCategory,
    private val explicitLinuxName: String? = null,
) {
    // Network & generic FD I/O
    SOCKET(41, 198, TestSyscallCategory.NETWORK_SOCKET),
    CONNECT(42, 203, TestSyscallCategory.NETWORK_SOCKET),
    ACCEPT(43, 202, TestSyscallCategory.NETWORK_SOCKET),
    ACCEPT4(288, 242, TestSyscallCategory.NETWORK_SOCKET),
    SENDTO(44, 206, TestSyscallCategory.NETWORK_SOCKET),
    RECVFROM(45, 207, TestSyscallCategory.NETWORK_SOCKET),
    SENDMSG(46, 211, TestSyscallCategory.NETWORK_SOCKET),
    RECVMSG(47, 212, TestSyscallCategory.NETWORK_SOCKET),
    READ(0, 63, TestSyscallCategory.FILESYSTEM),
    WRITE(1, 64, TestSyscallCategory.FILESYSTEM),
    READV(19, 65, TestSyscallCategory.FILESYSTEM),
    WRITEV(20, 66, TestSyscallCategory.FILESYSTEM),

    // Filesystem opens, positional I/O, metadata, durability, and mutation
    OPEN(2, -1, TestSyscallCategory.FILESYSTEM),
    OPENAT(257, 56, TestSyscallCategory.FILESYSTEM),
    OPENAT2(437, 437, TestSyscallCategory.FILESYSTEM),
    CREAT(85, -1, TestSyscallCategory.FILESYSTEM),
    PREAD64(17, 67, TestSyscallCategory.FILESYSTEM),
    PWRITE64(18, 68, TestSyscallCategory.FILESYSTEM),
    PREADV(295, 69, TestSyscallCategory.FILESYSTEM),
    PWRITEV(296, 70, TestSyscallCategory.FILESYSTEM),
    PREADV2(327, 286, TestSyscallCategory.FILESYSTEM),
    PWRITEV2(328, 287, TestSyscallCategory.FILESYSTEM),
    FSYNC(74, 82, TestSyscallCategory.FILESYSTEM),
    FDATASYNC(75, 83, TestSyscallCategory.FILESYSTEM),
    STATX(332, 291, TestSyscallCategory.FILESYSTEM),
    NEWFSTATAT(262, 79, TestSyscallCategory.FILESYSTEM, explicitLinuxName = "newfstatat"),
    UNLINK(87, -1, TestSyscallCategory.FILESYSTEM),
    UNLINKAT(263, 35, TestSyscallCategory.FILESYSTEM),

    // Blocking sync, sleep, and wait/poll syscalls
    FUTEX(202, 98, TestSyscallCategory.BLOCKING_SYNC),
    FUTEX_WAITV(449, 449, TestSyscallCategory.BLOCKING_SYNC),
    NANOSLEEP(35, 101, TestSyscallCategory.SLEEP),
    CLOCK_NANOSLEEP(230, 115, TestSyscallCategory.SLEEP),
    POLL(7, -1, TestSyscallCategory.BLOCKING_SYNC),
    PPOLL(271, 73, TestSyscallCategory.BLOCKING_SYNC),
    SELECT(23, -1, TestSyscallCategory.BLOCKING_SYNC),
    PSELECT6(270, 72, TestSyscallCategory.BLOCKING_SYNC),
    EPOLL_WAIT(232, -1, TestSyscallCategory.BLOCKING_SYNC),
    EPOLL_PWAIT(281, 22, TestSyscallCategory.BLOCKING_SYNC),
    EPOLL_PWAIT2(441, 441, TestSyscallCategory.BLOCKING_SYNC),
    ;

    val linuxName: String
        get() = explicitLinuxName ?: name.lowercase(Locale.ROOT)

    fun numberFor(arch: Arch): Int =
        when (arch) {
            Arch.AMD64 -> amd64
            Arch.AARCH64 -> aarch64
        }

    fun isWriteLike(): Boolean = this in WRITE_LIKE

    fun isReadLike(): Boolean = this in READ_LIKE

    companion object {
        private val WRITE_LIKE = setOf(WRITE, WRITEV, PWRITE64, PWRITEV, PWRITEV2, SENDTO, SENDMSG)
        private val READ_LIKE = setOf(READ, READV, PREAD64, PREADV, PREADV2, RECVFROM, RECVMSG)

        private val amd64ByNr: Map<Int, ObservedTestSyscall> =
            entries.filter { it.amd64 >= 0 }.associateBy { it.amd64 }

        private val aarch64ByNr: Map<Int, ObservedTestSyscall> =
            entries.filter { it.aarch64 >= 0 }.associateBy { it.aarch64 }

        fun byNumber(arch: Arch): Map<Int, ObservedTestSyscall> =
            when (arch) {
                Arch.AMD64 -> amd64ByNr
                Arch.AARCH64 -> aarch64ByNr
            }
    }
}
