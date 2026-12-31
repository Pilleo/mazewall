package dev.mazewall.profiler.internal

import dev.mazewall.profiler.api.PathOperand
import java.util.Locale

/**
 * Shared syscall classification and path operand metadata for `:profiler` collectors,
 * compilers, and coverage inference.
 */
internal object ProfilerSyscallCatalog {
    private const val SECOND_AT_PATH_REGISTER = 3

    private val SYMLINK_STRACE_INDICES = intArrayOf(0, 1)
    private val SYMLINKAT_STRACE_INDICES = intArrayOf(0, 2)

    internal val FILE_SYSTEM_MUTATIONS: Set<String> =
        setOf(
            "MKDIR",
            "MKDIRAT",
            "RMDIR",
            "UNLINK",
            "UNLINKAT",
            "RENAME",
            "RENAMEAT",
            "RENAMEAT2",
            "LINK",
            "LINKAT",
            "SYMLINK",
            "SYMLINKAT",
            "CHMOD",
            "FCHMOD",
            "FCHMODAT",
            "FCHMODAT2",
            "CHOWN",
            "LCHOWN",
            "FCHOWN",
            "FCHOWNAT",
            "CREAT",
            "TRUNCATE",
            "FTRUNCATE",
            "UTIME",
            "UTIMES",
            "UTIMENSAT",
            "MKNOD",
            "MKNODAT",
        )

    internal val IO_URING_SYSCALLS: Set<String> =
        setOf(
            "IO_URING_SETUP",
            "IO_URING_ENTER",
            "IO_URING_REGISTER",
        )

    /**
     * Syscall path operand registers for live resolution and legacy-list validation.
     *
     * `SYMLINK` and `SYMLINKAT` intentionally expose only the linkpath operand here;
     * [stracePathOperandIndices] retains explicit target+linkpath extraction for strace records.
     */
    internal fun pathOperands(name: String): List<PathOperand> =
        when (name.uppercase(Locale.ROOT)) {
            "OPEN", "EXECVE", "MKDIR", "RMDIR", "CHMOD", "CHOWN", "LCHOWN", "UNLINK", "READLINK", "CHROOT", "UTIME", "UTIMES",
            "CHDIR", "TRUNCATE", "ACCESS", "STAT", "LSTAT", "CREAT", "MKNOD",
            -> listOf(PathOperand(0))
            "SYMLINK" -> listOf(PathOperand(1))
            "LINK", "RENAME" -> listOf(PathOperand(0), PathOperand(1))
            "OPENAT", "EXECVEAT", "OPENAT2", "MKDIRAT", "UNLINKAT", "FCHMODAT", "FCHMODAT2", "FCHOWNAT", "UTIMENSAT", "FSTATAT", "FSTATAT64", "STATX", "READLINKAT",
            "FACCESSAT", "FACCESSAT2", "NEWFSTATAT", "MKNODAT",
            -> listOf(PathOperand(1, 0))
            "RENAMEAT", "RENAMEAT2", "LINKAT" -> listOf(PathOperand(1, 0), PathOperand(SECOND_AT_PATH_REGISTER, 2))
            "SYMLINKAT" -> listOf(PathOperand(2, 1))
            else -> emptyList()
        }

    /**
     * Returns the strace argument indices containing quoted paths for [name].
     *
     * Preserves explicit target+linkpath extraction for `SYMLINK` and `SYMLINKAT`.
     */
    internal fun stracePathOperandIndices(name: String): IntArray =
        when (name.uppercase(Locale.ROOT)) {
            "SYMLINK" -> SYMLINK_STRACE_INDICES
            "SYMLINKAT" -> SYMLINKAT_STRACE_INDICES
            else -> pathOperands(name).map { it.register }.toIntArray()
        }
}
