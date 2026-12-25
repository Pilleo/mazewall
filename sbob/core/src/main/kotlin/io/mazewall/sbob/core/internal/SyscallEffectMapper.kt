package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Shared syscall-to-[JvmEffect] mapper used by both `ProfileDocumentParser` and `JvmEnricherDocumentParser`.
 */
internal object SyscallEffectMapper {
    private const val O_ACCMODE = 0x3L
    private const val O_RDONLY = 0L
    private const val O_WRONLY = 1L
    private const val O_RDWR = 2L
    private const val O_PATH = 0x200000L
    private const val O_CREAT_TRUNC_APPEND = 0x640L
    private const val O_TMPFILE_X86_64 = 0x410000L
    private const val O_TMPFILE_AARCH64 = 0x404000L

    private val writeOnlyFlagNames = setOf("O_WRONLY")
    private val mutateFlagNames = setOf("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_TMPFILE")

    private val fsWriteSyscalls =
        setOf(
            "unlink",
            "unlinkat",
            "rename",
            "renameat",
            "renameat2",
            "mkdir",
            "mkdirat",
            "rmdir",
            "chmod",
            "fchmod",
            "fchmodat",
            "chown",
            "fchown",
            "fchownat",
            "lchown",
            "utime",
            "utimes",
            "utimensat",
            "link",
            "linkat",
            "symlink",
            "symlinkat",
            "truncate",
            "ftruncate",
        )

    private val fsReadSyscalls =
        setOf(
            "stat",
            "lstat",
            "fstatat",
            "newfstatat",
            "statx",
            "access",
            "faccessat",
            "faccessat2",
            "readlink",
            "readlinkat",
            "getdents",
            "getdents64",
        )

    fun openEffectsFromBitmask(flags: Long): Set<JvmEffect> {
        if ((flags and O_PATH) != 0L) {
            return setOf(JvmEffect.JVM_EFFECT_FS_READ)
        }
        val accMode = flags and O_ACCMODE
        if (accMode == O_ACCMODE) {
            return setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        val isTmpFile =
            (flags and O_TMPFILE_X86_64) == O_TMPFILE_X86_64 ||
                (flags and O_TMPFILE_AARCH64) == O_TMPFILE_AARCH64
        val isWrite = accMode == O_WRONLY || accMode == O_RDWR || (flags and O_CREAT_TRUNC_APPEND) != 0L || isTmpFile
        val isRead = accMode == O_RDONLY || accMode == O_RDWR
        return buildOpenEffects(isRead = isRead, isWrite = isWrite)
    }

    fun openEffectsFromFlagNames(flagNames: Collection<String>): Set<JvmEffect> {
        if ("O_PATH" in flagNames) {
            return setOf(JvmEffect.JVM_EFFECT_FS_READ)
        }
        if ("O_ACCMODE_3" in flagNames) {
            return setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
        val hasRdWr = "O_RDWR" in flagNames
        val hasWrOnly = flagNames.any { it in writeOnlyFlagNames }
        val isWrite = flagNames.any { it in mutateFlagNames }
        val isRead = hasRdWr || !hasWrOnly
        return buildOpenEffects(isRead = isRead, isWrite = isWrite)
    }

    fun deriveEffects(
        syscall: String,
        openEffects: Set<JvmEffect>?,
        netProto: String? = null,
    ): Set<JvmEffect> =
        when (syscall) {
            "open", "openat", "openat2" -> openEffects ?: setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            "creat" -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            in fsWriteSyscalls -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            in fsReadSyscalls -> setOf(JvmEffect.JVM_EFFECT_FS_READ)
            "connect" -> networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
            "bind", "listen" -> networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_BIND_LISTEN)
            "socket", "socketpair" -> if (netProto != null) networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP) else emptySet()
            "accept", "accept4" -> setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT)
            "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg" -> setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
            "execve", "execveat" -> setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)
            "io_uring_setup", "io_uring_enter", "io_uring_register" -> setOf(JvmEffect.JVM_EFFECT_IO_URING)
            else -> emptySet()
        }

    private fun networkEffect(
        netProto: String?,
        defaultTcpEffect: JvmEffect,
    ): Set<JvmEffect> =
        when (netProto) {
            "udp" -> setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
            "unix" -> setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET)
            else -> setOf(defaultTcpEffect)
        }

    private fun buildOpenEffects(
        isRead: Boolean,
        isWrite: Boolean,
    ): Set<JvmEffect> =
        when {
            isRead && isWrite -> setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            isWrite -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            else -> setOf(JvmEffect.JVM_EFFECT_FS_READ)
        }
}
