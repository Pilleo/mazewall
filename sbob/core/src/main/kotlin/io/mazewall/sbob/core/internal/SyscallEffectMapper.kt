package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.JvmEffect
import java.util.Locale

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

    internal val conservativeOpenEffects: Set<JvmEffect> =
        setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)

    private val sharedObjectPathRegex = Regex("""\.so(?:\.\d+)*$""", RegexOption.IGNORE_CASE)

    private val writeOnlyFlagNames = setOf("O_WRONLY")
    private val mutateFlagNames = setOf("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_TMPFILE")
    private val knownOpenFlagNames =
        setOf(
            "O_RDONLY",
            "O_WRONLY",
            "O_RDWR",
            "O_ACCMODE_3",
            "O_CREAT",
            "O_EXCL",
            "O_NOCTTY",
            "O_TRUNC",
            "O_APPEND",
            "O_NONBLOCK",
            "O_NDELAY",
            "O_DSYNC",
            "O_SYNC",
            "O_RSYNC",
            "O_ASYNC",
            "O_DIRECT",
            "O_LARGEFILE",
            "O_DIRECTORY",
            "O_NOFOLLOW",
            "O_NOATIME",
            "O_CLOEXEC",
            "O_PATH",
            "O_TMPFILE",
        )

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
            "fchmodat2",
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
            "mknod",
            "mknodat",
            "setxattr",
            "lsetxattr",
            "fsetxattr",
            "removexattr",
            "lremovexattr",
            "fremovexattr",
            "fallocate",
            "copy_file_range",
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
            "getxattr",
            "lgetxattr",
            "fgetxattr",
            "listxattr",
            "llistxattr",
            "flistxattr",
        )

    private val sendRecvSyscalls =
        setOf("sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg")

    internal fun isSharedObjectPath(path: String): Boolean = sharedObjectPathRegex.containsMatchIn(path)

    fun openEffectsFromBitmask(flags: Long): Set<JvmEffect> {
        if (flags < 0L) {
            return conservativeOpenEffects
        }
        val isTmpFile =
            (flags and O_TMPFILE_X86_64) == O_TMPFILE_X86_64 ||
                (flags and O_TMPFILE_AARCH64) == O_TMPFILE_AARCH64
        val hasWriteBits = (flags and O_CREAT_TRUNC_APPEND) != 0L || isTmpFile
        if ((flags and O_PATH) != 0L) {
            return if (hasWriteBits) conservativeOpenEffects else setOf(JvmEffect.JVM_EFFECT_FS_READ)
        }
        val accMode = flags and O_ACCMODE
        return if (accMode == O_ACCMODE) {
            conservativeOpenEffects
        } else {
            val isWrite = accMode == O_WRONLY || accMode == O_RDWR || hasWriteBits
            val isRead = accMode == O_RDONLY || accMode == O_RDWR
            buildOpenEffects(isRead = isRead, isWrite = isWrite)
        }
    }

    fun openEffectsFromFlagNames(flagNames: Collection<String>): Set<JvmEffect> {
        val hasUnknownOrEmpty = flagNames.isEmpty() || flagNames.any { it !in knownOpenFlagNames }
        return when {
            hasUnknownOrEmpty || "O_ACCMODE_3" in flagNames -> conservativeOpenEffects
            "O_PATH" in flagNames -> {
                val hasMutatingFlag = flagNames.any { it in mutateFlagNames && it != "O_WRONLY" && it != "O_RDWR" }
                if (hasMutatingFlag) conservativeOpenEffects else setOf(JvmEffect.JVM_EFFECT_FS_READ)
            }
            else -> {
                val isWrite = flagNames.any { it in mutateFlagNames }
                val isRead = "O_RDWR" in flagNames || flagNames.none { it in writeOnlyFlagNames }
                buildOpenEffects(isRead = isRead, isWrite = isWrite)
            }
        }
    }

    fun deriveEffects(
        syscall: String,
        openEffects: Set<JvmEffect>?,
        netProto: String? = null,
    ): Set<JvmEffect> = (deriveFsOrProcessEffects(syscall, openEffects) ?: deriveNetworkEffects(syscall, netProto)).orEmpty()

    private fun deriveFsOrProcessEffects(
        syscall: String,
        openEffects: Set<JvmEffect>?,
    ): Set<JvmEffect>? =
        when (syscall) {
            "open", "openat", "openat2" -> openEffects ?: conservativeOpenEffects
            "creat" -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            in fsWriteSyscalls -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            in fsReadSyscalls -> setOf(JvmEffect.JVM_EFFECT_FS_READ)
            "execve", "execveat" -> setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC)
            "io_uring_setup", "io_uring_enter", "io_uring_register" -> setOf(JvmEffect.JVM_EFFECT_IO_URING)
            else -> null
        }

    private fun deriveNetworkEffects(
        syscall: String,
        netProto: String?,
    ): Set<JvmEffect>? =
        when (syscall) {
            "connect" -> networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
            "bind", "listen" -> networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_BIND_LISTEN)
            "socketpair" -> socketPairEffect(netProto)
            "socket" -> if (netProto != null) networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_CONNECT_TCP) else emptySet()
            "accept", "accept4" -> setOf(JvmEffect.JVM_EFFECT_NET_ACCEPT)
            in sendRecvSyscalls -> networkEffect(netProto, JvmEffect.JVM_EFFECT_NET_DATAGRAM)
            else -> null
        }

    private fun socketPairEffect(netProto: String?): Set<JvmEffect> {
        val norm = netProto?.trim()?.lowercase(Locale.ROOT)
        return if (norm == null || norm == "unix") {
            setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET)
        } else {
            emptySet()
        }
    }

    private fun networkEffect(
        netProto: String?,
        defaultEffect: JvmEffect,
    ): Set<JvmEffect> {
        val norm = netProto?.trim()?.lowercase(Locale.ROOT)
        return when (norm) {
            null -> setOf(defaultEffect)
            "tcp", "tcp4", "tcp6" ->
                if (defaultEffect == JvmEffect.JVM_EFFECT_NET_BIND_LISTEN) {
                    setOf(JvmEffect.JVM_EFFECT_NET_BIND_LISTEN)
                } else {
                    setOf(JvmEffect.JVM_EFFECT_NET_CONNECT_TCP)
                }
            "udp", "udp4", "udp6" -> setOf(JvmEffect.JVM_EFFECT_NET_DATAGRAM)
            "unix" -> setOf(JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET)
            else -> emptySet()
        }
    }

    private fun buildOpenEffects(
        isRead: Boolean,
        isWrite: Boolean,
    ): Set<JvmEffect> =
        when {
            isRead && isWrite -> conservativeOpenEffects
            isWrite -> setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
            else -> setOf(JvmEffect.JVM_EFFECT_FS_READ)
        }
}
