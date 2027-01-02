@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.api.ViolationThread
import dev.mazewall.kernelhound.api.ViolationTiming
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Syscall
import java.io.IOException
import java.nio.file.DirectoryIteratorException
import java.nio.file.Files
import java.nio.file.Path

// @ref: docs/architecture/proposal-testing-profiler.md

internal data class ZeroCopyFdOperands(
    val inFd: Int?,
    val outFd: Int?,
)

internal data class ResolvedFdRole(
    val meta: ObservedFdMetadata,
    val isReadRole: Boolean,
    val isWriteRole: Boolean,
    val isUnreadableRemoteFd: Boolean = false,
)

internal class ZeroCopyFdMetadata(
    val inFdMeta: ObservedFdMetadata?,
    val outFdMeta: ObservedFdMetadata?,
    val inUnreadable: Boolean = false,
    val outUnreadable: Boolean = false,
) {
    /**
     * Returns resolved metadata entries with read/write roles, deduplicating when `inFd` and `outFd`
     * refer to the same descriptor so ownership and roundtrip accounting never double-count.
     */
    fun toRoles(): List<ResolvedFdRole> {
        val inMeta = inFdMeta
        val outMeta = outFdMeta
        return when {
            inMeta == null && outMeta == null -> emptyList()
            inMeta == null -> listOf(ResolvedFdRole(checkNotNull(outMeta), isReadRole = false, isWriteRole = true, isUnreadableRemoteFd = outUnreadable))
            outMeta == null -> listOf(ResolvedFdRole(inMeta, isReadRole = true, isWriteRole = false, isUnreadableRemoteFd = inUnreadable))
            inMeta.fd == outMeta.fd -> listOf(ResolvedFdRole(outMeta, isReadRole = true, isWriteRole = true, isUnreadableRemoteFd = inUnreadable || outUnreadable))
            else ->
                listOf(
                    ResolvedFdRole(inMeta, isReadRole = true, isWriteRole = false, isUnreadableRemoteFd = inUnreadable),
                    ResolvedFdRole(outMeta, isReadRole = false, isWriteRole = true, isUnreadableRemoteFd = outUnreadable),
                )
        }
    }

    fun toUniqueList(): List<ObservedFdMetadata> = toRoles().map { it.meta }

    fun primaryMeta(): ObservedFdMetadata? = outFdMeta ?: inFdMeta
}

/**
 * Shared inspector for zero-copy dual-FD syscalls (`sendfile`, `copy_file_range`, `splice`,
 * `vmsplice`), filesystem mutation/directory syscall classification sets, and scope-entry scans
 * for pre-existing `anon_inode:[io_uring]` descriptors (e.g. `IORING_SETUP_SQPOLL`).
 */
internal object ZeroCopySyscallInspector {
    internal const val IO_URING_ANON_INODE_PREFIX: String = "anon_inode:[io_uring]"
    private const val COPY_OUT_FD_ARG_INDEX = 2
    private const val SYNTHETIC_SYSCALL_NUMBER = -1
    private val PROC_SELF_FD: Path = Path.of("/proc/self/fd")

    private data class ArgLayout(
        val inFdArgIndex: Int?,
        val outFdArgIndex: Int,
    )

    private val ZERO_COPY_LAYOUTS: Map<Syscall, ArgLayout> =
        mapOf(
            Syscall.SENDFILE to ArgLayout(inFdArgIndex = 1, outFdArgIndex = 0),
            Syscall.COPY_FILE_RANGE to ArgLayout(inFdArgIndex = 0, outFdArgIndex = COPY_OUT_FD_ARG_INDEX),
            Syscall.SPLICE to ArgLayout(inFdArgIndex = 0, outFdArgIndex = COPY_OUT_FD_ARG_INDEX),
            Syscall.VMSPLICE to ArgLayout(inFdArgIndex = null, outFdArgIndex = 0),
        )

    internal val ZERO_COPY_SYSCALLS: Set<Syscall> = ZERO_COPY_LAYOUTS.keys

    internal val ZERO_COPY_SOCKET_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.SENDFILE,
            Syscall.SPLICE,
            Syscall.VMSPLICE,
        )

    internal val PROCESS_EXEC_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.EXECVE,
            Syscall.EXECVEAT,
        )

    internal val DUAL_PATH_DISK_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
        )

    internal val PATH_DISK_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
            Syscall.CREAT,
            Syscall.ACCESS,
            Syscall.FACCESSAT,
            Syscall.FACCESSAT2,
            Syscall.STATX,
            Syscall.FSTATAT,
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.TRUNCATE,
            Syscall.CHMOD,
            Syscall.FCHMODAT,
            Syscall.FCHMODAT2,
            Syscall.CHOWN,
            Syscall.LCHOWN,
            Syscall.FCHOWNAT,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
        )

    internal val FD_DISK_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.READ,
            Syscall.WRITE,
            Syscall.READV,
            Syscall.WRITEV,
            Syscall.PREAD64,
            Syscall.PWRITE64,
            Syscall.PREADV,
            Syscall.PWRITEV,
            Syscall.PREADV2,
            Syscall.PWRITEV2,
            Syscall.FSYNC,
            Syscall.FDATASYNC,
            Syscall.FTRUNCATE,
            Syscall.FALLOCATE,
            Syscall.FCHMOD,
            Syscall.FCHOWN,
            Syscall.GETDENTS64,
            Syscall.SENDFILE,
            Syscall.COPY_FILE_RANGE,
            Syscall.SPLICE,
            Syscall.VMSPLICE,
        )

    internal val DISK_WRITE_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.WRITE,
            Syscall.WRITEV,
            Syscall.PWRITE64,
            Syscall.PWRITEV,
            Syscall.PWRITEV2,
            Syscall.FSYNC,
            Syscall.FDATASYNC,
            Syscall.CREAT,
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.TRUNCATE,
            Syscall.FTRUNCATE,
            Syscall.FALLOCATE,
            Syscall.CHMOD,
            Syscall.FCHMOD,
            Syscall.FCHMODAT,
            Syscall.FCHMODAT2,
            Syscall.CHOWN,
            Syscall.LCHOWN,
            Syscall.FCHOWN,
            Syscall.FCHOWNAT,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            Syscall.SENDFILE,
            Syscall.COPY_FILE_RANGE,
            Syscall.SPLICE,
            Syscall.VMSPLICE,
        )

    internal val BASE_NETWORK_IO_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.CONNECT,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            Syscall.SENDTO,
            Syscall.RECVFROM,
            Syscall.SENDMSG,
            Syscall.RECVMSG,
            Syscall.SENDMMSG,
            Syscall.RECVMMSG,
            Syscall.READ,
            Syscall.WRITE,
            Syscall.READV,
            Syscall.WRITEV,
        ) + ZERO_COPY_SOCKET_SYSCALLS

    fun isZeroCopySyscall(syscall: Syscall): Boolean = syscall in ZERO_COPY_LAYOUTS

    fun fdOperandsFor(
        syscall: Syscall,
        args: LongArray,
    ): ZeroCopyFdOperands? {
        val layout = ZERO_COPY_LAYOUTS[syscall] ?: return null
        val inFd = layout.inFdArgIndex?.let { idx -> args.getOrElse(idx) { -1L }.toInt().takeIf { it >= 0 } }
        val outFd = args.getOrElse(layout.outFdArgIndex) { -1L }.toInt().takeIf { it >= 0 }
        return ZeroCopyFdOperands(inFd = inFd, outFd = outFd)
    }

    fun inspectDualFds(
        syscall: Syscall,
        args: LongArray,
        fdTable: FdDescriptorTable,
        config: FdClassifierConfig,
    ): ZeroCopyFdMetadata? {
        val operands = fdOperandsFor(syscall, args) ?: return null
        val inFd = operands.inFd
        val outFd = operands.outFd
        val inMeta = inFd?.let { fdTable.inspectMetadata(it, config) }
        val outMeta =
            when {
                outFd == null -> null
                outFd == inFd -> inMeta
                else -> fdTable.inspectMetadata(outFd, config)
            }
        return ZeroCopyFdMetadata(inFdMeta = inMeta, outFdMeta = outMeta)
    }

    /**
     * Directory FDs (`S_IFDIR`) currently surface as [FdKind.OTHER] from `FdDescriptorTable`; for
     * `getdents64(2)`, fall back to path classification so directory listings obey disk-I/O rules.
     */
    fun classifyDiskFdKind(
        syscall: Syscall,
        meta: ObservedFdMetadata?,
    ): FdKind? {
        if (meta == null) return null
        return if (syscall == Syscall.GETDENTS64 && meta.kind == FdKind.OTHER && meta.path != null) {
            FdDescriptorTable.classifyFilePath(meta.path)
        } else {
            meta.kind
        }
    }

    fun isIoUringTarget(target: String): Boolean = target.startsWith(IO_URING_ANON_INODE_PREFIX)

    fun inspectZeroCopyIfApplicable(
        ctx: InspectedNotifContext,
        classifierConfig: FdClassifierConfig,
    ): ZeroCopyFdMetadata? =
        if (isZeroCopySyscall(ctx.syscall)) {
            inspectDualFds(ctx.syscall, ctx.args, ctx.fdTable, classifierConfig)
        } else {
            null
        }

    fun readPathOperandsIfNeeded(ctx: InspectedNotifContext): Triple<String?, String?, Boolean> {
        if (ctx.syscall !in PATH_DISK_SYSCALLS) return Triple(null, null, false)
        return NativeArena.ofConfined().use { arena ->
            with(arena) {
                val tid = Tid(ctx.tid)
                Triple(
                    ctx.payloadReader.readPathOperand(tid, ctx.syscall, ctx.args),
                    ctx.payloadReader.readSecondaryPathOperand(tid, ctx.syscall, ctx.args),
                    ctx.payloadReader.hasFailClosedPathWriteIntent(tid, ctx.syscall, ctx.args),
                )
            }
        }
    }

    fun filterIoUringFds(
        fdNames: Iterable<String>,
        readLinkTarget: (String) -> String?,
    ): List<Int> =
        fdNames
            .mapNotNull { name ->
                val fd = name.toIntOrNull()?.takeIf { it >= 0 }
                val target = if (fd != null) readLinkTarget(name) else null
                if (fd != null && target != null && isIoUringTarget(target)) fd else null
            }.sorted()

    /**
     * Scans `/proc/self/fd` under [InternalSnapshotGuard] for pre-opened `io_uring` descriptors
     * (catching `IORING_SETUP_SQPOLL` rings opened before the assertion scope started).
     */
    fun scanPreExistingIoUringFds(
        fdDir: Path = PROC_SELF_FD,
        readLink: (Path) -> Path = Files::readSymbolicLink,
    ): List<Int> =
        InternalSnapshotGuard.guarded {
            val names = listFdDirNames(fdDir)
            filterIoUringFds(names) { name ->
                readFdLinkTargetOrNull(fdDir.resolve(name), readLink)
            }
        }

    fun scanPreExistingIoUringViolations(
        fdDir: Path = PROC_SELF_FD,
        readLink: (Path) -> Path = Files::readSymbolicLink,
    ): List<KernelViolation> =
        try {
            scanPreExistingIoUringFds(fdDir, readLink).map(::preExistingIoUringViolation)
        } catch (ex: DirectoryIteratorException) {
            listOf(ioUringScanFailureViolation(fdDir, ex.cause ?: ex))
        } catch (ex: IOException) {
            listOf(ioUringScanFailureViolation(fdDir, ex))
        } catch (ex: SecurityException) {
            listOf(ioUringScanFailureViolation(fdDir, ex))
        } catch (ex: UnsupportedOperationException) {
            listOf(ioUringScanFailureViolation(fdDir, ex))
        }

    fun preExistingIoUringViolation(fd: Int): KernelViolation {
        val current = Thread.currentThread()
        return KernelViolation(
            rule = ViolationRule.UNOBSERVABLE_IO_URING_BYPASS,
            syscallName = "pre-existing-io_uring",
            syscallNumber = SYNTHETIC_SYSCALL_NUMBER,
            thread =
                ViolationThread(
                    tid = 0,
                    logicalThreadId = current.threadId(),
                    threadName = current.name,
                    isVirtualThread = current.isVirtual,
                ),
            timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = false),
            fdMetadata = null,
            detail = "Pre-existing io_uring descriptor fd=$fd ($IO_URING_ANON_INODE_PREFIX) detected at scope entry; SQPOLL submissions bypass seccomp_unotify",
            stackTrace = emptyList(),
        )
    }

    private fun ioUringScanFailureViolation(
        fdDir: Path,
        cause: Throwable,
    ): KernelViolation {
        val current = Thread.currentThread()
        return KernelViolation(
            rule = ViolationRule.UNOBSERVABLE_IO_URING_BYPASS,
            syscallName = "pre-existing-io_uring-scan-failed",
            syscallNumber = SYNTHETIC_SYSCALL_NUMBER,
            thread =
                ViolationThread(
                    tid = 0,
                    logicalThreadId = current.threadId(),
                    threadName = current.name,
                    isVirtualThread = current.isVirtual,
                ),
            timing = ViolationTiming(offsetMillis = 0.0, afterScopeClose = false),
            fdMetadata = null,
            detail = "Failed to scan $fdDir for pre-existing io_uring descriptors (fail-closed): ${cause.javaClass.simpleName}: ${cause.message ?: "no detail"}",
            stackTrace = emptyList(),
        )
    }

    private fun listFdDirNames(fdDir: Path): List<String> =
        Files.newDirectoryStream(fdDir).use { stream ->
            stream.mapTo(ArrayList()) { it.fileName.toString() }
        }

    private fun readFdLinkTargetOrNull(
        linkPath: Path,
        readLink: (Path) -> Path,
    ): String? =
        try {
            readLink(linkPath).toString()
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }
}
