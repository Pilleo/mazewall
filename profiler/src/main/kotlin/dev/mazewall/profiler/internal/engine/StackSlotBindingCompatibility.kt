package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.seccomp.SeccompNotification
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.profiler.internal.stackslot.SlotBindingKind
import dev.mazewall.profiler.internal.stackslot.StackSlotSaturationStats

internal object StackSlotBindingCompatibility {
    private val OPEN_AT_SYSCALLS: Set<Syscall> = setOf(Syscall.OPENAT, Syscall.OPENAT2)
    private val OPEN_FAMILY_SYSCALLS: Set<Syscall> = setOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)
    private val UNLINK_SYSCALLS: Set<Syscall> = setOf(Syscall.UNLINK, Syscall.UNLINKAT)
    private val RENAME_SYSCALLS: Set<Syscall> = setOf(Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2)
    private val CHMOD_SYSCALLS: Set<Syscall> = setOf(Syscall.CHMOD, Syscall.FCHMOD, Syscall.FCHMODAT, Syscall.FCHMODAT2)
    private val CHOWN_SYSCALLS: Set<Syscall> = setOf(Syscall.CHOWN, Syscall.LCHOWN, Syscall.FCHOWN, Syscall.FCHOWNAT)
    private val UTIME_SYSCALLS: Set<Syscall> = setOf(Syscall.UTIME, Syscall.UTIMES, Syscall.UTIMENSAT)
    private val TRUNCATE_SYSCALLS: Set<Syscall> = setOf(Syscall.TRUNCATE, Syscall.FTRUNCATE)
    private val SOCKET_SYSCALLS: Set<Syscall> = setOf(Syscall.SOCKET, Syscall.SOCKETPAIR)
    private val COMPATIBLE_SYSCALLS_BY_BINDING: Map<SlotBindingKind, Set<Syscall>> =
        mapOf(
            SlotBindingKind.FisOpen0 to OPEN_FAMILY_SYSCALLS,
            SlotBindingKind.FosOpen0 to OPEN_FAMILY_SYSCALLS,
            SlotBindingKind.RafOpen0 to OPEN_FAMILY_SYSCALLS,
            SlotBindingKind.UfsCreateFileExclusively0 to OPEN_FAMILY_SYSCALLS,
            SlotBindingKind.Unlink0 to UNLINK_SYSCALLS,
            SlotBindingKind.Unlinkat0 to UNLINK_SYSCALLS,
            SlotBindingKind.UfsDelete0 to (UNLINK_SYSCALLS + Syscall.RMDIR),
            SlotBindingKind.Mkdir0 to setOf(Syscall.MKDIR, Syscall.MKDIRAT),
            SlotBindingKind.UfsCreateDirectory0 to setOf(Syscall.MKDIR, Syscall.MKDIRAT),
            SlotBindingKind.Rmdir0 to setOf(Syscall.RMDIR, Syscall.UNLINKAT),
            SlotBindingKind.Rename0 to RENAME_SYSCALLS,
            SlotBindingKind.Renameat0 to RENAME_SYSCALLS,
            SlotBindingKind.UfsRename0 to RENAME_SYSCALLS,
            SlotBindingKind.Chmod0 to setOf(Syscall.CHMOD, Syscall.FCHMODAT, Syscall.FCHMODAT2),
            SlotBindingKind.Fchmod0 to setOf(Syscall.FCHMOD),
            SlotBindingKind.Fchmodat0 to CHMOD_SYSCALLS,
            SlotBindingKind.UfsSetPermission0 to CHMOD_SYSCALLS,
            SlotBindingKind.UfsSetReadOnly0 to CHMOD_SYSCALLS,
            SlotBindingKind.Link0 to setOf(Syscall.LINK, Syscall.LINKAT),
            SlotBindingKind.Symlink0 to setOf(Syscall.SYMLINK, Syscall.SYMLINKAT),
            SlotBindingKind.Chown0 to CHOWN_SYSCALLS,
            SlotBindingKind.Lchown0 to CHOWN_SYSCALLS,
            SlotBindingKind.Fchown0 to setOf(Syscall.FCHOWN),
            SlotBindingKind.Futimens0 to UTIME_SYSCALLS,
            SlotBindingKind.Utimensat0 to UTIME_SYSCALLS,
            SlotBindingKind.UfsSetLastModifiedTime0 to UTIME_SYSCALLS,
            SlotBindingKind.Truncate0 to TRUNCATE_SYSCALLS,
            SlotBindingKind.RafSetLength0 to TRUNCATE_SYSCALLS,
            SlotBindingKind.NetSocket0 to SOCKET_SYSCALLS,
            SlotBindingKind.UnixDomainSocket0 to SOCKET_SYSCALLS,
            SlotBindingKind.Connect0 to setOf(Syscall.CONNECT),
            SlotBindingKind.UnixDomainConnect0 to setOf(Syscall.CONNECT),
            SlotBindingKind.Bind0 to setOf(Syscall.BIND),
            SlotBindingKind.UnixDomainBind0 to setOf(Syscall.BIND),
            SlotBindingKind.ForkAndExec to setOf(Syscall.EXECVE, Syscall.EXECVEAT),
        )

    fun isBindingCompatibleWithSyscall(
        bindingKind: SlotBindingKind,
        syscall: Syscall,
        notif: SeccompNotification,
    ): Boolean =
        when (bindingKind) {
            SlotBindingKind.Open0, SlotBindingKind.Openat0 -> isOpenBindingCompatible(bindingKind, syscall, notif)
            is SlotBindingKind.Unknown -> false
            SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
            SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
            SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
            SlotBindingKind.Chmod0, SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
            SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
            SlotBindingKind.Link0, SlotBindingKind.Symlink0, SlotBindingKind.Chown0, SlotBindingKind.Lchown0,
            SlotBindingKind.Fchown0, SlotBindingKind.Fchmod0, SlotBindingKind.Fchmodat0,
            SlotBindingKind.Futimens0, SlotBindingKind.Utimensat0, SlotBindingKind.Truncate0,
            SlotBindingKind.NetSocket0, SlotBindingKind.UnixDomainSocket0, SlotBindingKind.RafSetLength0,
            SlotBindingKind.UfsCreateFileExclusively0, SlotBindingKind.UfsDelete0,
            SlotBindingKind.UfsCreateDirectory0, SlotBindingKind.UfsRename0,
            SlotBindingKind.UfsSetPermission0, SlotBindingKind.UfsSetLastModifiedTime0,
            SlotBindingKind.UfsSetReadOnly0,
            -> COMPATIBLE_SYSCALLS_BY_BINDING[bindingKind]?.contains(syscall) == true
        }

    fun isPrimaryOperandCompatible(
        bindingKind: SlotBindingKind,
        primaryOperand: Long,
        syscall: Syscall,
        notif: SeccompNotification,
    ): Boolean =
        when (bindingKind) {
            SlotBindingKind.Open0, SlotBindingKind.Openat0 -> {
                val idx = openPathArgIndex(bindingKind, syscall)
                idx != null && primaryOperand != 0L && primaryOperand == notif.args.getOrNull(idx)
            }
            SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
            SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
            SlotBindingKind.Chmod0, SlotBindingKind.Link0, SlotBindingKind.Symlink0,
            SlotBindingKind.Chown0, SlotBindingKind.Lchown0, SlotBindingKind.Fchmodat0,
            SlotBindingKind.Utimensat0,
            -> {
                val idx = nioMutatorPathArgIndex(syscall)
                idx != null && primaryOperand != 0L && primaryOperand == notif.args.getOrNull(idx)
            }
            SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
            SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
            SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
            SlotBindingKind.Fchown0, SlotBindingKind.Fchmod0, SlotBindingKind.Futimens0,
            SlotBindingKind.Truncate0, SlotBindingKind.NetSocket0, SlotBindingKind.UnixDomainSocket0,
            SlotBindingKind.RafSetLength0, SlotBindingKind.UfsCreateFileExclusively0,
            SlotBindingKind.UfsDelete0, SlotBindingKind.UfsCreateDirectory0,
            SlotBindingKind.UfsRename0, SlotBindingKind.UfsSetPermission0,
            SlotBindingKind.UfsSetLastModifiedTime0, SlotBindingKind.UfsSetReadOnly0,
            is SlotBindingKind.Unknown,
            -> true
        }

    fun mergeSaturationStats(
        current: StackSlotSaturationStats?,
        sample: StackSlotSaturationStats,
    ): StackSlotSaturationStats =
        current?.let {
            StackSlotSaturationStats(
                slotOverflows = maxOf(it.slotOverflows, sample.slotOverflows),
                dictEntryOverflows = maxOf(it.dictEntryOverflows, sample.dictEntryOverflows),
                dictStringOverflows = maxOf(it.dictStringOverflows, sample.dictStringOverflows),
                truncatedFrames = maxOf(it.truncatedFrames, sample.truncatedFrames),
            )
        } ?: sample

    private fun openPathArgIndex(
        bindingKind: SlotBindingKind,
        syscall: Syscall,
    ): Int? =
        when (bindingKind) {
            SlotBindingKind.Open0 -> when (syscall) {
                Syscall.OPEN -> 0
                Syscall.OPENAT, Syscall.OPENAT2 -> 1
                else -> null
            }
            SlotBindingKind.Openat0 -> if (syscall in OPEN_AT_SYSCALLS) 1 else null
            SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
            SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
            SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
            SlotBindingKind.Chmod0, SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
            SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
            SlotBindingKind.Link0, SlotBindingKind.Symlink0, SlotBindingKind.Chown0, SlotBindingKind.Lchown0,
            SlotBindingKind.Fchown0, SlotBindingKind.Fchmod0, SlotBindingKind.Fchmodat0,
            SlotBindingKind.Futimens0, SlotBindingKind.Utimensat0, SlotBindingKind.Truncate0,
            SlotBindingKind.NetSocket0, SlotBindingKind.UnixDomainSocket0, SlotBindingKind.RafSetLength0,
            SlotBindingKind.UfsCreateFileExclusively0, SlotBindingKind.UfsDelete0,
            SlotBindingKind.UfsCreateDirectory0, SlotBindingKind.UfsRename0,
            SlotBindingKind.UfsSetPermission0, SlotBindingKind.UfsSetLastModifiedTime0,
            SlotBindingKind.UfsSetReadOnly0,
            is SlotBindingKind.Unknown,
            -> null
        }

    private fun isOpenBindingCompatible(
        bindingKind: SlotBindingKind,
        syscall: Syscall,
        notif: SeccompNotification,
    ): Boolean {
        val pathArgIndex = openPathArgIndex(bindingKind, syscall)
        val pathValid = pathArgIndex != null && (notif.args.getOrNull(pathArgIndex) ?: 0L) != 0L
        val dirfd = notif.args.getOrNull(0)?.toInt()
        val dirfdValid = syscall !in OPEN_AT_SYSCALLS || (dirfd != null && isDirfdCompatible(bindingKind, dirfd))
        return pathValid && dirfdValid
    }

    private fun isDirfdCompatible(
        bindingKind: SlotBindingKind,
        dirfd: Int,
    ): Boolean =
        when (bindingKind) {
            SlotBindingKind.Open0 -> dirfd == NativeConstants.AT_FDCWD
            SlotBindingKind.Openat0 -> dirfd >= 0
            SlotBindingKind.FisOpen0, SlotBindingKind.FosOpen0, SlotBindingKind.RafOpen0,
            SlotBindingKind.Unlink0, SlotBindingKind.Unlinkat0, SlotBindingKind.Mkdir0,
            SlotBindingKind.Rmdir0, SlotBindingKind.Rename0, SlotBindingKind.Renameat0,
            SlotBindingKind.Chmod0, SlotBindingKind.Connect0, SlotBindingKind.UnixDomainConnect0,
            SlotBindingKind.Bind0, SlotBindingKind.UnixDomainBind0, SlotBindingKind.ForkAndExec,
            SlotBindingKind.Link0, SlotBindingKind.Symlink0, SlotBindingKind.Chown0, SlotBindingKind.Lchown0,
            SlotBindingKind.Fchown0, SlotBindingKind.Fchmod0, SlotBindingKind.Fchmodat0,
            SlotBindingKind.Futimens0, SlotBindingKind.Utimensat0, SlotBindingKind.Truncate0,
            SlotBindingKind.NetSocket0, SlotBindingKind.UnixDomainSocket0, SlotBindingKind.RafSetLength0,
            SlotBindingKind.UfsCreateFileExclusively0, SlotBindingKind.UfsDelete0,
            SlotBindingKind.UfsCreateDirectory0, SlotBindingKind.UfsRename0,
            SlotBindingKind.UfsSetPermission0, SlotBindingKind.UfsSetLastModifiedTime0,
            SlotBindingKind.UfsSetReadOnly0,
            is SlotBindingKind.Unknown,
            -> false
        }

    private fun nioMutatorPathArgIndex(syscall: Syscall): Int? =
        when (syscall) {
            // Note: SYMLINKAT takes (target, newdirfd, linkpath), so target is args[0]!
            Syscall.UNLINK, Syscall.MKDIR, Syscall.RMDIR, Syscall.RENAME, Syscall.CHMOD,
            Syscall.LINK, Syscall.SYMLINK, Syscall.SYMLINKAT, Syscall.CHOWN, Syscall.LCHOWN,
            Syscall.UTIME, Syscall.UTIMES,
            -> 0
            Syscall.UNLINKAT, Syscall.MKDIRAT, Syscall.RENAMEAT, Syscall.RENAMEAT2,
            Syscall.FCHMODAT, Syscall.FCHMODAT2, Syscall.LINKAT, Syscall.FCHOWNAT, Syscall.UTIMENSAT,
            -> 1
            else -> null
        }
}
