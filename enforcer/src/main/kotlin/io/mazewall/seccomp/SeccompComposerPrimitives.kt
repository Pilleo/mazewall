package io.mazewall.seccomp

import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall

/**
 * Shared Seccomp-BPF layout constants, syscall/command sets, and instruction emitters used by
 * [PortalWorkerSeccompComposer], [SealedSpawnerSeccompComposer], and [SubprocessSeccompComposer].
 *
 * Preloaded in `SubprocessLauncher.preloadPostLandlockClasses()` so no lazy classloading occurs
 * after Landlock or Seccomp activation.
 */
internal object SeccompComposerPrimitives {
    const val ARG_STRIDE_BYTES = 8
    const val ARG_HI_OFFSET_BYTES = 4
    const val CLONE_VM_FLAG = 0x00000100
    const val CLONE_VFORK_FLAG = 0x00004000
    const val CLONE_VM_VFORK_MASK = CLONE_VM_FLAG or CLONE_VFORK_FLAG
    const val CLONE_THREAD_FLAG = 0x00010000
    const val EXECVEAT_FLAGS_ARG_INDEX = 4
    private const val SENDTO_ADDR_ARG_INDEX = 4
    private const val SENDTO_ADDRLEN_ARG_INDEX = 5
    const val PROT_WRITE_FLAG = 0x02
    const val PROT_EXEC_FLAG = 0x04
    const val MAP_ANONYMOUS_FLAG = 0x20
    private const val MMAP_PROT_ARG_INDEX = 2
    private const val MMAP_FLAGS_ARG_INDEX = 3
    val SECCOMP_DATA_ARGS_OFFSET = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()

    private val PROT_EXEC_ONLY_SYSCALLS: List<Syscall> = listOf(Syscall.MPROTECT, Syscall.PKEY_MPROTECT)

    val DENIED_FCNTL_COMMANDS: List<Int> =
        listOf(
            NativeConstants.F_SETOWN,
            NativeConstants.F_SETSIG,
            NativeConstants.F_SETOWN_EX,
            NativeConstants.F_SETLEASE,
            NativeConstants.F_NOTIFY,
        )

    val DENIED_WORKER_FCNTL_COMMANDS: List<Int> =
        DENIED_FCNTL_COMMANDS +
            listOf(
                NativeConstants.F_SETLK,
                NativeConstants.F_SETLKW,
                NativeConstants.F_OFD_SETLK,
                NativeConstants.F_OFD_SETLKW,
                NativeConstants.F_SETFL,
            )

    val RESOURCE_SELF_ONLY_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.PRLIMIT64,
            Syscall.SCHED_SETAFFINITY,
            Syscall.SCHED_SETSCHEDULER,
            Syscall.SCHED_SETPARAM,
            Syscall.SCHED_SETATTR,
        )

    const val TIOCSTI = 0x5412
    const val TIOCLINUX = 0x541C

    val SAFE_PRCTL_OPTIONS: List<Int> =
        listOf(
            NativeConstants.PR_GET_DUMPABLE,
            NativeConstants.PR_SET_NAME,
            NativeConstants.PR_GET_NAME,
            NativeConstants.PR_GET_SECCOMP,
            NativeConstants.PR_SET_SECCOMP,
            NativeConstants.PR_SET_NO_NEW_PRIVS,
            NativeConstants.PR_GET_NO_NEW_PRIVS,
        )

    val DENIED_IOCTL_REQUESTS: List<Int> =
        listOf(
            NativeConstants.FIOSETOWN,
            NativeConstants.SIOCSPGRP,
            NativeConstants.FIOASYNC,
            TIOCSTI,
            TIOCLINUX,
        )

    val CROSS_PROCESS_AND_KERNEL_SURFACE_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.KCMP,
            Syscall.PROCESS_MADVISE,
            Syscall.PROCESS_MRELEASE,
            Syscall.MOVE_PAGES,
            Syscall.MIGRATE_PAGES,
            Syscall.GET_MEMPOLICY,
            Syscall.SHMGET,
            Syscall.SHMAT,
            Syscall.SHMCTL,
            Syscall.UNSHARE,
            Syscall.SETNS,
            Syscall.MOUNT,
            Syscall.UMOUNT2,
            Syscall.MOVE_MOUNT,
            Syscall.FSOPEN,
            Syscall.OPEN_TREE,
            Syscall.PIVOT_ROOT,
            Syscall.CHROOT,
            Syscall.IOPRIO_SET,
            Syscall.BPF,
            Syscall.PERF_EVENT_OPEN,
            Syscall.USERFAULTFD,
            Syscall.KEYCTL,
            Syscall.ADD_KEY,
            Syscall.REQUEST_KEY,
            Syscall.PERSONALITY,
        )

    val READ_ONLY_FS_MUTATION_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.TRUNCATE,
            Syscall.FTRUNCATE,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            Syscall.CREAT,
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
        )

    fun argLo(argIndex: Int): Int = SECCOMP_DATA_ARGS_OFFSET + argIndex * ARG_STRIDE_BYTES

    fun argHi(argIndex: Int): Int = argLo(argIndex) + ARG_HI_OFFSET_BYTES

    fun emitDeniedFcntlCommandsRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        deniedCommands: List<Int>,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.FCNTL, arch) {
            val denyLabel = nextLabel("${labelPrefix}_fcntl_deny")
            loadAbsolute(argLo(1))
            for (cmd in deniedCommands) {
                jumpIfEqual(cmd, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun emitAsyncFcntlRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.FCNTL, arch) {
            val allowLabel = nextLabel("${labelPrefix}_fcntl_allow")
            val denyLabel = nextLabel("${labelPrefix}_fcntl_deny")
            val checkSetfl = nextLabel("${labelPrefix}_fcntl_setfl")
            loadAbsolute(argHi(1))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            for (cmd in DENIED_FCNTL_COMMANDS) {
                jumpIfEqual(cmd, jt = denyLabel)
            }
            jumpIfEqual(NativeConstants.F_SETFL, jt = checkSetfl, jf = allowLabel)
            mark(checkSetfl)
            loadAbsolute(argHi(2))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(2))
            jumpIfSet(NativeConstants.O_ASYNC, jt = denyLabel, jf = allowLabel)
            mark(allowLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun emitDeniedIoctlRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.IOCTL, arch) {
            val denyLabel = nextLabel("${labelPrefix}_ioctl_deny")
            loadAbsolute(argHi(1))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            for (req in DENIED_IOCTL_REQUESTS) {
                jumpIfEqual(req, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun emitExecveatNoEmptyPathRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.EXECVEAT, arch) {
            val denyLabel = nextLabel("${labelPrefix}_execveat_deny")
            loadAbsolute(argLo(EXECVEAT_FLAGS_ARG_INDEX))
            jumpIfSet(NativeConstants.AT_EMPTY_PATH, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun emitPrctlAllowlistRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowedOptions: List<Int>,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.PRCTL, arch) {
            val allowLabel = nextLabel("${labelPrefix}_prctl_allow")
            val denyLabel = nextLabel("${labelPrefix}_prctl_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            for (option in allowedOptions) {
                jumpIfEqual(option, jt = allowLabel)
            }
            mark(denyLabel)
            deny(NativeConstants.EPERM)
            mark(allowLabel)
            allow()
        }
    }

    fun emitProtectedTargetSignalRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        targets: List<ProtectedProcessTarget>,
        labelPrefix: String,
    ) {
        val deniedKillTargets =
            buildSet {
                add(0)
                add(-1)
                targets.forEach { target ->
                    add(target.tgid)
                    add(-target.pgid)
                }
            }
        val deniedTgkillTargets = targets.mapTo(LinkedHashSet()) { it.tgid }
        builder.expect(Syscall.SETPGID, arch) {
            val denyLabel = nextLabel("${labelPrefix}_setpgid_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            jumpIfEqual(0, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.KILL, arch) {
            val denyLabel = nextLabel("${labelPrefix}_kill_deny")
            loadAbsolute(argLo(0))
            for (target in deniedKillTargets) {
                jumpIfEqual(target, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.TGKILL, arch) {
            val denyLabel = nextLabel("${labelPrefix}_tgkill_deny")
            loadAbsolute(argLo(0))
            for (tgid in deniedTgkillTargets) {
                jumpIfEqual(tgid, jt = denyLabel)
            }
            jumpIfEqual(0, jt = denyLabel)
            jumpIfSet(Int.MIN_VALUE, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun emitResourceSelfOnlyRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        checkArgHi: Boolean = true,
        labelPrefix: String,
    ) {
        for (syscall in RESOURCE_SELF_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("${labelPrefix}_${syscall.name.lowercase(java.util.Locale.ROOT)}_deny")
                if (checkArgHi) {
                    loadAbsolute(argHi(0))
                    jumpIfEqual(0, jf = denyLabel)
                }
                loadAbsolute(argLo(0))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
        builder.expect(Syscall.SETPRIORITY, arch) {
            val denyLabel = nextLabel("${labelPrefix}_setpriority_deny")
            if (checkArgHi) {
                loadAbsolute(argHi(0))
                jumpIfEqual(0, jf = denyLabel)
            }
            loadAbsolute(argLo(0))
            jumpIfEqual(NativeConstants.PRIO_PROCESS, jf = denyLabel)
            if (checkArgHi) {
                loadAbsolute(argHi(1))
                jumpIfEqual(0, jf = denyLabel)
            }
            loadAbsolute(argLo(1))
            jumpIfEqual(0, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun BpfBuilder.Active.emitRestrictedUnixSocketPair(labelPrefix: String): BpfBuilder.Terminated {
        val allowLabel = nextLabel("${labelPrefix}_socketpair_allow")
        val denyLabel = nextLabel("${labelPrefix}_socketpair_deny")
        val typeMask = (NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC).inv()

        loadAbsolute(argLo(0))
        jumpIfEqual(NativeConstants.AF_UNIX, jf = denyLabel)
        loadAbsolute(argLo(2))
        jumpIfEqual(0, jf = denyLabel)
        loadAbsolute(argLo(1))
        and(typeMask)
        jumpIfEqual(NativeConstants.SOCK_STREAM, jt = allowLabel)
        jumpIfEqual(NativeConstants.SOCK_SEQPACKET, jt = allowLabel, jf = denyLabel)

        mark(allowLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
    }

    fun BpfBuilder.Active.emitTcpConnectSocketRule(
        allowUnix: Boolean,
        labelPrefix: String,
    ): BpfBuilder.Terminated {
        val denyLabel = nextLabel("${labelPrefix}_socket_tcp_deny")
        val allowLabel = nextLabel("${labelPrefix}_socket_tcp_allow")
        val inetCheckLabel = nextLabel("${labelPrefix}_socket_tcp_inet")
        val typeMask = (NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC).inv()

        loadAbsolute(argLo(0))
        if (allowUnix) {
            jumpIfEqual(NativeConstants.AF_UNIX, jt = allowLabel)
        }
        jumpIfEqual(NativeConstants.AF_INET, jt = inetCheckLabel)
        jumpIfEqual(NativeConstants.AF_INET6, jt = inetCheckLabel, jf = denyLabel)

        mark(inetCheckLabel)
        loadAbsolute(argLo(1))
        and(typeMask)
        jumpIfEqual(NativeConstants.SOCK_STREAM, jf = denyLabel)

        loadAbsolute(argLo(2))
        jumpIfEqual(0, jt = allowLabel)
        jumpIfEqual(NativeConstants.IPPROTO_TCP, jt = allowLabel, jf = denyLabel)

        mark(allowLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
    }

    fun emitWxMemoryProtectionRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowDynamicSharedLibs: Boolean,
        labelPrefix: String,
    ) {
        for (syscall in PROT_EXEC_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("${labelPrefix}_${syscall.name.lowercase(java.util.Locale.ROOT)}_deny")
                loadAbsolute(argHi(MMAP_PROT_ARG_INDEX))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(MMAP_PROT_ARG_INDEX))
                jumpIfSet(PROT_EXEC_FLAG, jt = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
        builder.expect(Syscall.MMAP, arch) {
            val allowLabel = nextLabel("${labelPrefix}_mmap_allow")
            val denyLabel = nextLabel("${labelPrefix}_mmap_deny")
            loadAbsolute(argHi(MMAP_PROT_ARG_INDEX))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(MMAP_PROT_ARG_INDEX))
            jumpIfSet(PROT_EXEC_FLAG, jf = allowLabel)
            if (!allowDynamicSharedLibs) {
                jumpUnconditional(denyLabel)
            } else {
                jumpIfSet(PROT_WRITE_FLAG, jt = denyLabel)
                loadAbsolute(argHi(MMAP_FLAGS_ARG_INDEX))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(MMAP_FLAGS_ARG_INDEX))
                jumpIfSet(MAP_ANONYMOUS_FLAG, jt = denyLabel, jf = allowLabel)
            }
            mark(allowLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    fun resourceSelfOnlyCustomRules(labelPrefix: String): List<BpfCustomRule> =
        RESOURCE_SELF_ONLY_SYSCALLS.map { syscall ->
            BpfCustomRule(
                syscalls = listOf(syscall),
                label = "${labelPrefix}_${syscall.name.lowercase(java.util.Locale.ROOT)}",
            ) {
                val denyLabel = nextLabel("${labelPrefix}_${syscall.name.lowercase(java.util.Locale.ROOT)}_deny")
                loadAbsolute(argHi(0))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(0))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        } +
            BpfCustomRule(
                syscalls = listOf(Syscall.SETPRIORITY),
                label = "${labelPrefix}_setpriority",
            ) {
                val denyLabel = nextLabel("${labelPrefix}_setpriority_deny")
                loadAbsolute(argHi(0))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(0))
                jumpIfEqual(NativeConstants.PRIO_PROCESS, jf = denyLabel)
                loadAbsolute(argHi(1))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(1))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }

    fun protectedTargetSignalCustomRules(
        targets: List<ProtectedProcessTarget>,
        labelPrefix: String,
    ): List<BpfCustomRule> {
        val deniedKillTargets =
            buildSet {
                add(0)
                add(-1)
                targets.forEach { target ->
                    add(target.tgid)
                    add(-target.pgid)
                }
            }
        val deniedTgkillTargets = targets.mapTo(LinkedHashSet()) { it.tgid }
        return listOf(
            BpfCustomRule(syscalls = listOf(Syscall.SETPGID), label = "${labelPrefix}_setpgid") {
                val denyLabel = nextLabel("${labelPrefix}_setpgid_deny")
                loadAbsolute(argLo(0))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(1))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            },
            BpfCustomRule(syscalls = listOf(Syscall.KILL), label = "${labelPrefix}_kill") {
                val denyLabel = nextLabel("${labelPrefix}_kill_deny")
                loadAbsolute(argLo(0))
                for (target in deniedKillTargets) {
                    jumpIfEqual(target, jt = denyLabel)
                }
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            },
            BpfCustomRule(syscalls = listOf(Syscall.TGKILL), label = "${labelPrefix}_tgkill") {
                val denyLabel = nextLabel("${labelPrefix}_tgkill_deny")
                loadAbsolute(argLo(0))
                for (tgid in deniedTgkillTargets) {
                    jumpIfEqual(tgid, jt = denyLabel)
                }
                jumpIfEqual(0, jt = denyLabel)
                jumpIfSet(Int.MIN_VALUE, jt = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            },
        )
    }

    fun prctlAllowlistCustomRule(
        allowedOptions: List<Int>,
        labelPrefix: String,
    ): BpfCustomRule =
        BpfCustomRule(syscalls = listOf(Syscall.PRCTL), label = "${labelPrefix}_prctl") {
            val allowLabel = nextLabel("${labelPrefix}_prctl_allow")
            val denyLabel = nextLabel("${labelPrefix}_prctl_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            for (option in allowedOptions) {
                jumpIfEqual(option, jt = allowLabel)
            }
            mark(denyLabel)
            deny(NativeConstants.EPERM)
            mark(allowLabel)
            allow()
        }

    fun asyncFcntlCustomRule(labelPrefix: String): BpfCustomRule =
        BpfCustomRule(syscalls = listOf(Syscall.FCNTL), label = "${labelPrefix}_fcntl") {
            val allowLabel = nextLabel("${labelPrefix}_fcntl_allow")
            val denyLabel = nextLabel("${labelPrefix}_fcntl_deny")
            val checkSetfl = nextLabel("${labelPrefix}_fcntl_setfl")
            loadAbsolute(argHi(1))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            for (cmd in DENIED_FCNTL_COMMANDS) {
                jumpIfEqual(cmd, jt = denyLabel)
            }
            jumpIfEqual(NativeConstants.F_SETFL, jt = checkSetfl, jf = allowLabel)
            mark(checkSetfl)
            loadAbsolute(argHi(2))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(2))
            jumpIfSet(NativeConstants.O_ASYNC, jt = denyLabel, jf = allowLabel)
            mark(allowLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }

    fun deniedIoctlCustomRule(labelPrefix: String): BpfCustomRule =
        BpfCustomRule(syscalls = listOf(Syscall.IOCTL), label = "${labelPrefix}_ioctl") {
            val denyLabel = nextLabel("${labelPrefix}_ioctl_deny")
            loadAbsolute(argHi(1))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            for (req in DENIED_IOCTL_REQUESTS) {
                jumpIfEqual(req, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }

    fun sendtoNullAddrOnlyCustomRule(labelPrefix: String): BpfCustomRule =
        BpfCustomRule(syscalls = listOf(Syscall.SENDTO), label = "${labelPrefix}_sendto") {
            val denyLabel = nextLabel("${labelPrefix}_sendto_addr_deny")
            loadAbsolute(argLo(SENDTO_ADDR_ARG_INDEX))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argHi(SENDTO_ADDR_ARG_INDEX))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(SENDTO_ADDRLEN_ARG_INDEX))
            jumpIfEqual(0, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }

    fun execveatNoEmptyPathCustomRule(labelPrefix: String): BpfCustomRule =
        BpfCustomRule(syscalls = listOf(Syscall.EXECVEAT), label = "${labelPrefix}_execveat") {
            val denyLabel = nextLabel("${labelPrefix}_execveat_deny")
            loadAbsolute(argLo(EXECVEAT_FLAGS_ARG_INDEX))
            jumpIfSet(NativeConstants.AT_EMPTY_PATH, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }

    fun wxMemoryProtectionCustomRules(
        allowDynamicSharedLibs: Boolean,
        labelPrefix: String,
    ): List<BpfCustomRule> =
        PROT_EXEC_ONLY_SYSCALLS.map { syscall ->
            BpfCustomRule(
                syscalls = listOf(syscall),
                label = "${labelPrefix}_${syscall.name.lowercase(java.util.Locale.ROOT)}",
            ) {
                val denyLabel = nextLabel("${labelPrefix}_${syscall.name.lowercase(java.util.Locale.ROOT)}_deny")
                loadAbsolute(argHi(MMAP_PROT_ARG_INDEX))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(MMAP_PROT_ARG_INDEX))
                jumpIfSet(PROT_EXEC_FLAG, jt = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        } +
            BpfCustomRule(syscalls = listOf(Syscall.MMAP), label = "${labelPrefix}_mmap") {
                val allowLabel = nextLabel("${labelPrefix}_mmap_allow")
                val denyLabel = nextLabel("${labelPrefix}_mmap_deny")
                loadAbsolute(argHi(MMAP_PROT_ARG_INDEX))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(MMAP_PROT_ARG_INDEX))
                jumpIfSet(PROT_EXEC_FLAG, jf = allowLabel)
                if (!allowDynamicSharedLibs) {
                    jumpUnconditional(denyLabel)
                } else {
                    jumpIfSet(PROT_WRITE_FLAG, jt = denyLabel)
                    loadAbsolute(argHi(MMAP_FLAGS_ARG_INDEX))
                    jumpIfEqual(0, jf = denyLabel)
                    loadAbsolute(argLo(MMAP_FLAGS_ARG_INDEX))
                    jumpIfSet(MAP_ANONYMOUS_FLAG, jt = denyLabel, jf = allowLabel)
                }
                mark(allowLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }

    fun emitUnconditionalEpermDenylist(
        builder: BpfBuilder.Active,
        arch: Arch,
        syscalls: List<Syscall>,
        labelPrefix: String,
        extraNrs: List<Int> = emptyList(),
        criticalOverlapMessagePrefix: String? = null,
    ) {
        val nrs =
            (syscalls.map { it.numberFor(arch) } + extraNrs)
                .filter { it >= 0 }
                .distinct()
                .sorted()
        if (criticalOverlapMessagePrefix != null) {
            val critical = BpfFilter.getJvmCriticalNrs(arch)
            require(nrs.none { it in critical }) {
                "$criticalOverlapMessagePrefix: ${nrs.filter { it in critical }}"
            }
        }
        BpfRuleCompiler.emitChunkedGroup(
            builder = builder,
            nrs = nrs,
            action = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
            labelPrefix = labelPrefix,
        )
    }
}
