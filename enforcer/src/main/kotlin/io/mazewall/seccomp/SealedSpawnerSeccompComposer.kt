package io.mazewall.seccomp

import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall

/**
 * Compiles the Layer 1 process-wide Seccomp-BPF filter installed via `SECCOMP_FILTER_FLAG_TSYNC`
 * by a pure-JVM (`-Xint`) [io.mazewall.enforcer.api.SealedProcessSpawner] helper after kernel boot
 * and `PR_SET_DUMPABLE = 0`.
 *
 * Stacked beneath child Layer 2 (`SubprocessSeccompComposer`), so permissions required for helper
 * operation (`posix_spawn` + `execve`, `seccomp(2)`, `landlock_*`, `SCM_RIGHTS` on FD 3) remain
 * restricted at the child layer unless also allowed by the child's per-entry policy.
 */
internal object SealedSpawnerSeccompComposer {
    private const val ARG_STRIDE_BYTES = 8
    private const val ARG_HI_OFFSET_BYTES = 4
    private const val PROT_WRITE_FLAG = 0x02
    private const val PROT_EXEC_FLAG = 0x04
    private const val MAP_ANONYMOUS_FLAG = 0x20
    private const val CLONE_VM_FLAG = 0x00000100
    private const val CLONE_VFORK_FLAG = 0x00004000
    private const val CLONE_VM_VFORK_MASK = CLONE_VM_FLAG or CLONE_VFORK_FLAG
    private const val CLONE_THREAD_FLAG = 0x00010000
    private const val MMAP_PROT_ARG_INDEX = 2
    private const val MMAP_FLAGS_ARG_INDEX = 3
    private const val EXECVEAT_FLAGS_ARG_INDEX = 4
    private val SECCOMP_DATA_ARGS_OFFSET = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()

    private val SAFE_HELPER_PRCTL_OPTIONS: List<Int> =
        listOf(
            NativeConstants.PR_GET_DUMPABLE,
            NativeConstants.PR_SET_NAME,
            NativeConstants.PR_GET_NAME,
            NativeConstants.PR_GET_SECCOMP,
            NativeConstants.PR_SET_SECCOMP,
            NativeConstants.PR_SET_NO_NEW_PRIVS,
            NativeConstants.PR_GET_NO_NEW_PRIVS,
        )

    private val DENIED_FCNTL_COMMANDS: List<Int> =
        listOf(
            NativeConstants.F_SETOWN,
            NativeConstants.F_SETSIG,
            NativeConstants.F_SETOWN_EX,
            NativeConstants.F_SETLEASE,
            NativeConstants.F_NOTIFY,
        )

    private val DENIED_IOCTL_REQUESTS: List<Int> =
        listOf(
            NativeConstants.FIOSETOWN,
            NativeConstants.SIOCSPGRP,
            NativeConstants.FIOASYNC,
        )

    private val RESOURCE_SELF_ONLY_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.PRLIMIT64,
            Syscall.SCHED_SETAFFINITY,
            Syscall.SCHED_SETSCHEDULER,
            Syscall.SCHED_SETPARAM,
            Syscall.SCHED_SETATTR,
        )

    private val PROT_EXEC_ONLY_SYSCALLS: List<Syscall> = listOf(Syscall.MPROTECT, Syscall.PKEY_MPROTECT)

    private val UNCONDITIONAL_EPERM_SYSCALLS: List<Syscall> =
        listOf(
            // Socket server / datagram fan-out disabled in helper
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            Syscall.SENDMMSG,
            Syscall.RECVMMSG,
            // Cross-process memory & FD inspection
            Syscall.PTRACE,
            Syscall.PROCESS_VM_READV,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_GETFD,
            Syscall.KCMP,
            Syscall.PROCESS_MADVISE,
            Syscall.PROCESS_MRELEASE,
            Syscall.MOVE_PAGES,
            Syscall.MIGRATE_PAGES,
            Syscall.GET_MEMPOLICY,
            Syscall.SHMGET,
            Syscall.SHMAT,
            Syscall.SHMCTL,
            // Fileless ELF & kernel attack surface
            Syscall.MEMFD_CREATE,
            Syscall.MEMFD_SECRET,
            Syscall.IO_URING_SETUP,
            Syscall.IO_URING_ENTER,
            Syscall.IO_URING_REGISTER,
            Syscall.BPF,
            Syscall.PERF_EVENT_OPEN,
            Syscall.USERFAULTFD,
            Syscall.KEYCTL,
            Syscall.ADD_KEY,
            Syscall.REQUEST_KEY,
            // Namespaces, mounts & arbitrary session/signal fan-out
            Syscall.UNSHARE,
            Syscall.SETNS,
            Syscall.MOUNT,
            Syscall.UMOUNT2,
            Syscall.MOVE_MOUNT,
            Syscall.FSOPEN,
            Syscall.OPEN_TREE,
            Syscall.PIVOT_ROOT,
            Syscall.CHROOT,
            Syscall.SETSID,
            Syscall.TKILL,
            Syscall.RT_SIGQUEUEINFO,
            Syscall.RT_TGSIGQUEUEINFO,
            Syscall.IOPRIO_SET,
        )

    fun compile(
        arch: Arch,
        hostTarget: ProtectedProcessTarget,
        allowTcpConnect: Boolean,
        allowDynamicSharedLibs: Boolean,
        allowChildFork: Boolean,
    ): BpfProgram<BpfStatus.Verified> {
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitCloneAndExecRules(builder, arch, allowChildFork)
        emitPrctlAndMemoryWxRules(builder, arch, allowDynamicSharedLibs)
        emitHostSignalProtectionRules(builder, arch, hostTarget)
        emitAsyncSignalAndResourceRules(builder, arch)
        emitSocketRules(builder, arch, allowTcpConnect)
        emitUnconditionalDenylist(builder, arch, allowChildFork)

        val program = builder.ret(SeccompAction.ACT_ALLOW).build()
        return BpfStaticVerifier.verify(program)
    }

    private fun emitCloneAndExecRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowChildFork: Boolean,
    ) {
        builder.expect(Syscall.CLONE3, arch) { deny(NativeConstants.ENOSYS) }
        builder.expect(Syscall.CLONE, arch) {
            val allowLabel = nextLabel("helper_clone_allow")
            val denyLabel = nextLabel("helper_clone_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
            if (allowChildFork) {
                jumpUnconditional(allowLabel)
            } else {
                jumpIfSet(CLONE_THREAD_FLAG, jt = allowLabel)
                and(CLONE_VM_VFORK_MASK)
                jumpIfEqual(CLONE_VM_VFORK_MASK, jt = allowLabel, jf = denyLabel)
            }
            mark(allowLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.EXECVEAT, arch) {
            val denyLabel = nextLabel("helper_execveat_deny")
            loadAbsolute(argLo(EXECVEAT_FLAGS_ARG_INDEX))
            jumpIfSet(NativeConstants.AT_EMPTY_PATH, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    private fun emitPrctlAndMemoryWxRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowDynamicSharedLibs: Boolean,
    ) {
        builder.expect(Syscall.PRCTL, arch) {
            val allowLabel = nextLabel("helper_prctl_allow")
            val denyLabel = nextLabel("helper_prctl_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            for (option in SAFE_HELPER_PRCTL_OPTIONS) {
                jumpIfEqual(option, jt = allowLabel)
            }
            mark(denyLabel)
            deny(NativeConstants.EPERM)
            mark(allowLabel)
            allow()
        }
        for (syscall in PROT_EXEC_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("helper_${syscall.name.lowercase()}_deny")
                loadAbsolute(argLo(MMAP_PROT_ARG_INDEX))
                jumpIfSet(PROT_EXEC_FLAG, jt = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
        builder.expect(Syscall.MMAP, arch) { emitMmapWxRule(allowDynamicSharedLibs) }
    }

    private fun BpfBuilder.Active.emitMmapWxRule(allowDynamicSharedLibs: Boolean): BpfBuilder.Terminated {
        val allowLabel = nextLabel("helper_mmap_allow")
        val denyLabel = nextLabel("helper_mmap_deny")
        loadAbsolute(argLo(MMAP_PROT_ARG_INDEX))
        jumpIfSet(PROT_EXEC_FLAG, jf = allowLabel)
        if (!allowDynamicSharedLibs) {
            jumpUnconditional(denyLabel)
        } else {
            jumpIfSet(PROT_WRITE_FLAG, jt = denyLabel)
            loadAbsolute(argLo(MMAP_FLAGS_ARG_INDEX))
            jumpIfSet(MAP_ANONYMOUS_FLAG, jt = denyLabel, jf = allowLabel)
        }
        mark(allowLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
    }

    private fun emitHostSignalProtectionRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        hostTarget: ProtectedProcessTarget,
    ) {
        builder.expect(Syscall.SETPGID, arch) {
            val denyLabel = nextLabel("helper_setpgid_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            jumpIfEqual(0, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.KILL, arch) {
            val denyLabel = nextLabel("helper_kill_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(-1, jt = denyLabel)
            jumpIfEqual(hostTarget.tgid, jt = denyLabel)
            jumpIfEqual(-hostTarget.pgid, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.TGKILL, arch) {
            val denyLabel = nextLabel("helper_tgkill_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(hostTarget.tgid, jt = denyLabel)
            jumpIfEqual(0, jt = denyLabel)
            jumpIfSet(Int.MIN_VALUE, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    private fun emitAsyncSignalAndResourceRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        builder.expect(Syscall.FCNTL, arch) {
            val allowLabel = nextLabel("helper_fcntl_allow")
            val denyLabel = nextLabel("helper_fcntl_deny")
            val checkSetfl = nextLabel("helper_fcntl_setfl")
            loadAbsolute(argLo(1))
            for (cmd in DENIED_FCNTL_COMMANDS) {
                jumpIfEqual(cmd, jt = denyLabel)
            }
            jumpIfEqual(NativeConstants.F_SETFL, jt = checkSetfl, jf = allowLabel)
            mark(checkSetfl)
            loadAbsolute(argLo(2))
            jumpIfSet(NativeConstants.O_ASYNC, jt = denyLabel, jf = allowLabel)
            mark(allowLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.IOCTL, arch) {
            val denyLabel = nextLabel("helper_ioctl_deny")
            loadAbsolute(argLo(1))
            for (req in DENIED_IOCTL_REQUESTS) {
                jumpIfEqual(req, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        for (syscall in RESOURCE_SELF_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("helper_${syscall.name.lowercase()}_deny")
                loadAbsolute(argLo(0))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
        builder.expect(Syscall.SETPRIORITY, arch) {
            val denyLabel = nextLabel("helper_setpriority_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(NativeConstants.PRIO_PROCESS, jf = denyLabel)
            loadAbsolute(argLo(1))
            jumpIfEqual(0, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    private fun emitSocketRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowTcpConnect: Boolean,
    ) {
        builder.expect(Syscall.SOCKETPAIR, arch) {
            val allowLabel = nextLabel("helper_socketpair_allow")
            val denyLabel = nextLabel("helper_socketpair_deny")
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
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.SOCKET, arch) {
            if (!allowTcpConnect) {
                deny(NativeConstants.EPERM)
            } else {
                emitTcpSocketAllowRule()
            }
        }
        if (!allowTcpConnect) {
            builder.expect(Syscall.CONNECT, arch) { deny(NativeConstants.EPERM) }
        }
    }

    private fun BpfBuilder.Active.emitTcpSocketAllowRule(): BpfBuilder.Terminated {
        val denyLabel = nextLabel("helper_socket_tcp_deny")
        val allowLabel = nextLabel("helper_socket_tcp_allow")
        val inetCheck = nextLabel("helper_socket_tcp_inet")
        val typeMask = (NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC).inv()
        loadAbsolute(argLo(0))
        jumpIfEqual(NativeConstants.AF_INET, jt = inetCheck)
        jumpIfEqual(NativeConstants.AF_INET6, jt = inetCheck, jf = denyLabel)
        mark(inetCheck)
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

    private fun emitUnconditionalDenylist(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowChildFork: Boolean,
    ) {
        val critical = BpfFilter.getJvmCriticalNrs(arch)
        val forkDenials = if (allowChildFork) emptyList() else listOf(Syscall.FORK, Syscall.VFORK)
        val nrs =
            (UNCONDITIONAL_EPERM_SYSCALLS + forkDenials)
                .map { it.numberFor(arch) }
                .filter { it >= 0 }
                .distinct()
                .sorted()
        require(nrs.none { it in critical }) {
            "Sealed spawner Layer 1 Seccomp denylist overlapped JVM critical syscalls: ${nrs.filter { it in critical }}"
        }
        builder.loadAbsolute(BpfFilter.SECCOMP_DATA_NR_OFFSET)
        val denyLabel = builder.nextLabel("helper_eperm")
        val skipLabel = builder.nextLabel("helper_allow")
        for (nr in nrs) {
            builder.jumpIfEqual(nr, jt = denyLabel)
        }
        builder.jumpUnconditional(skipLabel)
        builder.mark(denyLabel)
        builder.ret(SeccompAction.ACT_ERRNO(NativeConstants.EPERM))
        builder.mark(skipLabel)
    }

    private fun argLo(argIndex: Int): Int = SECCOMP_DATA_ARGS_OFFSET + argIndex * ARG_STRIDE_BYTES

    private fun argHi(argIndex: Int): Int = argLo(argIndex) + ARG_HI_OFFSET_BYTES
}
