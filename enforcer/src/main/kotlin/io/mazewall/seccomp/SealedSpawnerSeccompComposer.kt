package io.mazewall.seccomp

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.ExtraHardeningSyscallGroups
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.seccomp.SeccompComposerPrimitives.CLONE_THREAD_FLAG
import io.mazewall.seccomp.SeccompComposerPrimitives.CLONE_VM_VFORK_MASK
import io.mazewall.seccomp.SeccompComposerPrimitives.argHi
import io.mazewall.seccomp.SeccompComposerPrimitives.argLo
import io.mazewall.seccomp.SeccompComposerPrimitives.emitRestrictedUnixSocketPair
import io.mazewall.seccomp.SeccompComposerPrimitives.emitTcpConnectSocketRule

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
    private const val PROT_WRITE_FLAG = 0x02
    private const val PROT_EXEC_FLAG = 0x04
    private const val MAP_ANONYMOUS_FLAG = 0x20
    private const val MMAP_PROT_ARG_INDEX = 2
    private const val MMAP_FLAGS_ARG_INDEX = 3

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
            Syscall.PIDFD_SEND_SIGNAL,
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
        helperTarget: ProtectedProcessTarget? = null,
    ): BpfProgram<BpfStatus.Verified> {
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitCloneAndExecRules(builder, arch, allowChildFork)
        emitPrctlAndMemoryWxRules(builder, arch, allowDynamicSharedLibs)
        emitPidfdOpenRule(builder, arch, hostTarget, helperTarget)
        SeccompComposerPrimitives.emitProtectedTargetSignalRules(
            builder = builder,
            arch = arch,
            targets = listOf(hostTarget),
            labelPrefix = "helper",
        )
        SeccompComposerPrimitives.emitAsyncFcntlRule(builder, arch, labelPrefix = "helper")
        SeccompComposerPrimitives.emitDeniedIoctlRule(builder, arch, labelPrefix = "helper")
        SeccompComposerPrimitives.emitResourceSelfOnlyRules(builder, arch, checkArgHi = false, labelPrefix = "helper")
        emitSocketRules(builder, arch, allowTcpConnect)
        val forkDenials = if (allowChildFork) emptyList() else listOf(Syscall.FORK, Syscall.VFORK)
        SeccompComposerPrimitives.emitUnconditionalEpermDenylist(
            builder = builder,
            arch = arch,
            syscalls = UNCONDITIONAL_EPERM_SYSCALLS + forkDenials,
            extraNrs = ExtraHardeningSyscallGroups.numbersFor(arch, ExtraHardeningSyscallGroups.ALL),
            labelPrefix = "helper",
            criticalOverlapMessagePrefix = "Sealed spawner Layer 1 Seccomp denylist overlapped JVM critical syscalls",
        )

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
        SeccompComposerPrimitives.emitExecveatNoEmptyPathRule(builder, arch, labelPrefix = "helper")
    }

    private fun emitPidfdOpenRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        hostTarget: ProtectedProcessTarget,
        helperTarget: ProtectedProcessTarget?,
    ) {
        builder.expect(Syscall.PIDFD_OPEN, arch) {
            val denyLabel = nextLabel("helper_pidfd_open_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            jumpIfEqual(0, jt = denyLabel)
            jumpIfSet(Int.MIN_VALUE, jt = denyLabel)
            jumpIfEqual(hostTarget.tgid, jt = denyLabel)
            if (helperTarget != null && helperTarget.tgid != hostTarget.tgid) {
                jumpIfEqual(helperTarget.tgid, jt = denyLabel)
            }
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
        SeccompComposerPrimitives.emitPrctlAllowlistRule(
            builder = builder,
            arch = arch,
            allowedOptions = SAFE_HELPER_PRCTL_OPTIONS,
            labelPrefix = "helper",
        )
        for (syscall in PROT_EXEC_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("helper_${syscall.name.lowercase(java.util.Locale.ROOT)}_deny")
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

    private fun emitSocketRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        allowTcpConnect: Boolean,
    ) {
        builder.expect(Syscall.SOCKETPAIR, arch) { emitRestrictedUnixSocketPair(labelPrefix = "helper") }
        builder.expect(Syscall.SOCKET, arch) {
            if (!allowTcpConnect) {
                deny(NativeConstants.EPERM)
            } else {
                emitTcpConnectSocketRule(allowUnix = false, labelPrefix = "helper")
            }
        }
        if (!allowTcpConnect) {
            builder.expect(Syscall.CONNECT, arch) { deny(NativeConstants.EPERM) }
        }
    }
}
