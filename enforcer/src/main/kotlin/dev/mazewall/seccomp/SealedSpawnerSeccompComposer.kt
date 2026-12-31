package dev.mazewall.seccomp

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.SyscallGroups
import dev.mazewall.seccomp.SeccompComposerPrimitives.CLONE_THREAD_FLAG
import dev.mazewall.seccomp.SeccompComposerPrimitives.CLONE_VM_VFORK_MASK
import dev.mazewall.seccomp.SeccompComposerPrimitives.argHi
import dev.mazewall.seccomp.SeccompComposerPrimitives.argLo
import dev.mazewall.seccomp.SeccompComposerPrimitives.emitRestrictedUnixSocketPair
import dev.mazewall.seccomp.SeccompComposerPrimitives.emitTcpConnectSocketRule

/**
 * Compiles the Layer 1 process-wide Seccomp-BPF filter installed via `SECCOMP_FILTER_FLAG_TSYNC`
 * by a pure-JVM (`-Xint`) [dev.mazewall.enforcer.api.SealedProcessSpawner] helper after kernel boot
 * and `PR_SET_DUMPABLE = 0`.
 *
 * Stacked beneath child Layer 2 (`SubprocessSeccompComposer`), so permissions required for helper
 * operation (`posix_spawn` + `execve`, `seccomp(2)`, `landlock_*`, `SCM_RIGHTS` on FD 3) remain
 * restricted at the child layer unless also allowed by the child's per-entry policy.
 */
internal object SealedSpawnerSeccompComposer {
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
            Syscall.PERSONALITY,
        )

    fun compile(
        arch: Arch,
        hostTarget: ProtectedProcessTarget,
        allowTcpConnect: Boolean,
        // SUPPRESSION-RATIONALE: [compat-default] Retained with default false in Wave 4A so callers stay source-compatible after removing Layer 1 W^X.
        @Suppress("UnusedParameter")
        allowDynamicSharedLibs: Boolean = false,
        allowChildFork: Boolean,
        helperTarget: ProtectedProcessTarget? = null,
    ): BpfProgram<BpfStatus.Verified> {
        val customRules =
            buildList {
                add(BpfCustomRule(syscalls = listOf(Syscall.CLONE3), label = "helper_clone3") { deny(NativeConstants.ENOSYS) })
                add(
                    BpfCustomRule(syscalls = listOf(Syscall.CLONE), label = "helper_clone") {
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
                    },
                )
                add(SeccompComposerPrimitives.execveatNoEmptyPathCustomRule("helper"))
                add(SeccompComposerPrimitives.prctlAllowlistCustomRule(SeccompComposerPrimitives.SAFE_PRCTL_OPTIONS, "helper"))
                add(
                    BpfCustomRule(syscalls = listOf(Syscall.PIDFD_OPEN), label = "helper_pidfd_open") {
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
                    },
                )
                addAll(SeccompComposerPrimitives.protectedTargetSignalCustomRules(listOf(hostTarget), "helper"))
                add(SeccompComposerPrimitives.asyncFcntlCustomRule("helper"))
                add(SeccompComposerPrimitives.deniedIoctlCustomRule("helper"))
                addAll(SeccompComposerPrimitives.resourceSelfOnlyCustomRules("helper"))
                add(BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "helper_socketpair") { emitRestrictedUnixSocketPair("helper") })
                if (allowTcpConnect) {
                    add(BpfCustomRule(syscalls = listOf(Syscall.SOCKET), label = "helper_socket") { emitTcpConnectSocketRule(allowUnix = false, labelPrefix = "helper") })
                }
            }
        val extraNetworkDenials = if (allowTcpConnect) emptyList() else listOf(Syscall.SOCKET, Syscall.CONNECT)
        val forkDenials = if (allowChildFork) emptyList() else listOf(Syscall.FORK, Syscall.VFORK)
        return BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                customRules = customRules,
                actionGroups =
                    listOf(
                        BpfActionGroup(
                            action = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            syscalls = UNCONDITIONAL_EPERM_SYSCALLS + extraNetworkDenials + forkDenials,
                            extraNumbers = SyscallGroups.numbersFor(arch, SyscallGroups.EXTRA_HARDENING_ALL),
                            labelPrefix = "helper_eperm",
                        ),
                    ),
                criticalOverlapMessagePrefix = "Sealed spawner Layer 1 Seccomp denylist overlapped JVM critical syscalls",
            ),
        )
    }
}
