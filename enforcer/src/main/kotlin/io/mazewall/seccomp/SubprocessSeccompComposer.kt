@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.seccomp

import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.ScopedBpfProgram
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallGroups
import io.mazewall.seccomp.SeccompComposerPrimitives.CLONE_THREAD_FLAG
import io.mazewall.seccomp.SeccompComposerPrimitives.CLONE_VM_VFORK_MASK
import io.mazewall.seccomp.SeccompComposerPrimitives.argHi
import io.mazewall.seccomp.SeccompComposerPrimitives.argLo
import io.mazewall.seccomp.SeccompComposerPrimitives.emitRestrictedUnixSocketPair
import io.mazewall.seccomp.SeccompComposerPrimitives.emitTcpConnectSocketRule

internal data class ProtectedProcessTarget(
    val tgid: Int,
    val pgid: Int,
) {
    init {
        require(tgid > 0 && pgid > 0) { "protected process tgid ($tgid) and pgid ($pgid) must be positive" }
    }
}

/**
 * Compiles and installs the architecture-aware Seccomp-BPF companion denylist for
 * `MazewallProcess` ephemeral spawner threads (`flags = 0`, never `TSYNC`).
 */
internal object SubprocessSeccompComposer {
    private const val SENDTO_ADDR_ARG_INDEX = 4
    private const val SENDTO_ADDRLEN_ARG_INDEX = 5
    private val FORK_VFORK_DENYLIST: List<Syscall> = listOf(Syscall.FORK, Syscall.VFORK)

    private val TCP_CONNECT_DENIED_SERVER_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
        )

    private val STRICT_SOCKET_CONFINEMENT_DENYLIST: List<Syscall> =
        TCP_CONNECT_DENIED_SERVER_SYSCALLS +
            listOf(
                Syscall.CONNECT,
                Syscall.SENDMSG,
                Syscall.SENDMMSG,
            )

    private val UNCONDITIONAL_EPERM_SYSCALLS: List<Syscall> =
        listOf(
            // Namespace, mount & filesystem root escapes
            Syscall.UNSHARE,
            Syscall.SETNS,
            Syscall.MOUNT,
            Syscall.UMOUNT2,
            Syscall.MOVE_MOUNT,
            Syscall.FSOPEN,
            Syscall.OPEN_TREE,
            Syscall.PIVOT_ROOT,
            Syscall.CHROOT,
            // Fileless ELF primitives
            Syscall.MEMFD_CREATE,
            Syscall.MEMFD_SECRET,
            // Same-UID parent memory, FD & SysV SHM attacks
            Syscall.PTRACE,
            Syscall.PROCESS_VM_READV,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_OPEN,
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
            // Same-UID signaling & PGID/session re-entry
            Syscall.PIDFD_SEND_SIGNAL,
            Syscall.TKILL,
            Syscall.RT_SIGQUEUEINFO,
            Syscall.RT_TGSIGQUEUEINFO,
            Syscall.SETSID,
            // Unscoped I/O priority & high-risk kernel attack surface
            Syscall.IOPRIO_SET,
            Syscall.IO_URING_SETUP,
            Syscall.IO_URING_ENTER,
            Syscall.IO_URING_REGISTER,
            Syscall.BPF,
            Syscall.PERF_EVENT_OPEN,
            Syscall.USERFAULTFD,
            Syscall.KEYCTL,
            Syscall.ADD_KEY,
            Syscall.REQUEST_KEY,
        )

    fun compile(
        arch: Arch,
        parentTgid: Int,
        parentPgid: Int,
        networkPolicy: ProcessNetworkPolicy,
        degradedPolicy: ProcessDegradedPolicy,
        additionalProtectedTargets: List<ProtectedProcessTarget> = emptyList(),
        denyChildProcessFork: Boolean = false,
    ): BpfProgram<BpfStatus.Verified> {
        PureJavaBpfEngine.preloadInstallClasses()
        val protectedTargets = listOf(ProtectedProcessTarget(parentTgid, parentPgid)) + additionalProtectedTargets
        val customRules =
            buildList {
                add(BpfCustomRule(syscalls = listOf(Syscall.CLONE3), label = "subprocess_clone3") { deny(NativeConstants.ENOSYS) })
                add(
                    BpfCustomRule(syscalls = listOf(Syscall.CLONE), label = "subprocess_clone") {
                        val allowLabel = nextLabel("clone_allow")
                        val denyLabel = nextLabel("clone_deny")
                        loadAbsolute(argHi(0))
                        jumpIfEqual(0, jf = denyLabel)
                        loadAbsolute(argLo(0))
                        jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
                        if (denyChildProcessFork) {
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
                add(SeccompComposerPrimitives.prctlAllowlistCustomRule(SeccompComposerPrimitives.SAFE_PRCTL_OPTIONS, "subprocess"))
                add(SeccompComposerPrimitives.execveatNoEmptyPathCustomRule("subprocess"))
                addAll(SeccompComposerPrimitives.protectedTargetSignalCustomRules(protectedTargets, "subprocess"))
                add(SeccompComposerPrimitives.asyncFcntlCustomRule("subprocess"))
                add(SeccompComposerPrimitives.deniedIoctlCustomRule("subprocess"))
                addAll(SeccompComposerPrimitives.resourceSelfOnlyCustomRules("subprocess"))
                when (networkPolicy) {
                    ProcessNetworkPolicy.DenyAll,
                    is ProcessNetworkPolicy.PreConnectedProxy,
                    -> {
                        add(BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "subprocess_socketpair") { emitRestrictedUnixSocketPair("subprocess") })
                        add(BpfCustomRule(syscalls = listOf(Syscall.SENDTO), label = "subprocess_sendto") { emitSendtoNullAddrOnly() })
                    }
                    is ProcessNetworkPolicy.AllowTcpConnect -> {
                        add(BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "subprocess_socketpair") { emitRestrictedUnixSocketPair("subprocess") })
                        add(
                            BpfCustomRule(syscalls = listOf(Syscall.SOCKET), label = "subprocess_socket") {
                                emitTcpConnectSocketRule(
                                    allowUnix = degradedPolicy == ProcessDegradedPolicy.BEST_EFFORT_LINUX,
                                    labelPrefix = "subprocess",
                                )
                            },
                        )
                    }
                    ProcessNetworkPolicy.Unrestricted -> {
                        val allowedPairFamilies =
                            listOf(
                                NativeConstants.AF_UNIX,
                                NativeConstants.AF_INET,
                                NativeConstants.AF_INET6,
                                NativeConstants.AF_NETLINK,
                            )
                        add(
                            BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "subprocess_socketpair") {
                                emitAllowAny32(argLo(0), allowedPairFamilies, "socketpair")
                            },
                        )
                        add(BpfCustomRule(syscalls = listOf(Syscall.SOCKET), label = "subprocess_socket") { emitUnrestrictedSocket() })
                    }
                }
            }

        val extraDenied =
            when (networkPolicy) {
                ProcessNetworkPolicy.DenyAll,
                is ProcessNetworkPolicy.PreConnectedProxy,
                -> STRICT_SOCKET_CONFINEMENT_DENYLIST + Syscall.SOCKET
                is ProcessNetworkPolicy.AllowTcpConnect -> TCP_CONNECT_DENIED_SERVER_SYSCALLS
                ProcessNetworkPolicy.Unrestricted -> emptyList()
            }
        val forkDenied = if (denyChildProcessFork) FORK_VFORK_DENYLIST else emptyList()
        return BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                customRules = customRules,
                actionGroups =
                    listOf(
                        BpfActionGroup(
                            action = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            syscalls = UNCONDITIONAL_EPERM_SYSCALLS + extraDenied + forkDenied,
                            extraNumbers = SyscallGroups.numbersFor(arch, SyscallGroups.IPC_ALL + SyscallGroups.KERNEL_SURFACE_AND_MOUNT),
                            labelPrefix = "subprocess_eperm",
                        ),
                    ),
                criticalOverlapMessagePrefix = "Subprocess Seccomp denylist overlapped JVM critical syscalls",
            ),
        )
    }

    fun install(
        program: BpfProgram<BpfStatus.Verified>,
        arch: Arch,
        native: NativeEngine,
    ) {
        PureJavaBpfEngine.lockNoNewPrivileges(native)
        ScopedBpfProgram.withProgram(program, native) { sockFprog ->
            installPrepared(arch, sockFprog, native)
        }
    }

    fun installPrepared(
        arch: Arch,
        sockFprog: ManagedSegment,
        native: NativeEngine,
    ) {
        val _ = PureJavaBpfEngine.installFilter(arch, sockFprog, SeccompInstallMode.ThreadLocal, native = native)
    }

    fun withPreparedProgram(
        program: BpfProgram<BpfStatus.Verified>,
        native: NativeEngine,
        block: (ManagedSegment) -> Unit,
    ) {
        PureJavaBpfEngine.lockNoNewPrivileges(native)
        ScopedBpfProgram.withProgram(program, native, block)
    }

    private fun BpfBuilder.Active.emitSendtoNullAddrOnly(): BpfBuilder.Terminated {
        val denyLabel = nextLabel("sendto_addr_deny")
        loadAbsolute(argLo(SENDTO_ADDR_ARG_INDEX))
        jumpIfEqual(0, jf = denyLabel)
        loadAbsolute(argHi(SENDTO_ADDR_ARG_INDEX))
        jumpIfEqual(0, jf = denyLabel)
        loadAbsolute(argLo(SENDTO_ADDRLEN_ARG_INDEX))
        jumpIfEqual(0, jf = denyLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
    }

    private fun BpfBuilder.Active.emitAllowAny32(
        offset: Int,
        allowedValues: List<Int>,
        prefix: String,
    ): BpfBuilder.Terminated {
        val allowLabel = nextLabel("${prefix}_allow")
        loadAbsolute(offset)
        for (value in allowedValues) {
            jumpIfEqual(value, jt = allowLabel)
        }
        deny(NativeConstants.EPERM)
        mark(allowLabel)
        return allow()
    }

    private fun BpfBuilder.Active.emitUnrestrictedSocket(): BpfBuilder.Terminated {
        val denyLabel = nextLabel("socket_unrestricted_deny")
        val allowLabel = nextLabel("socket_unrestricted_allow")
        val inetCheckLabel = nextLabel("socket_unrestricted_inet")
        val rawMask = (NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC).inv()

        loadAbsolute(argLo(0))
        jumpIfEqual(NativeConstants.AF_UNIX, jt = allowLabel)
        jumpIfEqual(NativeConstants.AF_NETLINK, jt = allowLabel)
        jumpIfEqual(NativeConstants.AF_INET, jt = inetCheckLabel)
        jumpIfEqual(NativeConstants.AF_INET6, jt = inetCheckLabel, jf = denyLabel)

        mark(inetCheckLabel)
        loadAbsolute(argLo(1))
        and(rawMask)
        jumpIfEqual(NativeConstants.SOCK_RAW, jt = denyLabel, jf = allowLabel)

        mark(allowLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
    }
}
