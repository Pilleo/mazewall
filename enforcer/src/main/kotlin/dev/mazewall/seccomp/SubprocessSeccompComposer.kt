@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.enforcer.ScopedBpfProgram
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.NativeEngine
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

internal data class ProtectedProcessTarget(
    val tgid: Int,
    val pgid: Int,
) {
    init {
        require(tgid > 0 && pgid > 0) { "protected process tgid ($tgid) and pgid ($pgid) must be positive" }
    }
}

internal data class ForkMediationOptions(
    val enabled: Boolean = false,
    val gateInitialExec: Boolean = false,
)

/**
 * Compiles and installs the architecture-aware Seccomp-BPF companion denylist for
 * `MazewallProcess` ephemeral spawner threads (`flags = 0`, never `TSYNC`).
 */
internal object SubprocessSeccompComposer {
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
        enforceWx: Boolean = false,
        allowDynamicSharedLibs: Boolean = true,
        forkMediation: ForkMediationOptions = ForkMediationOptions(),
    ): BpfProgram<BpfStatus.Verified> {
        PureJavaBpfEngine.preloadInstallClasses()
        val protectedTargets = listOf(ProtectedProcessTarget(parentTgid, parentPgid)) + additionalProtectedTargets
        val useUserNotif = denyChildProcessFork && forkMediation.enabled
        val customRules =
            buildList {
                add(BpfCustomRule(syscalls = listOf(Syscall.CLONE3), label = "subprocess_clone3") { deny(NativeConstants.ENOSYS) })
                add(buildCloneRule(denyChildProcessFork, useUserNotif))
                add(SeccompComposerPrimitives.prctlAllowlistCustomRule(SeccompComposerPrimitives.SAFE_PRCTL_OPTIONS, "subprocess"))
                if (enforceWx) {
                    addAll(SeccompComposerPrimitives.wxMemoryProtectionCustomRules(allowDynamicSharedLibs, "subprocess"))
                }
                addAll(buildExecRules(useUserNotif, forkMediation.gateInitialExec))
                addAll(
                    SeccompComposerPrimitives.protectedTargetSignalCustomRules(
                        targets = protectedTargets,
                        labelPrefix = "subprocess",
                        includeSetpgid = !useUserNotif,
                    ),
                )
                if (useUserNotif) {
                    add(BpfCustomRule(syscalls = listOf(Syscall.SETPGID), label = "subprocess_setpgid_gate") { notifyUser() })
                }
                add(SeccompComposerPrimitives.asyncFcntlCustomRule("subprocess"))
                add(SeccompComposerPrimitives.deniedIoctlCustomRule("subprocess"))
                addAll(SeccompComposerPrimitives.resourceSelfOnlyCustomRules("subprocess"))
                addAll(buildNetworkRules(networkPolicy, degradedPolicy))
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
        val wxDenied = if (enforceWx) listOf(Syscall.PERSONALITY) else emptyList()
        return BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                customRules = customRules,
                actionGroups =
                    listOf(
                        BpfActionGroup(
                            action = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            syscalls = UNCONDITIONAL_EPERM_SYSCALLS + extraDenied + forkDenied + wxDenied,
                            extraNumbers = SyscallGroups.numbersFor(arch, SyscallGroups.IPC_ALL + SyscallGroups.KERNEL_SURFACE_AND_MOUNT),
                            labelPrefix = "subprocess_eperm",
                        ),
                    ),
                criticalOverlapMessagePrefix = "Subprocess Seccomp denylist overlapped JVM critical syscalls",
            ),
        )
    }

    private fun buildCloneRule(
        denyChildProcessFork: Boolean,
        useUserNotif: Boolean,
    ): BpfCustomRule =
        BpfCustomRule(syscalls = listOf(Syscall.CLONE), label = "subprocess_clone") {
            val allowLabel = nextLabel("clone_allow")
            val denyLabel = nextLabel("clone_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
            if (denyChildProcessFork) {
                val vforkLabel = nextLabel("clone_vfork")
                jumpIfSet(CLONE_THREAD_FLAG, jt = allowLabel)
                and(CLONE_VM_VFORK_MASK)
                jumpIfEqual(CLONE_VM_VFORK_MASK, jt = vforkLabel, jf = denyLabel)
                mark(vforkLabel)
                if (useUserNotif) notifyUser() else allow()
            }
            mark(allowLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }

    private fun buildExecRules(
        useUserNotif: Boolean,
        gateInitialExec: Boolean,
    ): List<BpfCustomRule> {
        if (!useUserNotif || !gateInitialExec) {
            return listOf(SeccompComposerPrimitives.execveatNoEmptyPathCustomRule("subprocess"))
        }
        return listOf(
            BpfCustomRule(syscalls = listOf(Syscall.EXECVE), label = "subprocess_execve_gate") { notifyUser() },
            BpfCustomRule(syscalls = listOf(Syscall.EXECVEAT), label = "subprocess_execveat_gate") {
                val denyLabel = nextLabel("subprocess_execveat_gate_deny")
                loadAbsolute(argLo(SeccompComposerPrimitives.EXECVEAT_FLAGS_ARG_INDEX))
                jumpIfSet(NativeConstants.AT_EMPTY_PATH, jt = denyLabel)
                notifyUser()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            },
        )
    }

    private fun buildNetworkRules(
        networkPolicy: ProcessNetworkPolicy,
        degradedPolicy: ProcessDegradedPolicy,
    ): List<BpfCustomRule> =
        when (networkPolicy) {
            ProcessNetworkPolicy.DenyAll,
            is ProcessNetworkPolicy.PreConnectedProxy,
            ->
                listOf(
                    BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "subprocess_socketpair") { emitRestrictedUnixSocketPair("subprocess") },
                    SeccompComposerPrimitives.sendtoNullAddrOnlyCustomRule("subprocess"),
                )
            is ProcessNetworkPolicy.AllowTcpConnect ->
                listOf(
                    BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "subprocess_socketpair") { emitRestrictedUnixSocketPair("subprocess") },
                    BpfCustomRule(syscalls = listOf(Syscall.SOCKET), label = "subprocess_socket") {
                        emitTcpConnectSocketRule(
                            allowUnix = degradedPolicy == ProcessDegradedPolicy.BEST_EFFORT_LINUX,
                            labelPrefix = "subprocess",
                        )
                    },
                )
            ProcessNetworkPolicy.Unrestricted -> {
                val allowedPairFamilies =
                    listOf(
                        NativeConstants.AF_UNIX,
                        NativeConstants.AF_INET,
                        NativeConstants.AF_INET6,
                        NativeConstants.AF_NETLINK,
                    )
                listOf(
                    BpfCustomRule(syscalls = listOf(Syscall.SOCKETPAIR), label = "subprocess_socketpair") {
                        emitAllowAny32(argLo(0), allowedPairFamilies, "socketpair")
                    },
                    BpfCustomRule(syscalls = listOf(Syscall.SOCKET), label = "subprocess_socket") { emitUnrestrictedSocket() },
                )
            }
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
