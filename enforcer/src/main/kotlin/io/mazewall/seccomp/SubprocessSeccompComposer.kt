@file:OptIn(io.mazewall.enforcer.api.MazewallExperimental::class)

package io.mazewall.seccomp

import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.ffi.enforcer.ScopedBpfProgram
import io.mazewall.ffi.memory.ManagedSegment
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall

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
    private const val ARG_STRIDE_BYTES = 8
    private const val ARG_HI_OFFSET_BYTES = 4
    private const val EXECVEAT_FLAGS_ARG_INDEX = 4
    private const val SENDTO_ADDR_ARG_INDEX = 4
    private const val SENDTO_ADDRLEN_ARG_INDEX = 5
    private const val CLONE_VM_VFORK_MASK = 0x00004100
    private const val CLONE_THREAD_FLAG = 0x00010000
    private val SECCOMP_DATA_ARGS_OFFSET = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()
    private val FORK_VFORK_DENYLIST: List<Syscall> = listOf(Syscall.FORK, Syscall.VFORK)

    private val RESOURCE_SELF_ONLY_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.PRLIMIT64,
            Syscall.SCHED_SETAFFINITY,
            Syscall.SCHED_SETSCHEDULER,
            Syscall.SCHED_SETPARAM,
            Syscall.SCHED_SETATTR,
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

    private val STRICT_SOCKET_CONFINEMENT_DENYLIST: List<Syscall> =
        listOf(
            Syscall.CONNECT,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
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
        val protectedTargets = listOf(ProtectedProcessTarget(parentTgid, parentPgid)) + additionalProtectedTargets
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitCloneRules(builder, arch, denyChildProcessFork)
        emitExecRules(builder, arch)
        emitSignalingRules(builder, arch, protectedTargets)
        emitAsyncSignalRules(builder, arch)
        emitResourceSchedulerRules(builder, arch)
        emitSocketRules(builder, arch, networkPolicy, degradedPolicy)
        emitUnconditionalDenylist(builder, arch, networkPolicy, denyChildProcessFork)

        val program = builder.ret(SeccompAction.ACT_ALLOW).build()
        return BpfStaticVerifier.verify(program)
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
        val _ = PureJavaBpfEngine.installFilter(arch, sockFprog, useTsync = false, native = native)
    }

    fun withPreparedProgram(
        program: BpfProgram<BpfStatus.Verified>,
        native: NativeEngine,
        block: (ManagedSegment) -> Unit,
    ) {
        PureJavaBpfEngine.lockNoNewPrivileges(native)
        ScopedBpfProgram.withProgram(program, native, block)
    }

    private fun emitCloneRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        denyChildProcessFork: Boolean,
    ) {
        builder.expect(Syscall.CLONE3, arch) {
            deny(NativeConstants.ENOSYS)
        }
        builder.expect(Syscall.CLONE, arch) {
            val allowLabel = nextLabel("clone_allow")
            val denyLabel = nextLabel("clone_deny")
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
        }
    }

    private fun emitExecRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        builder.expect(Syscall.EXECVEAT, arch) {
            val denyLabel = nextLabel("execveat_deny")
            loadAbsolute(argLo(EXECVEAT_FLAGS_ARG_INDEX))
            jumpIfSet(NativeConstants.AT_EMPTY_PATH, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    private fun emitSignalingRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        targets: List<ProtectedProcessTarget>,
    ) {
        val deniedKillTargets =
            buildSet {
                add(-1)
                targets.forEach { target ->
                    add(target.tgid)
                    add(-target.pgid)
                }
            }
        val deniedTgkillTargets = targets.mapTo(LinkedHashSet()) { it.tgid }
        builder.expect(Syscall.SETPGID, arch) {
            val denyLabel = nextLabel("setpgid_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            jumpIfEqual(0, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.KILL, arch) {
            val denyLabel = nextLabel("kill_deny")
            loadAbsolute(argLo(0))
            for (target in deniedKillTargets) {
                jumpIfEqual(target, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.TGKILL, arch) {
            val denyLabel = nextLabel("tgkill_deny")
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

    private fun emitAsyncSignalRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        builder.expect(Syscall.FCNTL, arch) {
            val allowLabel = nextLabel("subprocess_fcntl_allow")
            val denyLabel = nextLabel("subprocess_fcntl_deny")
            val checkSetfl = nextLabel("subprocess_fcntl_setfl")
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
            val denyLabel = nextLabel("subprocess_ioctl_deny")
            loadAbsolute(argLo(1))
            for (req in DENIED_IOCTL_REQUESTS) {
                jumpIfEqual(req, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
    }

    private fun emitResourceSchedulerRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        for (syscall in RESOURCE_SELF_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("${syscall.name.lowercase()}_deny")
                loadAbsolute(argLo(0))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
        builder.expect(Syscall.SETPRIORITY, arch) {
            val denyLabel = nextLabel("setpriority_deny")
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
        networkPolicy: ProcessNetworkPolicy,
        degradedPolicy: ProcessDegradedPolicy,
    ) {
        when (networkPolicy) {
            ProcessNetworkPolicy.DenyAll,
            is ProcessNetworkPolicy.PreConnectedProxy,
            -> {
                builder.expect(Syscall.SOCKETPAIR, arch) { emitRestrictedUnixSocketPair() }
                builder.expect(Syscall.SOCKET, arch) { deny(NativeConstants.EPERM) }
                builder.expect(Syscall.SENDTO, arch) { emitSendtoNullAddrOnly() }
            }
            is ProcessNetworkPolicy.AllowTcpConnect -> {
                builder.expect(Syscall.SOCKETPAIR, arch) { emitRestrictedUnixSocketPair() }
                builder.expect(Syscall.SOCKET, arch) {
                    emitAllowTcpConnectSocket(allowUnix = degradedPolicy == ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                }
            }
            ProcessNetworkPolicy.Unrestricted -> {
                val allowedPairFamilies =
                    listOf(
                        NativeConstants.AF_UNIX,
                        NativeConstants.AF_INET,
                        NativeConstants.AF_INET6,
                        NativeConstants.AF_NETLINK,
                    )
                builder.expect(Syscall.SOCKETPAIR, arch) {
                    emitAllowAny32(argLo(0), allowedPairFamilies, "socketpair")
                }
                builder.expect(Syscall.SOCKET, arch) { emitUnrestrictedSocket() }
            }
        }
    }

    private fun BpfBuilder.Active.emitRestrictedUnixSocketPair(): BpfBuilder.Terminated {
        val allowLabel = nextLabel("socketpair_unix_allow")
        val denyLabel = nextLabel("socketpair_unix_deny")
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

    private fun BpfBuilder.Active.emitAllowTcpConnectSocket(allowUnix: Boolean): BpfBuilder.Terminated {
        val denyLabel = nextLabel("socket_tcp_deny")
        val allowLabel = nextLabel("socket_tcp_allow")
        val inetCheckLabel = nextLabel("socket_tcp_inet")
        val tcpTypeMask = (NativeConstants.SOCK_NONBLOCK or NativeConstants.SOCK_CLOEXEC).inv()

        loadAbsolute(argLo(0))
        if (allowUnix) {
            jumpIfEqual(NativeConstants.AF_UNIX, jt = allowLabel)
        }
        jumpIfEqual(NativeConstants.AF_INET, jt = inetCheckLabel)
        jumpIfEqual(NativeConstants.AF_INET6, jt = inetCheckLabel, jf = denyLabel)

        mark(inetCheckLabel)
        loadAbsolute(argLo(1))
        and(tcpTypeMask)
        jumpIfEqual(NativeConstants.SOCK_STREAM, jf = denyLabel)

        loadAbsolute(argLo(2))
        jumpIfEqual(0, jt = allowLabel)
        jumpIfEqual(NativeConstants.IPPROTO_TCP, jt = allowLabel, jf = denyLabel)

        mark(allowLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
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

    private fun emitUnconditionalDenylist(
        builder: BpfBuilder.Active,
        arch: Arch,
        networkPolicy: ProcessNetworkPolicy,
        denyChildProcessFork: Boolean,
    ) {
        val extraDenied =
            when (networkPolicy) {
                ProcessNetworkPolicy.DenyAll,
                is ProcessNetworkPolicy.PreConnectedProxy,
                -> STRICT_SOCKET_CONFINEMENT_DENYLIST
                is ProcessNetworkPolicy.AllowTcpConnect,
                ProcessNetworkPolicy.Unrestricted,
                -> emptyList()
            }
        val forkDenied = if (denyChildProcessFork) FORK_VFORK_DENYLIST else emptyList()
        val nrs =
            (UNCONDITIONAL_EPERM_SYSCALLS + extraDenied + forkDenied)
                .map { it.numberFor(arch) }
                .filter { it >= 0 }
                .distinct()
                .sorted()
        builder.loadAbsolute(BpfFilter.SECCOMP_DATA_NR_OFFSET)
        val denyLabel = builder.nextLabel("subprocess_eperm")
        val skipLabel = builder.nextLabel("subprocess_allow")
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
