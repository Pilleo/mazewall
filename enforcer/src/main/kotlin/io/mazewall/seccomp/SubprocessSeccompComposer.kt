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

/**
 * Compiles and installs the architecture-aware Seccomp-BPF companion denylist for
 * `MazewallProcess` ephemeral spawner threads (`flags = 0`, never `TSYNC`).
 */
internal object SubprocessSeccompComposer {
    private const val ABI_IPC_SCOPING = 6
    private const val ARG_STRIDE_BYTES = 8
    private const val EXECVEAT_FLAGS_ARG_INDEX = 4
    private val SECCOMP_DATA_ARGS_OFFSET = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()

    private val RESOURCE_SELF_ONLY_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.PRLIMIT64,
            Syscall.SCHED_SETAFFINITY,
            Syscall.SCHED_SETSCHEDULER,
            Syscall.SCHED_SETPARAM,
            Syscall.SCHED_SETATTR,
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
        landlockAbi: Int,
        degradedPolicy: ProcessDegradedPolicy,
    ): BpfProgram<BpfStatus.Verified> {
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitCloneRules(builder, arch)
        emitExecRules(builder, arch)
        emitSignalingRules(builder, arch, parentTgid, parentPgid)
        emitResourceSchedulerRules(builder, arch)
        emitSocketRules(builder, arch, networkPolicy, landlockAbi, degradedPolicy)
        emitUnconditionalDenylist(builder, arch)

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
        PureJavaBpfEngine.installFilter(arch, sockFprog, useTsync = false, native = native)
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
    ) {
        builder.expect(Syscall.CLONE3, arch) {
            deny(NativeConstants.ENOSYS)
        }
        builder.expect(Syscall.CLONE, arch) {
            val denyLabel = nextLabel("clone_deny")
            loadAbsolute(argLo(0))
            jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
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
        parentTgid: Int,
        parentPgid: Int,
    ) {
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
            val negParentPgid = -parentPgid
            loadAbsolute(argLo(0))
            jumpIfEqual(parentTgid, jt = denyLabel)
            jumpIfEqual(-1, jt = denyLabel)
            if (negParentPgid != parentTgid && negParentPgid != -1) {
                jumpIfEqual(negParentPgid, jt = denyLabel)
            }
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.TGKILL, arch) {
            val denyLabel = nextLabel("tgkill_deny")
            loadAbsolute(argLo(0))
            jumpIfEqual(parentTgid, jt = denyLabel)
            jumpIfEqual(0, jt = denyLabel)
            jumpIfSet(Int.MIN_VALUE, jt = denyLabel)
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
        landlockAbi: Int,
        degradedPolicy: ProcessDegradedPolicy,
    ) {
        val allowedPairFamilies =
            when (networkPolicy) {
                ProcessNetworkPolicy.DenyAll -> listOf(NativeConstants.AF_UNIX)
                is ProcessNetworkPolicy.AllowTcpConnect ->
                    listOf(NativeConstants.AF_UNIX, NativeConstants.AF_INET, NativeConstants.AF_INET6)
                ProcessNetworkPolicy.Unrestricted ->
                    listOf(
                        NativeConstants.AF_UNIX,
                        NativeConstants.AF_INET,
                        NativeConstants.AF_INET6,
                        NativeConstants.AF_NETLINK,
                    )
            }
        builder.expect(Syscall.SOCKETPAIR, arch) {
            emitAllowAny32(argLo(0), allowedPairFamilies, "socketpair")
        }

        val allowUnixSocket = landlockAbi >= ABI_IPC_SCOPING
        builder.expect(Syscall.SOCKET, arch) {
            when (networkPolicy) {
                ProcessNetworkPolicy.DenyAll ->
                    if (allowUnixSocket) {
                        emitAllowAny32(argLo(0), listOf(NativeConstants.AF_UNIX), "socket_unix")
                    } else {
                        deny(NativeConstants.EPERM)
                    }
                is ProcessNetworkPolicy.AllowTcpConnect ->
                    emitAllowTcpConnectSocket(allowUnix = allowUnixSocket || degradedPolicy == ProcessDegradedPolicy.BEST_EFFORT_LINUX)
                ProcessNetworkPolicy.Unrestricted -> emitUnrestrictedSocket()
            }
        }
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
    ) {
        val nrs =
            UNCONDITIONAL_EPERM_SYSCALLS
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
}
