package io.mazewall.seccomp

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.ExtraHardeningSyscallGroups
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.seccomp.SeccompComposerPrimitives.CLONE_THREAD_FLAG
import io.mazewall.seccomp.SeccompComposerPrimitives.argHi
import io.mazewall.seccomp.SeccompComposerPrimitives.argLo

/**
 * Role profiles for self-confining Mazewall's out-of-process `USER_NOTIF` daemons and helper JVMs.
 *
 * Each role denies `execve`/`execveat`/`fork`/`vfork`, `io_uring`, `memfd_*`, `ptrace`,
 * `process_vm_writev`, namespaces, mounts, keyrings, and [ExtraHardeningSyscallGroups.ALL],
 * while keeping only the exact `ioctl` commands and socket operations required by that role.
 */
@MazewallInternal
public enum class UserNotifDaemonRole(
    internal val labelPrefix: String,
    internal val allowProcessVmReadv: Boolean,
    internal val allowAccept: Boolean,
    internal val allowSendMsg: Boolean,
    internal val allowAddFd: Boolean,
    internal val allowUserNotifIoctls: Boolean,
    internal val enforceReadOnlyOpenInBpf: Boolean,
    internal val allowConnect: Boolean = false,
    internal val allowTraceeAuthority: Boolean = false,
) {
    ProfilerPreparation(
        labelPrefix = "prof_prep",
        allowProcessVmReadv = true,
        allowAccept = false,
        allowSendMsg = false,
        allowAddFd = false,
        allowUserNotifIoctls = false,
        enforceReadOnlyOpenInBpf = true,
    ),
    SocketHelperConfined(
        labelPrefix = "sock_helper",
        allowProcessVmReadv = false,
        allowAccept = false,
        allowSendMsg = true,
        allowAddFd = false,
        allowUserNotifIoctls = false,
        enforceReadOnlyOpenInBpf = false,
    ),
    SocketHelperLegacy(
        labelPrefix = "sock_helper_leg",
        allowProcessVmReadv = true,
        allowAccept = true,
        allowSendMsg = true,
        allowAddFd = false,
        allowUserNotifIoctls = false,
        enforceReadOnlyOpenInBpf = false,
        allowConnect = true,
        allowTraceeAuthority = true,
    ),
    SupervisorDaemonConfined(
        labelPrefix = "sup_daemon",
        allowProcessVmReadv = false,
        allowAccept = true,
        allowSendMsg = true,
        allowAddFd = true,
        allowUserNotifIoctls = true,
        enforceReadOnlyOpenInBpf = true,
    ),
    ProfilerDaemon(
        labelPrefix = "prof_daemon",
        allowProcessVmReadv = false,
        allowAccept = true,
        allowSendMsg = true,
        allowAddFd = false,
        allowUserNotifIoctls = true,
        enforceReadOnlyOpenInBpf = false,
    ),
}

/**
 * Compiles process-wide (`SECCOMP_FILTER_FLAG_TSYNC`) Seccomp-BPF filters for `USER_NOTIF` daemons
 * and helper JVMs.
 *
 * Unlike `Policy.PURE_COMPUTE` (which blocks `ioctl` and deadlocks `NOTIF_*`) or `Policy.NO_NETWORK`
 * (which blocks `accept4` and breaks `SeccompDaemonEngine`), this composer enforces a 64-bit-safe
 * `ioctl` allowlist (`argHi(1) == 0 && argLo(1) == cmd.toInt()`) and per-role syscall ceilings.
 */
@MazewallInternal
public object UserNotifDaemonSeccompComposer {
    private val SAFE_PRCTL_OPTIONS: List<Int> =
        listOf(
            NativeConstants.PR_GET_DUMPABLE,
            NativeConstants.PR_SET_NAME,
            NativeConstants.PR_GET_NAME,
            NativeConstants.PR_GET_SECCOMP,
            NativeConstants.PR_SET_SECCOMP,
            NativeConstants.PR_SET_NO_NEW_PRIVS,
            NativeConstants.PR_GET_NO_NEW_PRIVS,
        )

    private val BASE_ALLOWED_IOCTL_REQUESTS: List<Int> =
        listOf(
            NativeConstants.TCGETS,
            NativeConstants.FIONREAD,
            NativeConstants.FIONBIO,
            NativeConstants.FIOCLEX,
        )

    private const val OPEN_WRITE_FLAGS_MASK: Int =
        NativeConstants.O_WRONLY or
            NativeConstants.O_RDWR or
            NativeConstants.O_CREAT or
            NativeConstants.O_TRUNC or
            NativeConstants.O_APPEND

    private val USER_NOTIF_IOCTL_REQUESTS: List<Int> =
        listOf(
            NativeConstants.SECCOMP_IOCTL_NOTIF_RECV.toInt(),
            NativeConstants.SECCOMP_IOCTL_NOTIF_SEND.toInt(),
            NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID.toInt(),
        )

    private val COMMON_EPERM_SYSCALLS: List<Syscall> =
        listOf(
            // Process creation & fileless execution
            Syscall.EXECVE,
            Syscall.EXECVEAT,
            Syscall.FORK,
            Syscall.VFORK,
            Syscall.MEMFD_CREATE,
            Syscall.MEMFD_SECRET,
            Syscall.IO_URING_SETUP,
            Syscall.IO_URING_ENTER,
            Syscall.IO_URING_REGISTER,
            // Cross-process inspection, signaling, namespaces, mounts & kernel attack surface
            Syscall.PTRACE,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_SEND_SIGNAL,
            Syscall.TKILL,
            Syscall.RT_SIGQUEUEINFO,
            Syscall.RT_TGSIGQUEUEINFO,
            Syscall.SETSID,
        ) + SeccompComposerPrimitives.CROSS_PROCESS_AND_KERNEL_SURFACE_SYSCALLS +
            SeccompComposerPrimitives.READ_ONLY_FS_MUTATION_SYSCALLS

    private val NON_ACCEPTING_NETWORK_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.SOCKET,
            Syscall.SOCKETPAIR,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            Syscall.SENDTO,
            Syscall.SENDMMSG,
            Syscall.RECVMMSG,
        )

    private val ACCEPTING_DENIED_NETWORK_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.SOCKET,
            Syscall.SOCKETPAIR,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.SENDMMSG,
            Syscall.RECVMMSG,
        )

    public fun compile(
        arch: Arch,
        role: UserNotifDaemonRole,
        hostTargetPid: Int? = null,
        hostTargetPgid: Int? = null,
    ): BpfProgram<BpfStatus.Verified> {
        require((hostTargetPid == null) == (hostTargetPgid == null)) {
            "hostTargetPid and hostTargetPgid must both be provided or both be null"
        }
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitCloneAndPrctlRules(builder, arch, role.labelPrefix)
        if (hostTargetPid != null && hostTargetPgid != null) {
            SeccompComposerPrimitives.emitProtectedTargetSignalRules(
                builder = builder,
                arch = arch,
                targets = listOf(ProtectedProcessTarget(hostTargetPid, hostTargetPgid)),
                labelPrefix = role.labelPrefix,
            )
        }
        SeccompComposerPrimitives.emitAsyncFcntlRule(builder, arch, labelPrefix = role.labelPrefix)
        emitIoctlAllowlistRule(builder, arch, role)
        if (role.enforceReadOnlyOpenInBpf) {
            emitReadOnlyOpenRules(builder, arch, role.labelPrefix)
        }
        SeccompComposerPrimitives.emitResourceSelfOnlyRules(builder, arch, checkArgHi = true, labelPrefix = role.labelPrefix)
        SeccompComposerPrimitives.emitUnconditionalEpermDenylist(
            builder = builder,
            arch = arch,
            syscalls = deniedSyscallsFor(role),
            extraNrs = ExtraHardeningSyscallGroups.numbersFor(arch, ExtraHardeningSyscallGroups.ALL),
            labelPrefix = role.labelPrefix,
            criticalOverlapMessagePrefix = "USER_NOTIF daemon Seccomp denylist overlapped JVM critical syscalls for ${role.name}",
        )

        val program = builder.ret(SeccompAction.ACT_ALLOW).build()
        return BpfStaticVerifier.verify(program)
    }

    internal fun deniedSyscallsFor(role: UserNotifDaemonRole): List<Syscall> =
        buildList {
            addAll(COMMON_EPERM_SYSCALLS)
            if (!role.allowProcessVmReadv) {
                add(Syscall.PROCESS_VM_READV)
            }
            if (role.allowAccept) {
                addAll(ACCEPTING_DENIED_NETWORK_SYSCALLS)
            } else {
                addAll(NON_ACCEPTING_NETWORK_SYSCALLS)
            }
            if (!role.allowSendMsg) {
                add(Syscall.SENDMSG)
            }
            if (!role.allowConnect) {
                add(Syscall.CONNECT)
            }
            if (!role.allowTraceeAuthority) {
                add(Syscall.PIDFD_OPEN)
                add(Syscall.PIDFD_GETFD)
            }
            if (role.enforceReadOnlyOpenInBpf) {
                // Deny openat2 so struct open_how pointer indirection cannot bypass BPF open/openat flag checks.
                add(Syscall.OPENAT2)
            }
        }

    internal fun allowedIoctlsFor(role: UserNotifDaemonRole): List<Int> =
        buildList {
            addAll(BASE_ALLOWED_IOCTL_REQUESTS)
            if (role.allowUserNotifIoctls) {
                addAll(USER_NOTIF_IOCTL_REQUESTS)
            }
            if (role.allowAddFd) {
                add(NativeConstants.SECCOMP_IOCTL_NOTIF_ADDFD.toInt())
            }
        }

    private fun emitCloneAndPrctlRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.CLONE3, arch) { deny(NativeConstants.ENOSYS) }
        builder.expect(Syscall.CLONE, arch) {
            val denyLabel = nextLabel("${labelPrefix}_clone_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
            jumpIfSet(CLONE_THREAD_FLAG, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        SeccompComposerPrimitives.emitPrctlAllowlistRule(
            builder = builder,
            arch = arch,
            allowedOptions = SAFE_PRCTL_OPTIONS,
            labelPrefix = labelPrefix,
        )
    }

    private fun emitReadOnlyOpenRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        labelPrefix: String,
    ) {
        builder.expect(Syscall.OPENAT, arch) {
            val denyLabel = nextLabel("${labelPrefix}_openat_write_deny")
            loadAbsolute(argLo(2))
            jumpIfSet(OPEN_WRITE_FLAGS_MASK, jt = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        if (Syscall.OPEN.numberFor(arch) >= 0) {
            builder.expect(Syscall.OPEN, arch) {
                val denyLabel = nextLabel("${labelPrefix}_open_write_deny")
                loadAbsolute(argLo(1))
                jumpIfSet(OPEN_WRITE_FLAGS_MASK, jt = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
    }

    private fun emitIoctlAllowlistRule(
        builder: BpfBuilder.Active,
        arch: Arch,
        role: UserNotifDaemonRole,
    ) {
        val allowed = allowedIoctlsFor(role)
        builder.expect(Syscall.IOCTL, arch) {
            val allowLabel = nextLabel("${role.labelPrefix}_ioctl_allow")
            val denyLabel = nextLabel("${role.labelPrefix}_ioctl_deny")
            loadAbsolute(argHi(1))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            for (req in allowed) {
                jumpIfEqual(req, jt = allowLabel)
            }
            mark(denyLabel)
            deny(NativeConstants.EPERM)
            mark(allowLabel)
            allow()
        }
    }
}
