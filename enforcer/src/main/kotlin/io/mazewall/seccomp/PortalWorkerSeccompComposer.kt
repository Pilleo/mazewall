package io.mazewall.seccomp

import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.Layouts
import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.syscall.Arch
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall

/**
 * Compiles the hardened process-wide Seccomp-BPF filter installed via `SECCOMP_FILTER_FLAG_TSYNC`
 * by a dedicated `:portals` worker after JVM boot and pre-exec Landlock verification.
 *
 * Closes same-UID escape paths that Landlock ABI v1-v5 cannot mediate (signals, `fcntl(F_SETOWN)`,
 * `ioctl(FIOSETOWN/FIOASYNC)`, `prlimit64`, `fork`/`vfork`/non-thread `clone`, `truncate`/`rename`/`link`,
 * network socket syscalls, cross-process memory/FD inspection, and namespaces/keyrings).
 *
 * Never cache across PIDs because `selfPid` is embedded in the `kill`/`tgkill` argument checks.
 */
internal object PortalWorkerSeccompComposer {
    private const val ARG_STRIDE_BYTES = 8
    private const val ARG_HI_OFFSET_BYTES = 4
    private const val CLONE_THREAD_FLAG = 0x00010000
    private val SECCOMP_DATA_ARGS_OFFSET = Layouts.SECCOMP_DATA_ARGS_OFFSET.toInt()

    private val SAFE_PRCTL_OPTIONS: List<Int> =
        listOf(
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

    private val ALLOWED_IOCTL_REQUESTS: List<Int> =
        listOf(
            NativeConstants.TCGETS,
            NativeConstants.FIONREAD,
            NativeConstants.FIONBIO,
            NativeConstants.FIOCLEX,
        )

    private val RESOURCE_SELF_ONLY_SYSCALLS: List<Syscall> =
        listOf(
            Syscall.PRLIMIT64,
            Syscall.SCHED_SETAFFINITY,
            Syscall.SCHED_SETSCHEDULER,
            Syscall.SCHED_SETPARAM,
            Syscall.SCHED_SETATTR,
        )

    internal val UNCONDITIONAL_EPERM_SYSCALLS: List<Syscall> =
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
            // Complete network lockdown (already-connected control socket uses read/write/poll/recvmsg)
            Syscall.SOCKET,
            Syscall.SOCKETPAIR,
            Syscall.CONNECT,
            Syscall.BIND,
            Syscall.LISTEN,
            Syscall.ACCEPT,
            Syscall.ACCEPT4,
            Syscall.SENDTO,
            Syscall.SENDMSG,
            Syscall.SENDMMSG,
            Syscall.RECVMMSG,
            // Cross-process inspection, signaling, namespaces, mounts & kernel attack surface
            Syscall.PTRACE,
            Syscall.PROCESS_VM_READV,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_OPEN,
            Syscall.PIDFD_GETFD,
            Syscall.PIDFD_SEND_SIGNAL,
            Syscall.TKILL,
            Syscall.RT_SIGQUEUEINFO,
            Syscall.RT_TGSIGQUEUEINFO,
            Syscall.SETSID,
            Syscall.SETPGID,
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
            // Filesystem mutation (closes ABI v1-v4 truncate/rename/link gaps; worker is strictly read-only)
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

    internal val AMD64_EXTRA_EPERM_NRS: List<Int> =
        listOf(
            // Linux 6.6+ & legacy metadata mutation (ABI v1-v5 gaps)
            452, // fchmodat2
            133, // mknod
            259, // mknodat
            188, // setxattr
            189, // lsetxattr
            190, // fsetxattr
            197, // removexattr
            198, // lremovexattr
            199, // fremovexattr
            // SysV IPC (semaphores & message queues)
            64, // semget
            65, // semop
            66, // semctl
            220, // semtimedop
            68, // msgget
            69, // msgsnd
            70, // msgrcv
            71, // msgctl
            // POSIX message queues
            240, // mq_open
            241, // mq_unlink
        )

    internal val AARCH64_EXTRA_EPERM_NRS: List<Int> =
        listOf(
            // Linux 6.6+ & metadata mutation (aarch64 has no legacy mknod)
            452, // fchmodat2
            33, // mknodat
            5, // setxattr
            6, // lsetxattr
            7, // fsetxattr
            14, // removexattr
            15, // lremovexattr
            16, // fremovexattr
            // SysV IPC (message queues & semaphores)
            186, // msgget
            187, // msgctl
            188, // msgrcv
            189, // msgsnd
            190, // semget
            191, // semctl
            192, // semtimedop
            193, // semop
            // POSIX message queues
            180, // mq_open
            181, // mq_unlink
        )

    internal fun extraUnconditionalEpermNrs(arch: Arch): List<Int> =
        when (arch) {
            Arch.AMD64 -> AMD64_EXTRA_EPERM_NRS
            Arch.AARCH64 -> AARCH64_EXTRA_EPERM_NRS
            else -> error("Unsupported architecture for PortalWorkerSeccompComposer extra denylist: $arch")
        }

    fun compile(
        arch: Arch,
        selfPid: Int,
    ): BpfProgram<BpfStatus.Verified> {
        require(selfPid > 0) { "selfPid must be positive: $selfPid" }
        val builder =
            BpfProgram
                .builder()
                .checkArch(arch)
                .loadSyscallNr()

        emitCloneAndPrctlRules(builder, arch)
        emitSignalRules(builder, arch, selfPid)
        emitAsyncSignalRules(builder, arch)
        emitResourceRules(builder, arch)
        emitUnconditionalDenylist(builder, arch)

        val program = builder.ret(SeccompAction.ACT_ALLOW).build()
        return BpfStaticVerifier.verify(program)
    }

    private fun emitCloneAndPrctlRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        builder.expect(Syscall.CLONE3, arch) { deny(NativeConstants.ENOSYS) }
        builder.expect(Syscall.CLONE, arch) {
            val denyLabel = nextLabel("worker_clone_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
            jumpIfSet(CLONE_THREAD_FLAG, jf = denyLabel)
            allow()
            mark(denyLabel)
            deny(NativeConstants.EPERM)
        }
        builder.expect(Syscall.PRCTL, arch) {
            val allowLabel = nextLabel("worker_prctl_allow")
            val denyLabel = nextLabel("worker_prctl_deny")
            loadAbsolute(argHi(0))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(0))
            for (option in SAFE_PRCTL_OPTIONS) {
                jumpIfEqual(option, jt = allowLabel)
            }
            mark(denyLabel)
            deny(NativeConstants.EPERM)
            mark(allowLabel)
            allow()
        }
    }

    private fun emitSignalRules(
        builder: BpfBuilder.Active,
        arch: Arch,
        selfPid: Int,
    ) {
        builder.expect(Syscall.KILL, arch) { emitSelfTgidOnly(selfPid, "kill") }
        builder.expect(Syscall.TGKILL, arch) { emitSelfTgidOnly(selfPid, "tgkill") }
    }

    private fun BpfBuilder.Active.emitSelfTgidOnly(
        selfPid: Int,
        prefix: String,
    ): BpfBuilder.Terminated {
        val denyLabel = nextLabel("worker_${prefix}_deny")
        loadAbsolute(argHi(0))
        jumpIfEqual(0, jf = denyLabel)
        loadAbsolute(argLo(0))
        jumpIfEqual(selfPid, jf = denyLabel)
        allow()
        mark(denyLabel)
        return deny(NativeConstants.EPERM)
    }

    private fun emitAsyncSignalRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        builder.expect(Syscall.FCNTL, arch) {
            val allowLabel = nextLabel("worker_fcntl_allow")
            val denyLabel = nextLabel("worker_fcntl_deny")
            val checkSetfl = nextLabel("worker_fcntl_setfl")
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
            val allowLabel = nextLabel("worker_ioctl_allow")
            val denyLabel = nextLabel("worker_ioctl_deny")
            loadAbsolute(argHi(1))
            jumpIfEqual(0, jf = denyLabel)
            loadAbsolute(argLo(1))
            for (req in ALLOWED_IOCTL_REQUESTS) {
                jumpIfEqual(req, jt = allowLabel)
            }
            mark(denyLabel)
            deny(NativeConstants.EPERM)
            mark(allowLabel)
            allow()
        }
    }

    private fun emitResourceRules(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        for (syscall in RESOURCE_SELF_ONLY_SYSCALLS) {
            builder.expect(syscall, arch) {
                val denyLabel = nextLabel("worker_${syscall.name.lowercase()}_deny")
                loadAbsolute(argHi(0))
                jumpIfEqual(0, jf = denyLabel)
                loadAbsolute(argLo(0))
                jumpIfEqual(0, jf = denyLabel)
                allow()
                mark(denyLabel)
                deny(NativeConstants.EPERM)
            }
        }
        builder.expect(Syscall.SETPRIORITY, arch) {
            val denyLabel = nextLabel("worker_setpriority_deny")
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
    }

    private fun emitUnconditionalDenylist(
        builder: BpfBuilder.Active,
        arch: Arch,
    ) {
        val critical = BpfFilter.getJvmCriticalNrs(arch)
        val nrs =
            (UNCONDITIONAL_EPERM_SYSCALLS.map { it.numberFor(arch) } + extraUnconditionalEpermNrs(arch))
                .filter { it >= 0 }
                .distinct()
                .sorted()
        require(nrs.none { it in critical }) {
            "Portal worker Seccomp denylist overlapped JVM critical syscalls: ${nrs.filter { it in critical }}"
        }
        builder.loadAbsolute(BpfFilter.SECCOMP_DATA_NR_OFFSET)
        val denyLabel = builder.nextLabel("worker_eperm")
        val skipLabel = builder.nextLabel("worker_allow")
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
