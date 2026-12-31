package dev.mazewall.seccomp

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.platform.syscall.SyscallGroups
import dev.mazewall.seccomp.SeccompComposerPrimitives.CLONE_THREAD_FLAG
import dev.mazewall.seccomp.SeccompComposerPrimitives.argHi
import dev.mazewall.seccomp.SeccompComposerPrimitives.argLo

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
    private val ALLOWED_IOCTL_REQUESTS: List<Int> =
        listOf(
            NativeConstants.TCGETS,
            NativeConstants.FIONREAD,
            NativeConstants.FIONBIO,
            NativeConstants.FIOCLEX,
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
            // File locking & cross-process inspection, signaling, namespaces, mounts & kernel attack surface
            Syscall.FLOCK,
            Syscall.PTRACE,
            Syscall.PROCESS_VM_READV,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_OPEN,
            Syscall.PIDFD_GETFD,
            Syscall.PIDFD_SEND_SIGNAL,
            Syscall.TKILL,
            Syscall.RT_SIGQUEUEINFO,
            Syscall.RT_TGSIGQUEUEINFO,
            Syscall.SPLICE,
            Syscall.TEE,
            Syscall.VMSPLICE,
            Syscall.SETSID,
            Syscall.SETPGID,
        ) + SeccompComposerPrimitives.CROSS_PROCESS_AND_KERNEL_SURFACE_SYSCALLS +
            SeccompComposerPrimitives.READ_ONLY_FS_MUTATION_SYSCALLS

    internal val SCRATCH_ALLOWED_FS_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.TRUNCATE,
            Syscall.FTRUNCATE,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.CREAT,
            Syscall.UTIME,
            Syscall.UTIMES,
            Syscall.UTIMENSAT,
        )

    internal fun unconditionalEpermSyscalls(allowScratchFsWrites: Boolean): List<Syscall> =
        if (allowScratchFsWrites) {
            UNCONDITIONAL_EPERM_SYSCALLS.filterNot { it in SCRATCH_ALLOWED_FS_SYSCALLS }
        } else {
            UNCONDITIONAL_EPERM_SYSCALLS
        }

    internal fun extraUnconditionalEpermNrs(arch: Arch): List<Int> = SyscallGroups.numbersFor(arch, SyscallGroups.EXTRA_HARDENING_ALL)

    internal fun installFlags(logDenials: Boolean = false): Long =
        if (logDenials) {
            SeccompInstallMode.ProcessWideTsyncWithLog.kernelFlags()
        } else {
            SeccompInstallMode.ProcessWideTsync.kernelFlags()
        }

    fun compile(
        arch: Arch,
        selfPid: Int,
        allowScratchFsWrites: Boolean = false,
        allowMmapExec: Boolean = true,
    ): BpfProgram<BpfStatus.Verified> {
        require(selfPid > 0) { "selfPid must be positive: $selfPid" }
        val customRules =
            buildList {
                add(BpfCustomRule(syscalls = listOf(Syscall.CLONE3), label = "worker_clone3") { deny(NativeConstants.ENOSYS) })
                add(
                    BpfCustomRule(syscalls = listOf(Syscall.CLONE), label = "worker_clone") {
                        val denyLabel = nextLabel("worker_clone_deny")
                        loadAbsolute(argHi(0))
                        jumpIfEqual(0, jf = denyLabel)
                        loadAbsolute(argLo(0))
                        jumpIfSet(NativeConstants.CLONE_NEW_MASK, jt = denyLabel)
                        jumpIfSet(CLONE_THREAD_FLAG, jf = denyLabel)
                        allow()
                        mark(denyLabel)
                        deny(NativeConstants.EPERM)
                    },
                )
                add(SeccompComposerPrimitives.prctlAllowlistCustomRule(SeccompComposerPrimitives.SAFE_PRCTL_OPTIONS, "worker"))
                if (!allowMmapExec) {
                    addAll(SeccompComposerPrimitives.wxMemoryProtectionCustomRules(allowDynamicSharedLibs = false, labelPrefix = "worker"))
                }
                add(BpfCustomRule(syscalls = listOf(Syscall.KILL), label = "worker_kill") { emitSelfTgidOnly(selfPid, "kill") })
                add(BpfCustomRule(syscalls = listOf(Syscall.TGKILL), label = "worker_tgkill") { emitSelfTgidOnly(selfPid, "tgkill") })
                add(
                    BpfCustomRule(syscalls = listOf(Syscall.FCNTL), label = "worker_fcntl") {
                        val denyLabel = nextLabel("worker_fcntl_deny")
                        loadAbsolute(argHi(1))
                        jumpIfEqual(0, jf = denyLabel)
                        loadAbsolute(argLo(1))
                        for (cmd in SeccompComposerPrimitives.DENIED_WORKER_FCNTL_COMMANDS) {
                            jumpIfEqual(cmd, jt = denyLabel)
                        }
                        allow()
                        mark(denyLabel)
                        deny(NativeConstants.EPERM)
                    },
                )
                add(
                    BpfCustomRule(syscalls = listOf(Syscall.IOCTL), label = "worker_ioctl") {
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
                    },
                )
                addAll(SeccompComposerPrimitives.resourceSelfOnlyCustomRules("worker"))
            }
        return BpfRuleCompiler.compile(
            BpfRuleSet(
                arch = arch,
                customRules = customRules,
                actionGroups =
                    listOf(
                        BpfActionGroup(
                            action = SeccompAction.ACT_ERRNO(NativeConstants.EPERM),
                            syscalls = unconditionalEpermSyscalls(allowScratchFsWrites),
                            extraNumbers = extraUnconditionalEpermNrs(arch),
                            labelPrefix = "worker_eperm",
                        ),
                    ),
                criticalOverlapMessagePrefix = "Portal worker Seccomp denylist overlapped JVM critical syscalls",
            ),
        )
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
}
