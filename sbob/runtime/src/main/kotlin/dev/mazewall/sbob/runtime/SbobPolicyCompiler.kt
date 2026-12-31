package dev.mazewall.sbob.runtime

import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.ProcessPolicyBuilder
import dev.mazewall.enforcer.api.Uncompiled
import dev.mazewall.enforcer.api.WorkerPolicyBuilder
import dev.mazewall.enforcer.api.restrictSocketDomains
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.WriteProfile
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Compiled Stage K0 (`premain` / early binary hook) kernel policy derived from `sbob-jvm.yaml`. */
public data class StageK0Plan(
    public val runtimeKind: RuntimeKind,
    public val writeProfile: WriteProfile,
    public val seccompPolicy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
    public val blockedSyscalls: Set<Syscall>,
    public val enosysSyscalls: Set<Syscall>,
    public val landlockWritePaths: Set<Path>?,
    public val requiresIoUringPerTaskRestriction: Boolean,
    public val allowIoUringConnect: Boolean,
    public val allowedSocketDomains: Set<Int>,
)

/** Compiled Stage K1 (`ApplicationReadyEvent` ratchet) kernel policy derived from `sbob-jvm.yaml`. */
public data class StageK1Plan(
    public val runtimeKind: RuntimeKind,
    public val writeProfile: WriteProfile,
    public val seccompPolicy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>,
    public val droppedSyscalls: Set<Syscall>,
    public val landlockNarrowedWritePaths: Set<Path>?,
    public val requiresPathScopedLandlockTsync: Boolean,
    public val phase0PreInitClasses: List<String>,
    public val verifyNoIoUringSqThread: Boolean,
)

/**
 * Translates signed `sbob-jvm.yaml` process/steady-state effect ceilings, runtime kind, and scoped
 * entrypoints into immutable `:enforcer` Seccomp and Landlock plans without `java.lang.foreign` leaks.
 */
public object SbobPolicyCompiler {
    private const val ERRNO_ENOSYS = 38
    private const val AF_UNIX = 1
    private const val AF_INET = 2
    private const val AF_INET6 = 10
    private const val AF_NETLINK = 16

    private val ioUringSyscalls: Set<Syscall> =
        setOf(
            Syscall.IO_URING_SETUP,
            Syscall.IO_URING_ENTER,
            Syscall.IO_URING_REGISTER,
        )

    private val kernelAbuseDenylist: Set<Syscall> =
        setOf(
            Syscall.PTRACE,
            Syscall.PROCESS_VM_READV,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_GETFD,
            Syscall.OPEN_BY_HANDLE_AT,
            Syscall.BPF,
            Syscall.INIT_MODULE,
            Syscall.FINIT_MODULE,
            Syscall.PERF_EVENT_OPEN,
            Syscall.USERFAULTFD,
            Syscall.MEMFD_SECRET,
            Syscall.MOUNT,
            Syscall.UMOUNT2,
            Syscall.MOVE_MOUNT,
            Syscall.FSOPEN,
            Syscall.OPEN_TREE,
            Syscall.PIVOT_ROOT,
            Syscall.CHROOT,
            Syscall.UNSHARE,
            Syscall.SETNS,
            Syscall.SHMGET,
            Syscall.SHMAT,
            Syscall.SHMCTL,
            Syscall.KEYCTL,
            Syscall.ADD_KEY,
            Syscall.REQUEST_KEY,
        )

    // Path-based mutating syscalls intentionally preserve FD-backed MEMFD_CREATE and FTRUNCATE for ZGC.
    private val pathWriteMutateSyscalls: Set<Syscall> =
        setOf(
            Syscall.UNLINK,
            Syscall.UNLINKAT,
            Syscall.MKDIR,
            Syscall.MKDIRAT,
            Syscall.RMDIR,
            Syscall.RENAME,
            Syscall.RENAMEAT,
            Syscall.RENAMEAT2,
            Syscall.SYMLINK,
            Syscall.SYMLINKAT,
            Syscall.LINK,
            Syscall.LINKAT,
            Syscall.CREAT,
            Syscall.TRUNCATE,
            Syscall.CHMOD,
            Syscall.FCHMOD,
            Syscall.FCHMODAT,
            Syscall.FCHMODAT2,
            Syscall.CHOWN,
            Syscall.FCHOWN,
            Syscall.FCHOWNAT,
            Syscall.LCHOWN,
            Syscall.UTIME,
            Syscall.UTIMES,
            Syscall.UTIMENSAT,
            Syscall.MKNOD,
            Syscall.MKNODAT,
            Syscall.SETXATTR,
            Syscall.LSETXATTR,
            Syscall.FSETXATTR,
            Syscall.SETXATTRAT,
            Syscall.REMOVEXATTR,
            Syscall.LREMOVEXATTR,
            Syscall.FREMOVEXATTR,
            Syscall.REMOVEXATTRAT,
        )

    private val fsReadSyscalls: Set<Syscall> =
        setOf(
            Syscall.OPEN,
            Syscall.OPENAT,
            Syscall.OPENAT2,
            Syscall.STATX,
            Syscall.FSTATAT,
            Syscall.READLINK,
            Syscall.READLINKAT,
        )

    private val socketCreationEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )

    private val outboundSendEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
        )

    private fun computeAllowedSocketDomains(absent: Set<JvmEffect>): Set<Int> {
        if (socketCreationEffects.all { it in absent }) {
            return emptySet()
        }
        val allowIp =
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in absent ||
                JvmEffect.JVM_EFFECT_NET_DATAGRAM !in absent ||
                JvmEffect.JVM_EFFECT_NET_BIND_LISTEN !in absent
        return buildSet {
            if (JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET !in absent) {
                add(AF_UNIX)
            }
            if (allowIp) {
                add(AF_INET)
                add(AF_INET6)
            }
            add(AF_NETLINK)
        }
    }

    internal val w0SinkWritePaths: Set<Path> =
        setOf(
            Path.of("/dev/null"),
            Path.of("/dev/stdout"),
            Path.of("/dev/stderr"),
        )

    /** Returns `true` when [kind] requires strict W^X (`allowMmapExec = false`). */
    public fun deniesExecutableMappings(kind: RuntimeKind): Boolean =
        when (kind) {
            RuntimeKind.HOTSPOT_AOT -> false
            RuntimeKind.GRAALVM_NATIVE -> true
        }

    /** Compiles Stage K0 (`absentAndDenied`) confinement plan from [profile]. */
    public fun compileStageK0(
        profile: SbobJvmProfile,
        writableOverridePaths: Set<Path> = emptySet(),
        tempDir: Path = Path.of(System.getProperty("java.io.tmpdir", "/tmp")),
    ): StageK0Plan {
        val denyExecMappings = deniesExecutableMappings(profile.runtimeKind)
        val absent = profile.processEffects.absentAndDenied.toSet()
        val allowedDomains = computeAllowedSocketDomains(absent)
        val writeProfile = profile.processEffects.writeProfile
        val ioUringAbsent = JvmEffect.JVM_EFFECT_IO_URING in absent
        val enosys = if (ioUringAbsent) ioUringSyscalls else emptySet()
        val blocked = collectProcessBlockedSyscalls(absent, enforcePathWriteDeny = writeProfile == WriteProfile.W0 && writableOverridePaths.isEmpty())
        val builder = ProcessPolicyBuilder.denyList()
        if (denyExecMappings) builder.denyExecutableMappings()
        for (syscall in blocked) {
            builder.block(syscall)
        }
        builder.restrictSocketDomains(allowedDomains)
        val enosysAction = SeccompAction.ACT_ERRNO(ERRNO_ENOSYS)
        for (syscall in enosys) {
            builder.addAction(enosysAction, syscall)
        }
        val landlockWrites =
            if (writableOverridePaths.isNotEmpty()) {
                w0SinkWritePaths + writableOverridePaths
            } else {
                when (writeProfile) {
                    WriteProfile.W0 -> w0SinkWritePaths
                    WriteProfile.W1 -> w0SinkWritePaths.plusElement(tempDir)
                    WriteProfile.W2 -> null
                }
            }
        return StageK0Plan(
            runtimeKind = profile.runtimeKind,
            writeProfile = writeProfile,
            seccompPolicy = builder.build(),
            blockedSyscalls = blocked,
            enosysSyscalls = enosys,
            landlockWritePaths = landlockWrites,
            requiresIoUringPerTaskRestriction = !ioUringAbsent,
            allowIoUringConnect = JvmEffect.JVM_EFFECT_NET_CONNECT_TCP in profile.processEffects.required,
            allowedSocketDomains = allowedDomains,
        )
    }

    /** Compiles Stage K1 (`steadyStatePostStartupDrop`) ratchet plan from [profile]. */
    public fun compileStageK1(
        profile: SbobJvmProfile,
        writableOverridePaths: Set<Path> = emptySet(),
    ): StageK1Plan {
        val denyExecMappings = deniesExecutableMappings(profile.runtimeKind)
        val drops = profile.processEffects.steadyStatePostStartupDrop.toSet()
        val cumulativeDenied = profile.processEffects.absentAndDenied.toSet() + drops
        val writeProfile = profile.processEffects.writeProfile
        val droppedWrite = JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in drops
        val enforcePathWriteDeny = droppedWrite && writableOverridePaths.isEmpty()
        val droppedSyscalls = collectStageK1Syscalls(drops, cumulativeDenied, enforcePathWriteDeny)
        val builder = ProcessPolicyBuilder.denyList()
        if (denyExecMappings) builder.denyExecutableMappings()
        for (syscall in droppedSyscalls) {
            builder.block(syscall)
        }
        if (drops.any { it in socketCreationEffects }) {
            builder.restrictSocketDomains(computeAllowedSocketDomains(cumulativeDenied))
        }
        val narrowedLandlock =
            when (writeProfile) {
                WriteProfile.W1, WriteProfile.W2 ->
                    when {
                        writableOverridePaths.isNotEmpty() -> w0SinkWritePaths + writableOverridePaths
                        droppedWrite -> w0SinkWritePaths
                        else -> null
                    }
                WriteProfile.W0 -> if (droppedWrite) w0SinkWritePaths else null
            }
        val pathScopedNarrowing = (writeProfile == WriteProfile.W1 || writeProfile == WriteProfile.W2) && writableOverridePaths.isNotEmpty()
        return StageK1Plan(
            runtimeKind = profile.runtimeKind,
            writeProfile = writeProfile,
            seccompPolicy = builder.build(),
            droppedSyscalls = droppedSyscalls,
            landlockNarrowedWritePaths = narrowedLandlock,
            requiresPathScopedLandlockTsync = pathScopedNarrowing,
            phase0PreInitClasses = profile.classUniverse.phase0PreInitClasses,
            verifyNoIoUringSqThread = JvmEffect.JVM_EFFECT_IO_URING in profile.processEffects.required,
        )
    }

    /** Compiles a thread-local `:enforcer` [WorkerPolicyBuilder] enclave for one [SbobJvmProfile.ScopedEntrypoint]. */
    public fun compileScopedEntrypointPolicy(
        profile: SbobJvmProfile,
        entrypoint: SbobJvmProfile.ScopedEntrypoint,
    ): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> {
        val denyExecMappings = deniesExecutableMappings(profile.runtimeKind)
        val cumulativeDenied =
            profile.processEffects.absentAndDenied.toSet() +
                profile.processEffects.steadyStatePostStartupDrop.toSet() +
                entrypoint.deniedEffects.toSet()
        val blocked = collectWorkerBlockedSyscalls(cumulativeDenied)
        val builder = WorkerPolicyBuilder.denyList()
        if (denyExecMappings) builder.denyExecutableMappings()
        for (syscall in blocked) {
            builder.block(syscall)
        }
        builder.restrictSocketDomains(computeAllowedSocketDomains(cumulativeDenied))
        val enosys = SeccompAction.ACT_ERRNO(ERRNO_ENOSYS)
        for (syscall in ioUringSyscalls) {
            builder.addAction(enosys, syscall)
        }
        return builder.build()
    }

    private fun collectProcessBlockedSyscalls(
        absent: Set<JvmEffect>,
        enforcePathWriteDeny: Boolean,
    ): Set<Syscall> {
        val blocked = linkedSetOf<Syscall>()
        blocked.addAll(kernelAbuseDenylist)
        addCommonEffectDenials(absent, blocked)
        if (enforcePathWriteDeny) {
            blocked.addAll(pathWriteMutateSyscalls)
        }
        if (socketCreationEffects.all { it in absent }) {
            blocked.add(Syscall.SOCKET)
        }
        return blocked
    }

    private fun collectStageK1Syscalls(
        drops: Set<JvmEffect>,
        cumulativeDenied: Set<JvmEffect>,
        enforcePathWriteDeny: Boolean,
    ): Set<Syscall> {
        val blocked = linkedSetOf<Syscall>()
        addCommonEffectDenials(drops, blocked)
        if (drops.any { it in outboundSendEffects } && outboundSendEffects.all { it in cumulativeDenied }) {
            blocked.addAll(listOf(Syscall.CONNECT, Syscall.SENDMSG, Syscall.SENDMMSG))
        }
        if (enforcePathWriteDeny) {
            blocked.addAll(pathWriteMutateSyscalls)
        }
        if (drops.any { it in socketCreationEffects } && socketCreationEffects.all { it in cumulativeDenied }) {
            blocked.add(Syscall.SOCKET)
        }
        return blocked
    }

    private fun collectWorkerBlockedSyscalls(denied: Set<JvmEffect>): Set<Syscall> {
        val blocked = linkedSetOf<Syscall>()
        blocked.addAll(kernelAbuseDenylist)
        addCommonEffectDenials(denied, blocked)
        if (JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in denied) {
            blocked.addAll(pathWriteMutateSyscalls)
        }
        if (JvmEffect.JVM_EFFECT_FS_READ in denied) {
            blocked.addAll(fsReadSyscalls)
        }
        if (socketCreationEffects.all { it in denied }) {
            blocked.add(Syscall.SOCKET)
        }
        return blocked
    }

    private fun addCommonEffectDenials(
        effects: Set<JvmEffect>,
        dest: MutableSet<Syscall>,
    ) {
        if (JvmEffect.JVM_EFFECT_PROCESS_EXEC in effects) {
            dest.addAll(listOf(Syscall.EXECVE, Syscall.EXECVEAT, Syscall.FORK, Syscall.VFORK))
        }
        if (JvmEffect.JVM_EFFECT_NET_BIND_LISTEN in effects) {
            dest.addAll(listOf(Syscall.BIND, Syscall.LISTEN))
        }
        if (JvmEffect.JVM_EFFECT_NET_ACCEPT in effects) {
            dest.addAll(listOf(Syscall.ACCEPT, Syscall.ACCEPT4))
        }
        // OpenJDK sun.nio.ch.UnixDispatcher requires anonymous socketpair(AF_UNIX, SOCK_STREAM, 0) for its
        // internal preCloseFD sentinel; external connections and datagram sends are blocked via CONNECT/SENDMSG/SENDMMSG.
        // SENDTO is intentionally left unblocked at syscall-number granularity because ARM64 lowers send() to
        // sendto(..., NULL, 0) on socketpair FDs.
        if (outboundSendEffects.all { it in effects }) {
            dest.addAll(listOf(Syscall.CONNECT, Syscall.SENDMSG, Syscall.SENDMMSG))
        }
    }
}
