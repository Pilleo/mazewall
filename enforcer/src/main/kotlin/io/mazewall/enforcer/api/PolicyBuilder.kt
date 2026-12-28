package io.mazewall.enforcer.api

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.engine.*
import io.mazewall.enforcer.internal.JvmClasspathPaths
import io.mazewall.enforcer.state.*
import io.mazewall.platform.lifecycle.SandboxedPath
import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import io.mazewall.platform.syscall.SyscallGroups

/**
 * A builder for creating immutable [PolicyDefinition] instances.
 *
 * ### Signal Management & Signal Mask Inheritance Warning
 * Standard JVM thread management and modern asynchronous or virtual-thread (Loom) frameworks rely on POSIX
 * signals and signal mask manipulation for I/O interruption, thread parking, and proper thread lifecycle operations.
 * When a new thread is spawned, it inherits the signal mask of its parent. If a seccomp policy blocks or restricts
 * `rt_sigprocmask` or `rt_sigaction`, a newly spawned thread can become permanently trapped with blocked signals.
 * This may lead to unkillable threads, missed thread interruptions (e.g. `Thread.interrupt()` failing to wake up
 * blocked I/O), or JVM instability.
 * Therefore, policies should ideally allow `rt_sigprocmask` and `rt_sigaction` for standard JVM thread management.
 * Note that the compiler automatically whitelists these critical JVM system calls in `BpfFilter.getJvmCriticalNrs`
 * to protect against thread desynchronization and signal mask inheritance failures.
 *
 * @param S The [PolicyScope] (ProcessWideSafe or ThreadLocalOnly).
 */
internal class PolicyBuilder<S : PolicyScope> internal constructor() {
    private var defaultAction: SeccompAction = SeccompAction.ACT_ALLOW
    private val syscallActions: MutableMap<Syscall, SeccompAction> = mutableMapOf()
    private var allowMmapExec: Boolean = true
    private var explicitAllowMmapExec: Boolean? = null
    private var allowNonThreadClone: Boolean = false

    /**
     * WARNING: Extremely dangerous and inherently vulnerable to concurrent memory mutation attacks (TOCTOU)
     * by sibling threads. See [allowUnsafePrctl] for details.
     */
    private var allowUnsafePrctl: Boolean = false
    private var lockIntelCet: Boolean = false
    internal var allowIoUringWithKernelRestriction: Boolean = false
    private val allowedFsReadPaths: MutableSet<SandboxedPath> = mutableSetOf()
    private val allowedFsWritePaths: MutableSet<SandboxedPath> = mutableSetOf()
    internal val allowedFsExecutePaths: MutableSet<SandboxedPath> = mutableSetOf()
    internal var tcpConnectPolicy: TcpPortPolicy = TcpPortPolicy.Unrestricted
    internal var tcpBindPolicy: TcpPortPolicy = TcpPortPolicy.Unrestricted
    internal var allowedSocketDomains: Set<Int>? = null
    private val customViolationPhrases: MutableList<String> = mutableListOf()
    private val customViolationRegexes: MutableList<Regex> = mutableListOf()
    private var filesystemRestricted: Boolean = false
    private var claimsProcessScope: Boolean = false

    @IgnorableReturnValue
    public fun defaultAction(action: SeccompAction): PolicyBuilder<S> {
        this.defaultAction = action
        return this
    }

    @IgnorableReturnValue
    public fun addAction(
        action: SeccompAction,
        vararg syscalls: Syscall,
    ): PolicyBuilder<S> {
        for (sys in syscalls) syscallActions[sys] = action
        return this
    }

    @IgnorableReturnValue
    public fun block(vararg syscalls: Syscall): PolicyBuilder<S> = addAction(SeccompAction.ACT_ERRNO(), *syscalls)

    @IgnorableReturnValue
    internal fun blockAll(syscalls: Iterable<Syscall>): PolicyBuilder<S> {
        for (sys in syscalls) syscallActions[sys] = SeccompAction.ACT_ERRNO()
        return this
    }

    @IgnorableReturnValue
    public fun allow(vararg syscalls: Syscall): PolicyBuilder<S> = addAction(SeccompAction.ACT_ALLOW, *syscalls)

    /** Uncompiled-definition only. Installed kernel filters cannot grow. */
    @IgnorableReturnValue
    public fun unblock(vararg syscalls: Syscall): PolicyBuilder<S> {
        for (sys in syscalls) syscallActions.remove(sys)
        return this
    }

    @IgnorableReturnValue
    public fun blockProcessCreation(): PolicyBuilder<S> =
        apply {
            blockAll(SyscallGroups.PROCESS_EXEC)
            block(Syscall.MEMFD_CREATE, Syscall.MEMFD_SECRET)
            block(Syscall.FORK, Syscall.VFORK, Syscall.UNSHARE, Syscall.SETNS)
            block(Syscall.USERFAULTFD, Syscall.BPF)
            blockAll(SyscallGroups.IO_URING)
        }

    @IgnorableReturnValue
    public fun blockCrossProcessInspection(): PolicyBuilder<S> =
        apply {
            block(Syscall.PTRACE, Syscall.PROCESS_VM_READV, Syscall.PROCESS_VM_WRITEV, Syscall.PIDFD_GETFD)
        }

    @IgnorableReturnValue
    public fun blockNetwork(): PolicyBuilder<S> =
        apply {
            blockAll(SyscallGroups.NETWORK_ALL)
            blockAll(SyscallGroups.IO_URING)
        }

    @IgnorableReturnValue
    public fun blockFilesystemMutations(): PolicyBuilder<S> =
        apply {
            block(Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2)
            block(Syscall.LINK, Syscall.LINKAT, Syscall.UNLINK, Syscall.UNLINKAT)
            block(Syscall.SYMLINK, Syscall.SYMLINKAT)
            block(Syscall.MKDIR, Syscall.MKDIRAT, Syscall.RMDIR)
            block(Syscall.CREAT, Syscall.TRUNCATE, Syscall.FTRUNCATE)
            block(Syscall.CHMOD, Syscall.FCHMOD, Syscall.FCHMODAT)
        }

    @IgnorableReturnValue
    public fun denyExecutableMappings(): PolicyBuilder<S> = setExecutableMappings(false)

    @IgnorableReturnValue
    public fun base(policy: PolicyDefinition<S>): PolicyBuilder<S> = copyBaseFrom(policy)

    @IgnorableReturnValue
    internal fun copyBaseFrom(
        policy: PolicyDefinition<*>,
        adoptDefaultAction: Boolean = false,
    ): PolicyBuilder<S> {
        if (adoptDefaultAction) {
            this.defaultAction = policy.defaultAction
        } else if (this.defaultAction is SeccompAction.ACT_ERRNO) {
            require(policy.defaultAction is SeccompAction.ACT_ERRNO) {
                "Cannot copy base policy with defaultAction=${policy.defaultAction} onto an allow-list builder (defaultAction=${this.defaultAction}). " +
                    "Use from(base) to inherit the base policy's default action."
            }
            this.defaultAction = policy.defaultAction
        } else if (policy.defaultAction is SeccompAction.ACT_ERRNO) {
            this.defaultAction = policy.defaultAction
        }
        this.syscallActions.putAll(policy.syscallActions)
        if (explicitAllowMmapExec == null) {
            this.allowMmapExec = policy.allowMmapExec
        }
        if (policy.allowNonThreadClone) allowNonThreadClone = true
        if (policy.allowUnsafePrctl) allowUnsafePrctl = true
        if (policy.lockIntelCet) lockIntelCet = true
        this.allowIoUringWithKernelRestriction = this.allowIoUringWithKernelRestriction || policy.allowIoUringWithKernelRestriction
        allowedFsReadPaths.addAll(policy.allowedFsReadPaths)
        allowedFsWritePaths.addAll(policy.allowedFsWritePaths)
        allowedFsExecutePaths.addAll(policy.allowedFsExecutePaths)
        filesystemRestricted = filesystemRestricted || policy.enforceFilesystemLandlock
        tcpConnectPolicy = tcpConnectPolicy.intersect(policy.tcpConnectPolicy)
        tcpBindPolicy = tcpBindPolicy.intersect(policy.tcpBindPolicy)
        allowedSocketDomains =
            when {
                allowedSocketDomains == null -> policy.allowedSocketDomains
                policy.allowedSocketDomains == null -> allowedSocketDomains
                else -> checkNotNull(allowedSocketDomains).intersect(checkNotNull(policy.allowedSocketDomains))
            }
        customViolationPhrases.addAll(policy.customViolationPhrases)
        customViolationRegexes.addAll(policy.customViolationRegexes)
        return this
    }

    @IgnorableReturnValue
    internal fun restrictSocketDomains(domains: Set<Int>): PolicyBuilder<S> {
        val current = allowedSocketDomains
        allowedSocketDomains = if (current == null) domains.toSet() else current.intersect(domains)
        return this
    }

    public fun allowFsRead(path: String): PolicyBuilder<PolicyScope.ThreadLocalOnly> = allowFsRead(SandboxedPath.of(path, allowNonExistent = true))

    public fun allowFsRead(path: SandboxedPath): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { allowedFsReadPaths.add(path) }

    public fun allowJvmClasspath(): PolicyBuilder<PolicyScope.ThreadLocalOnly> {
        val resolved =
            JvmClasspathPaths.resolve(
                javaHome = System.getProperty("java.home"),
                classPath = System.getProperty("java.class.path"),
                modulePath = System.getProperty("jdk.module.path"),
            )
        return snapshotAsThreadLocal().apply {
            allowedFsReadPaths.addAll(resolved)
        }
    }

    public fun allowFsWrite(path: String): PolicyBuilder<PolicyScope.ThreadLocalOnly> = allowFsWrite(SandboxedPath.of(path, allowNonExistent = true))

    public fun allowFsWrite(path: SandboxedPath): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { allowedFsWritePaths.add(path) }

    /**
     * Creates an independent [PolicyBuilder] typed as [PolicyScope.ThreadLocalOnly], carrying a
     * deep copy of this builder's state.
     *
     * Soundness contract (issue-20260823-135554): adding filesystem rules requires the
     * thread-local scope. Promotion must therefore never mutate the receiver — a caller holding a
     * `PolicyBuilder<ProcessWideSafe>` reference keeps building process-wide definitions whose
     * content always matches their static type.
     */
    internal fun snapshotAsThreadLocal(): PolicyBuilder<PolicyScope.ThreadLocalOnly> =
        PolicyBuilder<PolicyScope.ThreadLocalOnly>().also { snapshot ->
            snapshot.defaultAction = defaultAction
            snapshot.syscallActions.putAll(syscallActions)
            snapshot.allowMmapExec = allowMmapExec
            snapshot.explicitAllowMmapExec = explicitAllowMmapExec
            snapshot.allowNonThreadClone = allowNonThreadClone
            snapshot.allowUnsafePrctl = allowUnsafePrctl
            snapshot.lockIntelCet = lockIntelCet
            snapshot.allowedFsReadPaths.addAll(allowedFsReadPaths)
            snapshot.allowedFsWritePaths.addAll(allowedFsWritePaths)
            snapshot.allowedFsExecutePaths.addAll(allowedFsExecutePaths)
            snapshot.tcpConnectPolicy = tcpConnectPolicy
            snapshot.tcpBindPolicy = tcpBindPolicy
            snapshot.allowedSocketDomains = allowedSocketDomains?.toSet()
            snapshot.customViolationPhrases.addAll(customViolationPhrases)
            snapshot.customViolationRegexes.addAll(customViolationRegexes)
            snapshot.allowIoUringWithKernelRestriction = allowIoUringWithKernelRestriction
            snapshot.filesystemRestricted = filesystemRestricted
        }

    /**
     * Allows or denies executable memory mappings (`mmap`/`mprotect` with `PROT_EXEC`).
     * HotSpot JIT requires `true`; use [denyExecutableMappings] for GraalVM Native Image / strict W^X.
     */
    @IgnorableReturnValue
    public fun allowMmapExec(): PolicyBuilder<S> {
        return setExecutableMappings(true)
    }

    @IgnorableReturnValue
    internal fun setExecutableMappings(allow: Boolean): PolicyBuilder<S> {
        this.allowMmapExec = allow
        this.explicitAllowMmapExec = allow
        return this
    }

    @IgnorableReturnValue
    internal fun setNonThreadClone(allow: Boolean): PolicyBuilder<S> {
        allowNonThreadClone = allow
        return this
    }

    @IgnorableReturnValue
    internal fun setUnsafePrctl(allow: Boolean): PolicyBuilder<S> {
        allowUnsafePrctl = allow
        return this
    }

    internal fun replaceFilesystemGrants(
        restricted: Boolean,
        readPaths: Collection<SandboxedPath> = emptyList(),
        writePaths: Collection<SandboxedPath> = emptyList(),
        executePaths: Collection<SandboxedPath> = emptyList(),
    ): PolicyBuilder<S> {
        allowedFsReadPaths.clear()
        allowedFsWritePaths.clear()
        allowedFsExecutePaths.clear()
        filesystemRestricted = restricted
        allowedFsReadPaths.addAll(readPaths)
        allowedFsWritePaths.addAll(writePaths)
        allowedFsExecutePaths.addAll(executePaths)
        return this
    }

    @IgnorableReturnValue
    public fun allowNonThreadClone(): PolicyBuilder<S> {
        this.allowNonThreadClone = true
        return this
    }

    /**
     * Allows unsafe prctl operations.
     *
     * WARNING: This option is extremely dangerous and inherently vulnerable to concurrent memory mutation
     * attacks (TOCTOU) by sibling threads. See [allowUnsafePrctl] for details.
     */
    @IgnorableReturnValue
    public fun allowUnsafePrctl(): PolicyBuilder<S> {
        this.allowUnsafePrctl = true
        return this
    }

    @IgnorableReturnValue
    public fun lockIntelCet(): PolicyBuilder<S> {
        this.lockIntelCet = true
        return this
    }

    @IgnorableReturnValue
    public fun customViolationPhrase(phrase: String): PolicyBuilder<S> {
        this.customViolationPhrases.add(phrase)
        return this
    }

    @IgnorableReturnValue
    public fun customViolationRegex(regex: Regex): PolicyBuilder<S> {
        this.customViolationRegexes.add(regex)
        return this
    }

    public fun build(): PolicyDefinition<S> {
        val enforceFilesystemLandlock =
            filesystemRestricted ||
                allowedFsReadPaths.isNotEmpty() ||
                allowedFsWritePaths.isNotEmpty() ||
                allowedFsExecutePaths.isNotEmpty()
        val finalSyscalls = syscallActions.toMutableMap()
        if (enforceFilesystemLandlock) {
            for (openSyscall in listOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)) {
                val existing = finalSyscalls[openSyscall]
                if (existing != SeccompAction.ACT_NOTIFY && existing != SeccompAction.ACT_LOG) {
                    finalSyscalls[openSyscall] = SeccompAction.ACT_ALLOW
                }
            }
        }
        PolicyDefinition.applyIoUringRules(
            enforceFilesystemLandlock = enforceFilesystemLandlock,
            hasRestrictedTcpPolicy = tcpConnectPolicy !is TcpPortPolicy.Unrestricted || tcpBindPolicy !is TcpPortPolicy.Unrestricted,
            defaultAction = defaultAction,
            syscalls = finalSyscalls,
            allowIoUringWithKernelRestriction = allowIoUringWithKernelRestriction,
        )
        return PolicyDefinition<S>(
            defaultAction = defaultAction,
            syscallActions = finalSyscalls,
            allowMmapExec = allowMmapExec,
            allowNonThreadClone = allowNonThreadClone,
            allowUnsafePrctl = allowUnsafePrctl,
            lockIntelCet = lockIntelCet,
            allowedFsReadPaths = allowedFsReadPaths.toSet(),
            allowedFsWritePaths = allowedFsWritePaths.toSet(),
            enforceFilesystemLandlock = enforceFilesystemLandlock,
            customViolationPhrases = customViolationPhrases.toList(),
            customViolationRegexes = customViolationRegexes.toList(),
            allowedFsExecutePaths = allowedFsExecutePaths.toSet(),
            tcpConnectPolicy = tcpConnectPolicy,
            tcpBindPolicy = tcpBindPolicy,
            allowIoUringWithKernelRestriction = allowIoUringWithKernelRestriction,
            allowedSocketDomains = allowedSocketDomains?.toSet(),
        ).frozenCopy().also { if (claimsProcessScope) it.claimProcessScope() }
    }

    internal companion object {
        fun process(): PolicyBuilder<PolicyScope.ProcessWideSafe> = PolicyBuilder<PolicyScope.ProcessWideSafe>().also { it.claimsProcessScope = true }
    }
}

internal fun PolicyBuilder<PolicyScope.ThreadLocalOnly>.baseAny(policy: PolicyDefinition<*>): PolicyBuilder<PolicyScope.ThreadLocalOnly> = copyBaseFrom(policy)

internal fun PolicyBuilder<*>.allowFsExecute(path: String): PolicyBuilder<PolicyScope.ThreadLocalOnly> = allowFsExecute(SandboxedPath.of(path, allowNonExistent = true))

internal fun PolicyBuilder<*>.allowFsExecute(path: SandboxedPath): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { allowedFsExecutePaths.add(path) }

internal fun PolicyBuilder<*>.tcpConnectPolicy(policy: TcpPortPolicy): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { tcpConnectPolicy = policy }

internal fun PolicyBuilder<*>.allowTcpConnectPortSet(ports: Set<Int>): PolicyBuilder<PolicyScope.ThreadLocalOnly> =
    snapshotAsThreadLocal().apply {
        tcpConnectPolicy =
            when (val current = tcpConnectPolicy) {
                TcpPortPolicy.Unrestricted -> TcpPortPolicy.AllowPorts(ports)
                is TcpPortPolicy.AllowPorts -> TcpPortPolicy.AllowPorts(current.ports + ports)
            }
    }

internal fun PolicyBuilder<*>.tcpBindPolicy(policy: TcpPortPolicy): PolicyBuilder<PolicyScope.ThreadLocalOnly> = snapshotAsThreadLocal().apply { tcpBindPolicy = policy }

internal fun PolicyBuilder<*>.allowTcpBindPortSet(ports: Set<Int>): PolicyBuilder<PolicyScope.ThreadLocalOnly> =
    snapshotAsThreadLocal().apply {
        tcpBindPolicy =
            when (val current = tcpBindPolicy) {
                TcpPortPolicy.Unrestricted -> TcpPortPolicy.AllowPorts(ports)
                is TcpPortPolicy.AllowPorts -> TcpPortPolicy.AllowPorts(current.ports + ports)
            }
    }
