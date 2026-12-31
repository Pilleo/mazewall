package dev.mazewall.seccomp

import dev.mazewall.enforcer.api.PolicyCompilationCache
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.PolicyScope
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.api.frozenCopy
import dev.mazewall.enforcer.api.hasWorkerFilesystemIntent
import dev.mazewall.enforcer.engine.FilterInstallationPlanner
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentRegistryEffect
import dev.mazewall.enforcer.state.ContainmentRegistryEffectInterpreter
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.enforcer.subprocess.SealedSpawnerRegistry
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.engine.RuntimeSnapshot
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

/**
 * Self-contained process-wide seccomp installer without Landlock, supervisor, or Platform dependencies.
 */
internal object ProcessFilterInstaller {
    private const val SELF_VERIFY_PROPERTY = "dev.mazewall.selfVerify"
    private val PROC_CMDLINE_PATH = Path.of("/proc/self/cmdline")
    private val APPLICATION_TARGET_FLAGS = setOf("--", "-jar", "-m", "--module")
    private val TWO_TOKEN_JVM_OPTIONS =
        setOf(
            "-cp",
            "-classpath",
            "--class-path",
            "-p",
            "--module-path",
            "--upgrade-module-path",
            "--add-modules",
            "--limit-modules",
            "--add-reads",
            "--add-exports",
            "--add-opens",
            "--patch-module",
            "--describe-module",
            "-d",
            "--source",
        )

    private class IncompatiblePolicyException(
        message: String,
    ) : IllegalStateException(message)

    internal val ELASTICSEARCH_BLOCKED_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.EXECVE,
            Syscall.EXECVEAT,
            Syscall.FORK,
            Syscall.VFORK,
        )

    internal val OPENSEARCH_BLOCKED_SYSCALLS: Set<Syscall> =
        ELASTICSEARCH_BLOCKED_SYSCALLS +
            setOf(
                Syscall.PTRACE,
                Syscall.PROCESS_VM_READV,
                Syscall.PROCESS_VM_WRITEV,
                Syscall.PIDFD_GETFD,
            )

    internal val DENY_PROCESS_CREATION_BLOCKED_SYSCALLS: Set<Syscall> =
        setOf(
            Syscall.EXECVE,
            Syscall.EXECVEAT,
            Syscall.FORK,
            Syscall.VFORK,
            Syscall.UNSHARE,
            Syscall.SETNS,
            Syscall.MEMFD_CREATE,
            Syscall.MEMFD_SECRET,
            Syscall.USERFAULTFD,
            Syscall.BPF,
            Syscall.IO_URING_SETUP,
            Syscall.IO_URING_ENTER,
            Syscall.IO_URING_REGISTER,
        )

    internal val MAZEWALL_BLOCKED_SYSCALLS: Set<Syscall> =
        OPENSEARCH_BLOCKED_SYSCALLS + DENY_PROCESS_CREATION_BLOCKED_SYSCALLS + Syscall.CLONE

    internal val IO_URING_SYSCALLS: Set<Syscall> =
        setOf(Syscall.IO_URING_SETUP, Syscall.IO_URING_ENTER, Syscall.IO_URING_REGISTER)

    internal val MEMFD_SYSCALLS: Set<Syscall> =
        setOf(Syscall.MEMFD_CREATE, Syscall.MEMFD_SECRET)

    internal val NAMESPACE_SYSCALLS: Set<Syscall> =
        setOf(Syscall.UNSHARE, Syscall.SETNS)

    internal val BPF_AND_USERFAULTFD_SYSCALLS: Set<Syscall> =
        setOf(Syscall.BPF, Syscall.USERFAULTFD)

    internal val PTRACE_AND_PROCESS_VM_SYSCALLS: Set<Syscall> =
        setOf(Syscall.PTRACE, Syscall.PROCESS_VM_READV, Syscall.PROCESS_VM_WRITEV, Syscall.PIDFD_GETFD)

    internal data class InstalledProcessFilter(
        val filterDepth: Int,
        val arch: Arch,
        val spawnerChannelOpen: Boolean = false,
    )

    internal fun policyDefinition(
        blockedSyscalls: Set<Syscall>,
        allowExecutableMappings: Boolean,
    ): PolicyDefinition<PolicyScope.ProcessWideSafe> =
        PolicyDefinition<PolicyScope.ProcessWideSafe>(
            defaultAction = SeccompAction.ACT_ALLOW,
            syscallActions = blockedSyscalls.associateWith { SeccompAction.ACT_ERRNO() },
            allowMmapExec = allowExecutableMappings,
        ).frozenCopy()

    internal fun denyProcessCreationDefinition(allowExecutableMappings: Boolean): PolicyDefinition<PolicyScope.ProcessWideSafe> =
        policyDefinition(DENY_PROCESS_CREATION_BLOCKED_SYSCALLS, allowExecutableMappings)

    internal fun installLocked(
        policy: PolicyDefinition<PolicyScope.ProcessWideSafe>,
        native: NativeEngine? = null,
        cmdlineTokens: List<String>? = null,
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
    ): InstalledProcessFilter {
        validateInstallPreconditions(policy, cmdlineTokens, isSubstrateVm)
        return ResourceRetirement.runWithFailureRollback(
            action = { executeProcessInstall(policy, native, isSubstrateVm) },
            rollback = { failure ->
                if (failure !is IncompatiblePolicyException) {
                    ContainmentRegistryEffectInterpreter.apply(
                        ContainmentRegistryEffect.InstallationFailed(processWide = true, failure = failure),
                    )
                }
            },
        )
    }

    internal fun install(
        policy: PolicyDefinition<PolicyScope.ProcessWideSafe>,
        native: NativeEngine? = null,
        cmdlineTokens: List<String>? = null,
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
    ): InstalledProcessFilter =
        ContainmentStateRegistry.withProcessWriteLock {
            installLocked(policy, native, cmdlineTokens, isSubstrateVm)
        }

    private fun validateInstallPreconditions(
        policy: PolicyDefinition<PolicyScope.ProcessWideSafe>,
        cmdlineTokens: List<String>? = null,
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
    ) {
        check(!Thread.currentThread().isVirtual) {
            "Cannot install process-wide seccomp lockdown from a virtual thread: " +
                "call ProcessLockdown.install from a platform thread (for example, main())."
        }
        WxRuntimeGuard.requireSupported(policy.allowMmapExec, "ProcessFilterInstaller.install", isSubstrateVm)
        ContainerState.resolveCurrentState().installationFailure?.let { throw it }
        require(!policy.hasWorkerFilesystemIntent()) {
            "ProcessFilterInstaller does not support Landlock filesystem rules"
        }
        require(!policy.hasSupervisedSyscalls) {
            "ProcessFilterInstaller does not support supervised ACT_NOTIFY syscalls"
        }
        check(!policy.lockIntelCet) {
            "Process-wide shadow-stack locking is unsupported; CET controls apply to the installing platform thread"
        }
        validateCompatibleJvmOptions(policy, cmdlineTokens)
    }

    private fun validateCompatibleJvmOptions(
        policy: PolicyDefinition<PolicyScope.ProcessWideSafe>,
        cmdlineTokens: List<String>?,
    ) {
        val blocksProcessCreation =
            !policy.isSyscallAllowed(Syscall.EXECVE) ||
                !policy.isSyscallAllowed(Syscall.EXECVEAT) ||
                !policy.isSyscallAllowed(Syscall.FORK) ||
                !policy.isSyscallAllowed(Syscall.VFORK)
        if (!blocksProcessCreation) return

        val incompatibleFlags = findIncompatibleJvmFatalFlags(cmdlineTokens ?: readCurrentProcessCmdlineTokens())
        check(incompatibleFlags.isEmpty()) {
            "Incompatible JVM fatal-error handler flag(s) detected for no-exec seccomp lockdown: " +
                "${incompatibleFlags.joinToString(", ")}. " +
                "The JVM spawns an external shell via fork/exec on crash or OOM, which lockdown blocks with EPERM. " +
                "Remove -XX:OnError / -XX:OnOutOfMemoryError or replace them with -XX:+ExitOnOutOfMemoryError or -XX:+CrashOnOutOfMemoryError."
        }
    }

    internal fun findIncompatibleJvmFatalFlags(cmdlineTokens: List<String>): List<String> {
        val activeFlags = LinkedHashMap<String, String>()
        for (option in extractJvmOptionsFromCmdline(cmdlineTokens)) {
            when {
                option.startsWith("-XX:OnError=") -> {
                    val value = option.removePrefix("-XX:OnError=")
                    if (value.isBlank()) activeFlags.remove("OnError") else activeFlags["OnError"] = option
                }
                option.startsWith("-XX:OnOutOfMemoryError=") -> {
                    val value = option.removePrefix("-XX:OnOutOfMemoryError=")
                    if (value.isBlank()) activeFlags.remove("OnOutOfMemoryError") else activeFlags["OnOutOfMemoryError"] = option
                }
            }
        }
        return activeFlags.values.toList()
    }

    internal fun extractJvmOptionsFromCmdline(cmdlineTokens: List<String>): List<String> {
        if (cmdlineTokens.size <= 1) return emptyList()
        val options = mutableListOf<String>()
        var expectOptionValue = false
        for (index in 1 until cmdlineTokens.size) {
            val token = cmdlineTokens[index]
            if (expectOptionValue) {
                expectOptionValue = false
                continue
            }
            if (token in APPLICATION_TARGET_FLAGS || token.startsWith("--module=") || !token.startsWith("-")) {
                break
            }
            options.add(token)
            if (token in TWO_TOKEN_JVM_OPTIONS) {
                expectOptionValue = true
            }
        }
        return options
    }

    internal fun parseNulSeparatedTokens(bytes: ByteArray): List<String> {
        if (bytes.isEmpty()) return emptyList()
        val tokens = mutableListOf<String>()
        var start = 0
        for (i in bytes.indices) {
            if (bytes[i] == 0.toByte()) {
                tokens.add(String(bytes, start, i - start, StandardCharsets.UTF_8))
                start = i + 1
            }
        }
        if (start < bytes.size) {
            tokens.add(String(bytes, start, bytes.size - start, StandardCharsets.UTF_8))
        }
        return tokens
    }

    private fun readCurrentProcessCmdlineTokens(): List<String> =
        if (Files.isReadable(PROC_CMDLINE_PATH)) {
            parseNulSeparatedTokens(Files.readAllBytes(PROC_CMDLINE_PATH))
        } else {
            emptyList()
        }

    private fun executeProcessInstall(
        policy: PolicyDefinition<PolicyScope.ProcessWideSafe>,
        native: NativeEngine?,
        isSubstrateVm: () -> Boolean,
    ): InstalledProcessFilter {
        SeccompPlatformProbe.validateLinux()
        val arch = Arch.current()
        val resolvedNative = native ?: LinuxNative.snapshot()
        if (!SeccompPlatformProbe.isSeccompTsyncSupported(resolvedNative)) {
            throw UnsupportedKernelFeatureException("Process-wide Seccomp synchronization (TSYNC) requires Linux 3.17+.")
        }
        val activeSelfVerify = isExplicitActiveSelfVerifyRequested()
        if (activeSelfVerify && resolvedNative is RuntimeSnapshot) {
            InstallSelfVerifier.warmup()
        }
        return applyProcessFilter(policy, activeSelfVerify, arch, resolvedNative, isSubstrateVm)
    }

    private fun applyProcessFilter(
        policy: PolicyDefinition<PolicyScope.ProcessWideSafe>,
        activeSelfVerify: Boolean,
        arch: Arch,
        resolvedNative: NativeEngine,
        isSubstrateVm: () -> Boolean,
    ): InstalledProcessFilter {
        ContainerState.resolveCurrentState().installationFailure?.let { throw it }
        val processState = ContainmentStateRegistry.processState
        if (processState.filterDepth > 0 && policy.allowMmapExec && !processState.allowsMmapExec) {
            throw IncompatiblePolicyException(
                "Cannot apply a policy allowing executable mappings after " +
                    "executable mappings were already denied; seccomp filters are irreversible.",
            )
        }
        when (val decision = FilterInstallationPlanner.plan(policy, processState)) {
            is FilterInstallationPlanner.PlanDecision.AlreadySatisfied -> Unit
            is FilterInstallationPlanner.PlanDecision.Install -> {
                val currentState = ContainerState.resolveCurrentState()
                val priorFilterDepth = currentState.filterDepth
                FilterInstallationPlanner.verifyFilterDepth(priorFilterDepth)
                val compiledSandbox =
                    PolicyCompilationCache.getOrCompile(
                        decision.fragment,
                        arch,
                        warnOnUnsafePrctl = policy.allowUnsafePrctl,
                    )
                val mergedState = currentState.withAppliedFilter(decision.fragment)
                val publish =
                    ContainmentRegistryEffectInterpreter.prepare(
                        ContainmentRegistryEffect.SeccompInstalled(
                            processWide = true,
                            policy = decision.fragment,
                        ),
                    )
                PureJavaBpfEngine.installWithPublication(
                    compiledSandbox,
                    processWide = true,
                    native = resolvedNative,
                    isLinux = true,
                    tsyncSupported = true,
                    isSubstrateVm = isSubstrateVm,
                ) {
                    publish()
                }
                verifyPostInstall(
                    activeSelfVerify = activeSelfVerify,
                    program = compiledSandbox.program,
                    arch = arch,
                    priorFilterDepth = priorFilterDepth,
                    mergedState = mergedState,
                    resolvedNative = resolvedNative,
                )
            }
        }
        return InstalledProcessFilter(
            filterDepth = ContainerState.resolveCurrentState().filterDepth,
            arch = arch,
            spawnerChannelOpen = SealedSpawnerRegistry.hasOpenChannel(),
        )
    }

    private fun isExplicitActiveSelfVerifyRequested(): Boolean {
        return System.getProperty(SELF_VERIFY_PROPERTY)?.equals("true", ignoreCase = true) == true
    }

    private fun verifyPostInstall(
        activeSelfVerify: Boolean,
        program: BpfProgram<BpfStatus.Verified>,
        arch: Arch,
        priorFilterDepth: Int,
        mergedState: ContainerState,
        resolvedNative: NativeEngine,
    ) {
        if (activeSelfVerify) {
            val selfVerifySnapshot = (resolvedNative as? RuntimeSnapshot)?.takeIf { InstallSelfVerifier.isEnabled(it) }
            if (selfVerifySnapshot != null) {
                InstallSelfVerifier.verify(
                    program,
                    arch,
                    priorFilterDepth,
                    mergedState,
                    selfVerifySnapshot,
                    enabled = true,
                )
            }
            return
        }
        if (resolvedNative is RuntimeSnapshot && resolvedNative.isRealEngine) {
            val pid =
                resolvedNative.raw.syscall(
                    arch[Syscall.GETPID].toLong(),
                    NativeArg.LongArg(0),
                    NativeArg.LongArg(0),
                    NativeArg.LongArg(0),
                    NativeArg.LongArg(0),
                    NativeArg.LongArg(0),
                    NativeArg.LongArg(0),
                )
            check(pid is LinuxNative.SyscallResult.Success && pid.value > 0) {
                "Post-install process liveness failed: $pid"
            }
        }
    }
}
