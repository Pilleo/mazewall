package dev.mazewall.enforcer.api

import dev.mazewall.enforcer.engine.FilterInstallationPlanner
import dev.mazewall.enforcer.internal.execution.LiveValidationTransport
import dev.mazewall.enforcer.internal.supervisor.CapturedScopingPolicy
import dev.mazewall.enforcer.internal.supervisor.SupervisorInstaller
import dev.mazewall.enforcer.internal.supervisor.SupervisorSession
import dev.mazewall.enforcer.state.ContainerState
import dev.mazewall.enforcer.state.ContainmentRegistryEffect
import dev.mazewall.enforcer.state.ContainmentRegistryEffectInterpreter
import dev.mazewall.enforcer.state.ContainmentStateRegistry
import dev.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.seccomp.InstallSelfVerifier
import dev.mazewall.seccomp.PureJavaBpfEngine

internal sealed interface InstallationScoping {
    class Legacy(
        val captured: CapturedScopingPolicy,
    ) : InstallationScoping

    class Live(
        val receipt: LiveValidationTransport,
    ) : InstallationScoping
}

internal object ContainedExecutorSeccompInstaller {
    fun installPlannedFilter(
        processWide: Boolean,
        combinedPolicy: PolicyDefinition<*>,
        scopingPolicy: InstallationScoping,
        attempt: InstallationAttempt,
        coordinator: SupervisorSeccompNotifInstaller.UncontainedCoordinator? = null,
        // SUPPRESSION-RATIONALE: [type-witness] Enforces ADR-001 Landlock-before-Seccomp ordering at the call site without runtime overhead.
        @Suppress("UnusedParameter")
        landlockOrder: dev.mazewall.landlock.LandlockOrderProof,
        isSubstrateVm: () -> Boolean = dev.mazewall.seccomp.WxRuntimeGuard::isSubstrateVm,
    ): SupervisorSession? {
        dev.mazewall.seccomp.WxRuntimeGuard.requireSupported(
            combinedPolicy.allowMmapExec,
            "ContainedExecutorSeccompInstaller.installPlannedFilter",
            isSubstrateVm,
        )
        val state = if (processWide) ContainmentStateRegistry.processState else ContainmentStateRegistry.threadState
        return when (val decision = FilterInstallationPlanner.plan(combinedPolicy, state)) {
            is FilterInstallationPlanner.PlanDecision.AlreadySatisfied -> {
                check(scopingPolicy !is InstallationScoping.Live) { "Live supervision requires a new listener" }
                null
            }
            is FilterInstallationPlanner.PlanDecision.Install -> {
                // Kernel depth belongs to this thread's complete filter tree, even
                // though process policy coverage is planned from processState only.
                FilterInstallationPlanner.verifyFilterDepth(ContainerState.resolveCurrentState().filterDepth)
                applyBpfFilter(
                    processWide,
                    decision.fragment,
                    scopingPolicy,
                    attempt,
                    warnOnUnsafePrctl = combinedPolicy.allowUnsafePrctl,
                    coordinator = coordinator,
                )
            }
        }
    }

    fun resolveSupervisorRegistration(
        session: SupervisorSession?,
        scopingPolicy: InstallationScoping,
        native: NativeEngine,
    ): SupervisorSession {
        if (session != null) return session
        return when (scopingPolicy) {
            is InstallationScoping.Legacy -> SupervisorInstaller.acquireCapturedTaskSession(scopingPolicy.captured, native)
            is InstallationScoping.Live -> error("Live supervision requires its original listener")
        }
    }

    fun installedReceipt(
        processWide: Boolean,
        combinedPolicy: PolicyDefinition<*>,
        landlockApplied: Boolean,
        attempt: InstallationAttempt,
        supervisorRegistration: SupervisorSession? = null,
    ): InstallationReceipt =
        if (supervisorRegistration != null) {
            InstallationReceipt.installed(
                processWide = processWide,
                requestedPolicy = combinedPolicy,
                landlockApplied = landlockApplied,
                fallback = attempt.fallback,
                progress = attempt.snapshot(),
                cetOutcome = attempt.cetOutcome,
                supervisorRegistration = AutoCloseable(supervisorRegistration::retire),
            )
        } else {
            InstallationReceipt.installed(
                processWide = processWide,
                requestedPolicy = combinedPolicy,
                landlockApplied = landlockApplied,
                fallback = attempt.fallback,
                progress = attempt.snapshot(),
                cetOutcome = attempt.cetOutcome,
                landlockScope = attempt.appliedLandlockScope,
            )
        }

    private fun applyBpfFilter(
        processWide: Boolean,
        toInstall: PolicyDefinition<*>,
        scopingPolicy: InstallationScoping,
        attempt: InstallationAttempt,
        warnOnUnsafePrctl: Boolean = toInstall.allowUnsafePrctl,
        coordinator: SupervisorSeccompNotifInstaller.UncontainedCoordinator? = null,
    ): SupervisorSession? {
        val arch = Arch.current()
        if (toInstall.hasSupervisedSyscalls) {
            if (processWide) {
                throw UnsupportedOperationException("Process-wide supervised filters are not supported. Use thread-scoped supervision instead.")
            }
            val publish =
                ContainmentRegistryEffectInterpreter.prepare(
                    ContainmentRegistryEffect.SeccompInstalled(
                        processWide = false,
                        policy = toInstall,
                    ),
                )
            val onApplied = {
                attempt.seccompApplied = true
                publish()
            }
            return when (scopingPolicy) {
                is InstallationScoping.Legacy ->
                    SupervisorInstaller.installCapturedSupervisedFilterForThread(
                        toInstall,
                        scopingPolicy.captured,
                        onApplied,
                        attempt.native,
                        attempt.platform.capabilities.matrix.seccompUserNotifSupported,
                        coordinator,
                    )
                is InstallationScoping.Live ->
                    SupervisorInstaller.installLiveSupervisedFilterForThread(
                        toInstall,
                        scopingPolicy.receipt,
                        onApplied,
                        attempt.native,
                        attempt.platform.capabilities.matrix.seccompUserNotifSupported,
                        coordinator,
                    )
            }
        }
        val compiledSandbox = PolicyCompilationCache.getOrCompile(toInstall, arch, warnOnUnsafePrctl = warnOnUnsafePrctl)
        val currentState = ContainerState.resolveCurrentState()
        val priorFilterDepth = currentState.filterDepth

        // Compute merged state for union-aware self-verification (issue-20260824-011900)
        val mergedState = currentState.withAppliedFilter(toInstall)

        val publish =
            ContainmentRegistryEffectInterpreter.prepare(
                ContainmentRegistryEffect.SeccompInstalled(
                    processWide,
                    toInstall,
                ),
            )
        PureJavaBpfEngine.installWithPublication(
            compiledSandbox,
            processWide,
            native = attempt.native,
            isLinux = attempt.platform.isLinux,
            tsyncSupported = if (processWide) attempt.platform.capabilities.matrix.seccompTsyncSupported else false,
        ) {
            attempt.seccompApplied = true
            publish()
        }
        // Runtime self-verification uses the attempt's captured setting and backend.
        // Default-ON for the real engine; the property can explicitly opt in/out.
        // Union-aware verification (issue-20260824-011900): passes merged state for stacked filters
        InstallSelfVerifier.verify(
            compiledSandbox.program,
            arch,
            priorFilterDepth,
            mergedState,
            attempt.native,
            attempt.selfVerificationEnabled,
        )
        // No supervisor lease: linking a no-op callback here can require executable memory after installation.
        return null
    }
}
