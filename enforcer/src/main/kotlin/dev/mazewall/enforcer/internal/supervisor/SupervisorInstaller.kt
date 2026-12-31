package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.api.StacktraceScopingPolicy
import dev.mazewall.enforcer.api.UnsupportedKernelFeatureException
import dev.mazewall.enforcer.diagnostics.validateNotVirtual
import dev.mazewall.enforcer.internal.execution.LiveValidationTransport
import dev.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import dev.mazewall.enforcer.internal.seccomp.BpfFilter
import dev.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import dev.mazewall.ffi.enforcer.networking.ConfinedDeadline
import dev.mazewall.ffi.enforcer.networking.SeccompInstallationGate
import dev.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.NativeEngine
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.WxRuntimeGuard
import java.util.concurrent.ConcurrentHashMap
import java.util.logging.Logger

internal object SupervisorInstaller {
    private val installations = ThreadLocal.withInitial { mutableListOf<SupervisorInstallationLifetime>() }
    private val liveInstallations = ThreadLocal.withInitial { mutableListOf<LiveInstallationLifetime>() }
    private val activeLegacyInstallations = ConcurrentHashMap.newKeySet<SupervisorInstallationLifetime>()
    private val activeLiveInstallations = ConcurrentHashMap.newKeySet<LiveInstallationLifetime>()
    private val logger = Logger.getLogger(SupervisorInstaller::class.java.name)

    internal fun threadInstallationsForTest(): List<SupervisorInstallationLifetime> = installations.get().toList()

    /** Quarantines every active supervised installation after unexpected supervisor daemon exit. */
    @Suppress("TooGenericExceptionCaught") // SUPPRESSION-RATIONALE: [cleanup-boundary] Must quarantine every remaining active installation even if one fails.
    internal fun quarantineAllActive(cause: Throwable) {
        activeLegacyInstallations.toList().forEach { lifetime ->
            try {
                lifetime.fail(cause)
            } catch (failure: Exception) {
                logger.log(java.util.logging.Level.WARNING, "Failed to quarantine active supervisor installation", failure)
            } finally {
                activeLegacyInstallations.remove(lifetime)
            }
        }
        activeLiveInstallations.toList().forEach { lifetime ->
            try {
                lifetime.fail(cause)
            } catch (failure: Exception) {
                logger.log(java.util.logging.Level.WARNING, "Failed to quarantine active Live supervisor installation", failure)
            } finally {
                activeLiveInstallations.remove(lifetime)
            }
        }
    }

    internal fun prepareConfinedHelper(
        plan: PreparedHelperReadPlan,
        context: SupervisorContext,
        native: NativeEngine,
        deadline: ConfinedDeadline,
        retain: (ConfinedHelperSession) -> Unit,
        cancelled: () -> Boolean = { Thread.currentThread().isInterrupted },
        observations: HelperSecurityObservation = HelperSecurityObservation(),
    ): ConfinedHelperPreparation {
        val session = ConfinedHelperSession(plan, context, native, cancelled, observations)
        retain(session)
        return session.prepare(deadline)
    }

    internal fun requireReusableInstallations() {
        installations.get().forEach { it.requireReusable() }
        liveInstallations.get().forEach { it.requireReusable() }
    }

    internal fun installationHealthFailure(): Throwable? {
        installations.get().forEach { it.healthFailure()?.let { failure -> return failure } }
        liveInstallations.get().forEach { it.healthFailure()?.let { failure -> return failure } }
        return null
    }

    internal fun acquireTaskSession(scopingPolicy: StacktraceScopingPolicy): SupervisorSession = acquireTaskSession(scopingPolicy, LinuxNative.snapshot())

    /** Reuses this thread's installed filters with native authority captured by the caller. */
    internal fun acquireTaskSession(
        scopingPolicy: StacktraceScopingPolicy,
        native: NativeEngine,
    ): SupervisorSession = acquireCapturedTaskSession(CapturedScopingPolicy.capture(scopingPolicy), native)

    internal fun acquireCapturedTaskSession(
        capturedScoping: CapturedScopingPolicy,
        native: NativeEngine,
    ): SupervisorSession {
        val tid = native.process.gettid()
        val owners = installations.get()
        owners.forEach { it.requireReusable() }
        check(owners.all { it.capturedScoping.matches(capturedScoping) }) { "Cannot replace the scoping policy of a permanent supervised filter; use a new platform thread" }
        val runtimes = owners.map { it.runtime }
        check(runtimes.isNotEmpty()) { "Supervised filter has no installation runtime on this thread" }
        val acquired = mutableListOf<SupervisorRuntimeContext>()
        ResourceRetirement.runWithRollback(
            action = {
                runtimes.forEach {
                    it.register(tid)
                    acquired.add(it)
                }
            },
            rollback = {
                val cleanup = ResourceRetirement()
                acquired.forEach { cleanup.attempt { it.unregister(tid) } }
                cleanup.finish()
            },
        )
        return SupervisorSession { acquired.forEach { it.unregister(tid) } }
    }

    public fun installSupervisedFilterForThread(
        policy: PolicyDefinition<*>,
        scopingPolicy: StacktraceScopingPolicy,
        onFilterApplied: () -> Unit = {},
    ): SupervisorSession = installSupervisedFilterForThread(policy, scopingPolicy, onFilterApplied, LinuxNative.snapshot())

    /**
     * Installs a supervised filter using native authority supplied by the caller.
     * The three-argument overload remains the public convenience entry point.
     */
    public fun installSupervisedFilterForThread(
        policy: PolicyDefinition<*>,
        scopingPolicy: StacktraceScopingPolicy,
        onFilterApplied: () -> Unit,
        native: NativeEngine,
        userNotifSupported: Boolean = Platform.featureMatrix.seccompUserNotifSupported,
    ): SupervisorSession =
        installCapturedSupervisedFilterForThread(
            policy,
            CapturedScopingPolicy.capture(scopingPolicy),
            onFilterApplied,
            native,
            userNotifSupported,
        )

    /** Dormant until the production Live dispatcher guard is released. */
    internal fun installLiveSupervisedFilterForThread(
        policy: PolicyDefinition<*>,
        receipt: LiveValidationTransport,
        onFilterApplied: () -> Unit,
        native: NativeEngine,
        userNotifSupported: Boolean,
        coordinator: SupervisorSeccompNotifInstaller.UncontainedCoordinator? = null,
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
    ): SupervisorSession {
        requireReusableInstallations()
        check(installations.get().isEmpty() && liveInstallations.get().isEmpty()) { "Live supervision requires a fresh platform thread" }
        validateNotVirtual()
        WxRuntimeGuard.requireSupported(policy.allowMmapExec, "SupervisorInstaller.installLiveSupervisedFilterForThread", isSubstrateVm)
        val filter = BpfFilter.build(Arch.current(), policy)
        val lifetime = LiveInstallationLifetime(Thread.currentThread(), native, receipt, activeLiveInstallations::remove)
        activeLiveInstallations.add(lifetime)
        var applied = false
        return ResourceRetirement.runWithFailureRollback(
            action = {
                SupervisorSeccompNotifInstaller.installLiveOwned(
                    native,
                    userNotifSupported,
                    receipt.socketPath,
                    filter,
                    receipt,
                    {
                        applied = true
                        onFilterApplied()
                    },
                    SeccompInstallationGate.Direct,
                    coordinator,
                    onUnsupportedUserNotif = { msg -> throw UnsupportedKernelFeatureException(msg) },
                ) { socket, ready ->
                    lifetime.start()
                    lifetime.attach(socket, ready)
                }
                lifetime.requireReusable()
                liveInstallations.get().add(lifetime)
                SupervisorSession { lifetime.closeAndAwait() }
            },
            rollback = { cause ->
                if (applied) {
                    liveInstallations.get().add(lifetime)
                    lifetime.fail(cause)
                } else {
                    lifetime.retire()
                }
            },
        )
    }

    internal fun installCapturedSupervisedFilterForThread(
        policy: PolicyDefinition<*>,
        capturedScoping: CapturedScopingPolicy,
        onFilterApplied: () -> Unit,
        native: NativeEngine,
        userNotifSupported: Boolean,
        coordinator: SupervisorSeccompNotifInstaller.UncontainedCoordinator? = null,
        isSubstrateVm: () -> Boolean = WxRuntimeGuard::isSubstrateVm,
    ): SupervisorSession {
        requireReusableInstallations()
        for (syscall in capturedScoping.dispatch.handlers.keys) {
            require(syscall != Syscall.EXECVE && syscall != Syscall.EXECVEAT) {
                "Stacktrace scoping for $syscall is not supported; use MazewallProcess / SealedProcessSpawner for confined subprocess execution"
            }
        }
        check(liveInstallations.get().isEmpty()) { "Cannot install Legacy supervision over a Live listener" }
        check(installations.get().all { it.capturedScoping.matches(capturedScoping) }) {
            "Cannot replace the scoping policy of a permanent supervised filter; use a new platform thread"
        }
        // Assert not a virtual thread per Loom carrier poisoning rules
        validateNotVirtual()
        WxRuntimeGuard.requireSupported(policy.allowMmapExec, "SupervisorInstaller.installCapturedSupervisedFilterForThread", isSubstrateVm)
        ValidationListenerPreload.ensureLoaded()
        val context = SupervisorDaemonManager.getInstance().getOrSpawnSharedDaemon(native)
        val arch = Arch.current()

        val filter = BpfFilter.build(arch, policy)
        val tid = native.process.gettid()
        val ownedInstallations = installations.get()
        val runtime = SupervisorRuntimeContext()
        val lifetime = SupervisorInstallationLifetime(Thread.currentThread(), runtime, capturedScoping, activeLegacyInstallations::remove)
        activeLegacyInstallations.add(lifetime)
        var previousLease: SupervisorSession? = null
        val session = SupervisorSession {
            runtime.unregister(tid)
            previousLease?.retire()
        }
        var applied = false
        return ResourceRetirement.runWithFailureRollback(
            action = {
                previousLease = if (ownedInstallations.isEmpty()) null else acquireCapturedTaskSession(capturedScoping, native)
                lifetime.start()
                runtime.register(tid)
                SupervisorSeccompNotifInstaller.installOwnedForThread(
                    native = native,
                    userNotifSupported = userNotifSupported,
                    socketPath = context.socketPath,
                    filter = filter,
                    onFilterApplied = {
                        applied = true
                        onFilterApplied()
                    },
                    coordinator = coordinator,
                    onUnsupportedUserNotif = { msg -> throw UnsupportedKernelFeatureException(msg) },
                ) { socketFd, readyLatch ->
                    val listener = JVMValidationListener(
                        socketFd,
                        capturedScoping.dispatch,
                        runtime,
                        native,
                        onUnexpectedTermination = { cause -> lifetime.fail(cause) },
                    )
                    lifetime.attach(AutoCloseable { listener.requestStop() })
                    listener.start(readyLatch)
                }
                lifetime.requireReusable()
                ownedInstallations.add(lifetime)
                session
            },
            rollback = { cause ->
                attempt {
                    if (applied) {
                        ownedInstallations.add(lifetime)
                        lifetime.fail(cause)
                    } else {
                        lifetime.retire()
                    }
                }
                attempt(session::retire)
            },
        )
    }
}
