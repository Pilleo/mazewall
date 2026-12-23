package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.enforcer.api.PolicyDefinition
import io.mazewall.enforcer.diagnostics.*
import io.mazewall.enforcer.diagnostics.validateNotVirtual
import io.mazewall.enforcer.internal.execution.LiveValidationTransport
import io.mazewall.enforcer.internal.execution.PreparedHelperReadPlan
import io.mazewall.enforcer.internal.seccomp.BpfFilter
import io.mazewall.ffi.enforcer.internal.HelperSecurityObservation
import io.mazewall.ffi.enforcer.networking.ConfinedDeadline
import io.mazewall.ffi.enforcer.networking.SeccompInstallationGate
import io.mazewall.ffi.enforcer.networking.SupervisorSeccompNotifInstaller
import io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel
import io.mazewall.platform.MazewallException
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.syscall.Arch
import java.io.DataInputStream
import java.io.IOException
import java.util.logging.Logger

internal object SupervisorInstaller {
    private const val EXEC_REWRITE_REQUEST_WORDS = 6
    private val logger = Logger.getLogger(SupervisorInstaller::class.java.name)

    internal fun completeParentExecRewrite(
        dis: DataInputStream,
        channel: SupervisorValidationChannel,
        targetLogger: Logger = logger,
    ) {
        try {
            repeat(EXEC_REWRITE_REQUEST_WORDS) { dis.readLong() }
        } catch (expectedRewriteFailure: IOException) {
            targetLogger.warning("parent exec register rewrite failed: ${expectedRewriteFailure.message ?: expectedRewriteFailure.javaClass.simpleName}")
        } catch (expectedRewriteFailure: IllegalStateException) {
            targetLogger.warning("parent exec register rewrite failed: ${expectedRewriteFailure.message ?: expectedRewriteFailure.javaClass.simpleName}")
        } catch (expectedRewriteFailure: MazewallException) {
            targetLogger.warning("parent exec register rewrite failed: ${expectedRewriteFailure.message ?: expectedRewriteFailure.javaClass.simpleName}")
        }
        // Do not ptrace a task blocked in USER_NOTIF (deadlocks). CONTINUE uses the
        // original execve pathname; the parent-supplied path was opened and ADDFD'd
        // for identity. Register rewrite is not yet implemented (issue-20260817-033800),
        // so always deny exec rewrite requests.
        try {
            channel.sendExecRewriteAck(false)
        } catch (expectedDenyAckTransportFailure: IOException) {
            targetLogger.warning("parent exec register rewrite deny ack failed: ${expectedDenyAckTransportFailure.message ?: expectedDenyAckTransportFailure.javaClass.simpleName}")
        } catch (expectedDenyAckTransportFailure: IllegalStateException) {
            targetLogger.warning("parent exec register rewrite deny ack failed: ${expectedDenyAckTransportFailure.message ?: expectedDenyAckTransportFailure.javaClass.simpleName}")
        } catch (expectedDenyAckTransportFailure: MazewallException) {
            targetLogger.warning("parent exec register rewrite deny ack failed: ${expectedDenyAckTransportFailure.message ?: expectedDenyAckTransportFailure.javaClass.simpleName}")
        }
    }

    private val installations = ThreadLocal.withInitial { mutableListOf<SupervisorInstallationLifetime>() }
    private val liveInstallations = ThreadLocal.withInitial { mutableListOf<LiveInstallationLifetime>() }

    internal fun threadInstallationsForTest(): List<SupervisorInstallationLifetime> = installations.get().toList()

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
                val cleanup = SocketCleanup()
                acquired.forEach { cleanup.attempt { it.unregister(tid) } }
                cleanup.rethrow()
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
    ): SupervisorSession {
        requireReusableInstallations()
        check(installations.get().isEmpty() && liveInstallations.get().isEmpty()) { "Live supervision requires a fresh platform thread" }
        validateNotVirtual()
        val filter = BpfFilter.build(Arch.current(), policy)
        val lifetime = LiveInstallationLifetime(Thread.currentThread(), native, receipt)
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
    ): SupervisorSession {
        requireReusableInstallations()
        check(liveInstallations.get().isEmpty()) { "Cannot install Legacy supervision over a Live listener" }
        check(installations.get().all { it.capturedScoping.matches(capturedScoping) }) {
            "Cannot replace the scoping policy of a permanent supervised filter; use a new platform thread"
        }
        ValidationListenerPreload.ensureLoaded()
        val context = SupervisorDaemonManager.getInstance().getOrSpawnSharedDaemon(native)
        val arch = Arch.current()

        // Assert not a virtual thread per Loom carrier poisoning rules
        validateNotVirtual()

        val filter = BpfFilter.build(arch, policy)
        val tid = native.process.gettid()
        val ownedInstallations = installations.get()
        val runtime = SupervisorRuntimeContext()
        val lifetime = SupervisorInstallationLifetime(Thread.currentThread(), runtime, capturedScoping)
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
