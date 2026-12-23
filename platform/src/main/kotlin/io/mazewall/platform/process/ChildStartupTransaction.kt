package io.mazewall.platform.process

import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.socket.PrivateUnixEndpoint
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Acquires one child JVM's resources; ownership transfers only after readiness is verified. */
@MazewallInternal
public class ChildStartupTransaction private constructor(
    launcher: ProcessLauncher,
    directoryPrefix: String,
    socketName: String,
    confined: Boolean,
) : Retireable {
    @MazewallInternal
    public constructor(
        launcher: ProcessLauncher,
        directoryPrefix: String,
        socketName: String,
    ) : this(launcher, directoryPrefix, socketName, false)

@MazewallInternal
    public companion object {
        @MazewallInternal
        public fun confined(
            launcher: ProcessLauncher,
            directoryPrefix: String,
            socketName: String,
        ): ChildStartupTransaction = ChildStartupTransaction(launcher, directoryPrefix, socketName, true)
    }

    private val confinedState = if (confined) ConfinedHookState() else null
    private val resources = ChildProcessResources(launcher, PrivateUnixEndpoint.create(launcher, directoryPrefix, socketName))
    private var committed = false
    private var ready = false
    public val endpoint: PrivateUnixEndpoint get() = resources.endpoint
    public val shutdownHook: Thread get() = resources.shutdownHook

    /**
     * Runs startup with fatal-first rollback aggregation. Retain this transaction before calling:
     * if rollback fails, its owner must retry [close] before starting another child.
     * The action must [commit] before publishing a successful result.
     */
    public fun <T> runStartup(action: (ChildStartupTransaction) -> T): T =
        ResourceRetirement.runWithRollback(
            { action(this).also { check(committed) { "Startup returned without committing its resource owner" } } },
            ::retire,
        )

    public fun start(spec: JvmChildSpec): Process {
        check(!committed && !resources.isClosed && resources.child == null) { "Startup closed or child already acquired" }
        return JvmChildProcess.start(resources.launcher, spec).also { resources.child = it }
    }

    public fun startOutputPump(
        sentinel: String,
        onLine: (String) -> Unit,
        threadName: String,
        onStreamClosed: () -> Unit = {},
    ): Unit =
        acquireOutputPump {
            JvmChildProcess.startStdoutPump(resources.process, sentinel, onLine, threadName, onStreamClosed)
        }

@MazewallInternal
    public fun startBoundedOutputPump(
    sentinel: String,
    maxLineChars: Int,
    onLine: (String) -> Unit,
    onOversizedLine: () -> Unit,
    threadName: String,
    onStreamClosed: () -> Unit,
): Unit =
        acquireOutputPump {
            JvmChildProcess.startBoundedStdoutPump(
                resources.process,
                sentinel,
                maxLineChars,
                onLine,
                onOversizedLine,
                threadName,
                onStreamClosed,
            )
        }

    private fun acquireOutputPump(startPump: () -> ChildStdoutPump) {
        check(!committed && !resources.isClosed && resources.pump == null) { "Startup closed or output pump already acquired" }
        resources.pump = startPump()
    }

    public fun registerShutdownHook(): Unit = registerShutdownHook {}

    public fun registerShutdownHook(beforeClose: () -> Unit) {
        check(!committed && !resources.isClosed && resources.hook == null) { "Startup closed or shutdown hook already acquired" }
        val hook = Thread({
            confinedState?.beginHookClose()
            val cleanup = ResourceRetirement()
            cleanup.attempt(beforeClose)
            cleanup.attempt(resources::retire)
            cleanup.finish()
        }, "mazewall-child-shutdown")
        val state = confinedState
        if (state != null) state.dispatchedHook = hook
        ResourceRetirement.runWithFailureRollback(
            action = { resources.launcher.addShutdownHook(hook) },
            rollback = { failure -> state?.recordRegistration(failure) },
        )
        resources.hook = hook
    }

    public fun awaitReady(timeoutSeconds: Long) {
        check(!committed && !resources.isClosed)
        val pump = checkNotNull(resources.pump) { "Output pump not acquired" }
        val observed = try {
            JvmChildProcess.awaitReady(pump, timeoutSeconds)
        } catch (interrupted: InterruptedException) {
            Thread.currentThread().interrupt()
            throw interrupted
        }
        check(observed && resources.process.isAlive) {
            "Child failed to signal readiness while alive within ${timeoutSeconds}s; check child output"
        }
        ready = true
    }

    public fun commit(): ChildProcessResources {
        check(!committed && !resources.isClosed && ready && resources.hook != null && resources.process.isAlive) {
            "Cannot commit child before readiness and shutdown-hook registration"
        }
        val state = confinedState
        check(state == null || state.claimCommit()) { "Confined child closed before commit" }
        committed = true
        return resources
    }

    override fun retire() {
        if (!committed) {
            val state = confinedState
            if (state != null && state.registrationFailure != null) {
                closeAfterFailedRegistration(state)
            } else {
                resources.retire()
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain arbitrary original cleanup failure before the independent removal.
    @Suppress("TooGenericExceptionCaught")
    private fun closeAfterFailedRegistration(state: ConfinedHookState) {
        try {
            resources.retire()
        } catch (failure: Throwable) {
            state.recordCleanup(failure)
        }
        var interrupted = Thread.interrupted()
        if (state.remove(resources.launcher)) interrupted = true
        if (interrupted) Thread.currentThread().interrupt()
        val failure = state.failure()
        if (failure != null) throw failure
    }

    private class ConfinedHookState {
        private sealed interface CommitPhase {
            data object Pending : CommitPhase

            data object Committed : CommitPhase

            data object HookClosing : CommitPhase
        }

        private sealed interface FoldPhase {
            data object NotDispatched : FoldPhase

            data object InFlight : FoldPhase

            data class Completed(
                val folded: Throwable?,
                val metadataFailure: Throwable?,
            ) : FoldPhase
        }

        private sealed interface RemovalPhase {
            data object NotDispatched : RemovalPhase

            data object InFlight : RemovalPhase

            data class Completed(
                val failure: Throwable?,
                val fold: FoldPhase = FoldPhase.NotDispatched,
            ) : RemovalPhase
        }

        private data class HookState(
            val dispatchedHook: Thread? = null,
            val registrationFailure: Throwable? = null,
            val firstCleanupFailure: Throwable? = null,
            val firstFatal: Error? = null,
            val removal: RemovalPhase = RemovalPhase.NotDispatched,
        ) {
            fun withFatal(failure: Throwable): HookState = if (failure is Error && firstFatal == null) copy(firstFatal = failure) else this
        }

        private val lock = Any()
        private var commit: CommitPhase = CommitPhase.Pending
        private var state = HookState()

        var dispatchedHook: Thread?
            get() = synchronized(lock) { state.dispatchedHook }
            set(value) = synchronized(lock) { state = state.copy(dispatchedHook = value) }

        val registrationFailure: Throwable?
            get() = synchronized(lock) { state.registrationFailure }

        fun beginHookClose() = synchronized(lock) { commit = CommitPhase.HookClosing }

        fun claimCommit(): Boolean =
            synchronized(lock) {
                when (commit) {
                    CommitPhase.Pending -> {
                        commit = CommitPhase.Committed
                        true
                    }
                    CommitPhase.Committed, CommitPhase.HookClosing -> false
                }
            }

        fun recordRegistration(failure: Throwable) =
            synchronized(lock) {
                state = state.withFatal(failure).copy(registrationFailure = failure)
            }

        fun recordCleanup(failure: Throwable) =
            synchronized(lock) {
                state = state.withFatal(failure).copy(firstCleanupFailure = state.firstCleanupFailure ?: failure)
            }

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Retain the original arbitrary removal failure before folding.
        @Suppress("TooGenericExceptionCaught")
        fun remove(launcher: ProcessLauncher): Boolean {
            val hook = checkNotNull(dispatchedHook)
            if (Thread.currentThread() === hook) return false
            val claimed =
                synchronized(lock) {
                    when (state.removal) {
                        RemovalPhase.NotDispatched -> {
                            state = state.copy(removal = RemovalPhase.InFlight)
                            true
                        }
                        RemovalPhase.InFlight, is RemovalPhase.Completed -> false
                    }
                }
            if (!claimed) return false
            var interrupted = false
            var failureObserved: Throwable? = null
            try {
                launcher.removeShutdownHook(hook)
            } catch (failure: InterruptedException) {
                failureObserved = failure
                interrupted = true
                Thread.interrupted()
            } catch (failure: Throwable) {
                failureObserved = failure
            } finally {
                synchronized(lock) {
                    val withErr = if (failureObserved != null) state.withFatal(failureObserved) else state
                    state = withErr.copy(removal = RemovalPhase.Completed(failureObserved))
                }
            }
            return interrupted
        }

        fun failure(): Throwable? {
            val snap = synchronized(lock) { state }
            val completedRemoval = snap.removal as? RemovalPhase.Completed
                ?: return snap.firstFatal ?: checkNotNull(snap.registrationFailure)
            val cleanup = snap.firstCleanupFailure
            val removal = completedRemoval.failure
            if (cleanup != null && removal != null) fold(cleanup, removal)
            val after = synchronized(lock) { state }
            val afterRemoval = after.removal as? RemovalPhase.Completed
            val completedFold = afterRemoval?.fold as? FoldPhase.Completed
            if (cleanup != null && removal != null && completedFold == null) {
                return after.firstFatal ?: checkNotNull(after.registrationFailure)
            }
            return after.firstFatal ?: completedFold?.folded ?: cleanup ?: removal ?: completedFold?.metadataFailure
        }

        // SUPPRESSION-RATIONALE: [cleanup-boundary] Preserve raw metadata failure without retrying a broken fold.
        @Suppress("TooGenericExceptionCaught")
        private fun fold(
            cleanup: Throwable,
            removal: Throwable,
        ) {
            val claimed =
                synchronized(lock) {
                    val completedRemoval = state.removal as? RemovalPhase.Completed ?: return@synchronized false
                    when (completedRemoval.fold) {
                        FoldPhase.NotDispatched -> {
                            state = state.copy(removal = completedRemoval.copy(fold = FoldPhase.InFlight))
                            true
                        }
                        FoldPhase.InFlight, is FoldPhase.Completed -> false
                    }
                }
            if (!claimed) return
            var merged: Throwable? = null
            var metadataErr: Throwable? = null
            try {
                merged = CleanupFailures.merge(cleanup, removal)
            } catch (failure: Throwable) {
                metadataErr = failure
            } finally {
                synchronized(lock) {
                    val completedRemoval = state.removal as? RemovalPhase.Completed
                    if (completedRemoval != null) {
                        var next = state
                        merged?.let { next = next.withFatal(it) }
                        metadataErr?.let { next = next.withFatal(it) }
                        state = next.copy(removal = completedRemoval.copy(fold = FoldPhase.Completed(merged, metadataErr)))
                    }
                }
            }
        }
    }
}

/**
 * Sole cleanup owner after startup commits: endpoint, process, output pump, and shutdown hook.
 * Close attempts each independent release, retains failed owners for retry, and is idempotent
 * after successful retirement. Managers retain their independent lifecycle policies.
 */
@MazewallInternal
public class ChildProcessResources internal constructor(
@MazewallInternal
    public val launcher: ProcessLauncher,
    public val endpoint: PrivateUnixEndpoint,
) : Retireable {
    private companion object {
        const val PUMP_JOIN_TIMEOUT_MS = 1_000L
    }

    private enum class ResourcePart {
        REAPED,
        INPUT,
        ERROR,
        OUTPUT,
        ENDPOINT,
    }

    private sealed interface Lifecycle {
        val childOrNull: Process?
        val pumpOrNull: ChildStdoutPump?
        val hookOrNull: Thread?

        data class Active(
            override val childOrNull: Process? = null,
            override val pumpOrNull: ChildStdoutPump? = null,
            override val hookOrNull: Thread? = null,
        ) : Lifecycle

        data class Retiring(
            override val childOrNull: Process?,
            override val pumpOrNull: ChildStdoutPump?,
            override val hookOrNull: Thread?,
            val retiredParts: Set<ResourcePart> = emptySet(),
        ) : Lifecycle

        data class Retired(
            override val childOrNull: Process?,
        ) : Lifecycle {
            override val pumpOrNull: ChildStdoutPump? = null
            override val hookOrNull: Thread? = null
        }
    }

    private val state = AtomicReference<Lifecycle>(Lifecycle.Active())

    private fun partRetired(part: ResourcePart): Boolean =
        when (val current = state.get()) {
            is Lifecycle.Active -> false
            is Lifecycle.Retiring -> part in current.retiredParts
            is Lifecycle.Retired -> true
        }

    private fun markPartRetired(part: ResourcePart) {
        state.updateAndGet { current ->
            when (current) {
                is Lifecycle.Active -> Lifecycle.Retiring(current.childOrNull, current.pumpOrNull, current.hookOrNull, setOf(part))
                is Lifecycle.Retiring -> current.copy(retiredParts = current.retiredParts + part)
                is Lifecycle.Retired -> current
            }
        }
    }

    @MazewallInternal
    public var child: Process?
        get() = state.get().childOrNull
        internal set(value) {
            state.updateAndGet { current ->
                when (current) {
                    is Lifecycle.Active -> current.copy(childOrNull = value)
                    is Lifecycle.Retiring -> current.copy(childOrNull = value)
                    is Lifecycle.Retired -> current
                }
            }
        }

    @MazewallInternal
    public var pump: ChildStdoutPump?
        get() = state.get().pumpOrNull
        internal set(value) {
            state.updateAndGet { current ->
                when (current) {
                    is Lifecycle.Active -> current.copy(pumpOrNull = value)
                    is Lifecycle.Retiring -> current.copy(pumpOrNull = value)
                    is Lifecycle.Retired -> current
                }
            }
        }

    @MazewallInternal
    public var hook: Thread?
        get() = state.get().hookOrNull
        internal set(value) {
            state.updateAndGet { current ->
                when (current) {
                    is Lifecycle.Active -> current.copy(hookOrNull = value)
                    is Lifecycle.Retiring -> current.copy(hookOrNull = value)
                    is Lifecycle.Retired -> current
                }
            }
        }

    public val isClosed: Boolean get() = state.get() !is Lifecycle.Active
    public val process: Process get() = checkNotNull(child) { "Child not acquired" }
    public val shutdownHook: Thread get() = checkNotNull(hook) { "Shutdown hook not acquired" }

    @Synchronized override fun retire() {
        if (state.get() is Lifecycle.Retired) return
        state.updateAndGet { current ->
            when (current) {
                is Lifecycle.Active -> Lifecycle.Retiring(current.childOrNull, current.pumpOrNull, current.hookOrNull)
                is Lifecycle.Retiring, is Lifecycle.Retired -> current
            }
        }
        val cleanup = ResourceRetirement()
        retireHook(cleanup)
        retireChildProcess(cleanup)
        retirePump(cleanup)
        retireEndpoint(cleanup)
        cleanup.finish()
        state.set(Lifecycle.Retired(state.get().childOrNull))
    }

    private fun retireHook(cleanup: ResourceRetirement) {
        val registeredHook = hook ?: return
        cleanup.attempt {
            if (Thread.currentThread() !== registeredHook) {
                try {
                    launcher.removeShutdownHook(registeredHook)
                } catch (_: IllegalStateException) {
                    // JVM shutdown already owns this hook; every other resource still retires below.
                }
            }
            this.hook = null
        }
    }

    private fun retireChildProcess(cleanup: ResourceRetirement) {
        val process = child ?: return
        if (!partRetired(ResourcePart.REAPED)) {
            cleanup.attempt { process.destroyForcibly() }
            cleanup.attempt {
                check(process.waitFor(2, TimeUnit.SECONDS)) { "Child did not exit after forced termination" }
                markPartRetired(ResourcePart.REAPED)
            }
        }
        if (!partRetired(ResourcePart.INPUT)) {
            cleanup.attempt {
                process.inputStream.close()
                markPartRetired(ResourcePart.INPUT)
            }
        }
        if (!partRetired(ResourcePart.ERROR)) {
            cleanup.attempt {
                process.errorStream.close()
                markPartRetired(ResourcePart.ERROR)
            }
        }
        if (!partRetired(ResourcePart.OUTPUT)) {
            cleanup.attempt {
                process.outputStream.close()
                markPartRetired(ResourcePart.OUTPUT)
            }
        }
    }

    private fun retirePump(cleanup: ResourceRetirement) {
        val activePump = pump ?: return
        cleanup.attempt {
            activePump.thread.interrupt()
            if (Thread.currentThread() !== activePump.thread) {
                activePump.thread.join(PUMP_JOIN_TIMEOUT_MS)
                check(!activePump.thread.isAlive) { "Child output pump did not retire" }
            }
            this.pump = null
        }
    }

    private fun retireEndpoint(cleanup: ResourceRetirement) {
        if (partRetired(ResourcePart.ENDPOINT)) return
        cleanup.attempt {
            endpoint.retire()
            markPartRetired(ResourcePart.ENDPOINT)
        }
    }
}
