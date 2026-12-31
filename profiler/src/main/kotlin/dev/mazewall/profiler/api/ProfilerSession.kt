package dev.mazewall.profiler.api

import dev.mazewall.enforcer.api.PolicyDefinition
import dev.mazewall.enforcer.diagnostics.validateNotVirtual
import dev.mazewall.ffi.enforcer.networking.ListenerStartupReporter
import dev.mazewall.ffi.enforcer.networking.SeccompInstallationGate
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.Retireable
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.seccomp.daemon.SeccompCleanupOutcome
import dev.mazewall.profiler.compiler.BobCompiler
import dev.mazewall.profiler.internal.BoundedSessionEvidence
import dev.mazewall.profiler.internal.DaemonContext
import dev.mazewall.profiler.internal.ProfilerTraceListener
import dev.mazewall.profiler.internal.decoder.ConnectResolution
import java.nio.channels.ClosedByInterruptException
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Owns one operation's listeners, TID mappings, buffered observations, and cleanup result. */
internal class ProfilerSession(
    private val runtime: ProfilerRuntime,
    private val context: DaemonContext,
    private val policy: PolicyDefinition<*>,
    private val processWide: Boolean,
    private val captureStackTraces: Boolean,
    private val onClosed: (ProfilerSession) -> Unit,
) : Retireable {
    internal val evidence = BoundedSessionEvidence(runtime.retentionLimits, captureStackTraces)
    val logs: List<TraceEvent>
        get() = evidence.snapshotLogs()
    val stackProfiles: Map<TraceEvent, List<Array<StackTraceElement>>>
        get() = evidence.snapshotStackProfiles()
    val state = ProfilerSessionState()

    fun recordLog(event: TraceEvent) {
        evidence.record(event, event.jvmStackTrace)
    }

    private val pathCache = ConcurrentHashMap<String, Long>()
    private val listeners = CopyOnWriteArrayList<ProfilerTraceListener>()

    internal fun attachListenerForTest(listener: ProfilerTraceListener) {
        listeners += listener
    }

    private val appliedThreads = ConcurrentHashMap.newKeySet<Thread>()
    private val lifecycleLock = Any()
    private val cleanupLock = Any()
    private val closed = AtomicBoolean(false)

    private sealed interface SessionPhase {
        val installations: Int
        val collectorRequested: Boolean
        val executorScope: ExecutorScope?

        data class Active(
            override val installations: Int = 0,
            override val collectorRequested: Boolean = false,
            override val executorScope: ExecutorScope? = null,
        ) : SessionPhase

        data class Closing(
            override val installations: Int,
            override val collectorRequested: Boolean,
            override val executorScope: ExecutorScope?,
        ) : SessionPhase

        data class Closed(
            override val collectorRequested: Boolean,
            override val executorScope: ExecutorScope?,
        ) : SessionPhase {
            override val installations: Int = 0
        }
    }

    private var sessionPhase: SessionPhase = SessionPhase.Active()
    private val closureNotified: Boolean get() = sessionPhase is SessionPhase.Closed
    private val installations: Int get() = sessionPhase.installations
    private val collectorRequested: Boolean get() = sessionPhase.collectorRequested
    private val executorScope: ExecutorScope? get() = sessionPhase.executorScope

    private fun updateInstallations(delta: Int) {
        sessionPhase =
            when (val current = sessionPhase) {
                is SessionPhase.Active -> current.copy(installations = current.installations + delta)
                is SessionPhase.Closing -> current.copy(installations = current.installations + delta)
                is SessionPhase.Closed -> current
            }
    }

    private val installer = runtime.installer.forSession(
        SeccompInstallationGate { operation ->
            synchronized(lifecycleLock) {
                check(!closed.get()) { "Profiler session closed during installation" }
                operation()
            }
        },
    )

    @Volatile
    var cleanupOutcome: SeccompCleanupOutcome = SeccompCleanupOutcome.Complete
        private set

    private enum class ExecutorEvidence { Waiting, WorkEnded, CutOff }

    private data class ExecutorScope(
        val executor: ExecutorService,
        val evidence: ExecutorEvidence,
    )

    fun bindExecutor(executor: ExecutorService) {
        synchronized(lifecycleLock) {
            check(executorScope == null) { "Profiler session already has an executor" }
            val scope = ExecutorScope(executor, if (closed.get()) ExecutorEvidence.CutOff else ExecutorEvidence.Waiting)
            sessionPhase =
                when (val current = sessionPhase) {
                    is SessionPhase.Active -> current.copy(executorScope = scope)
                    is SessionPhase.Closing -> current.copy(executorScope = scope)
                    is SessionPhase.Closed -> current.copy(executorScope = scope)
                }
        }
    }

    fun installOnCurrentThread() {
        val thread = Thread.currentThread()
        synchronized(lifecycleLock) {
            // Existing wrapped workers retain their kernel filters in pass-through after session close.
            if (closed.get() || thread in appliedThreads) return
            sessionPhase =
                when (val current = sessionPhase) {
                    is SessionPhase.Active -> current.copy(collectorRequested = true)
                    is SessionPhase.Closing -> current.copy(collectorRequested = true)
                    is SessionPhase.Closed -> current.copy(collectorRequested = true)
                }
        }
        validateNotVirtual()
        val tid = runtime.tid()
        synchronized(lifecycleLock) {
            if (closed.get()) return
            state.register(tid, thread)
            updateInstallations(+1)
        }
        var installed = false
        try {
            installer.installProfilingFilterForThread(
                context.socketPath,
                policy,
                CopyOnWriteArrayList(),
                if (captureStackTraces) ConcurrentHashMap() else null,
                pathCache,
                processWide,
            ) { fd, _, _, _, ready ->
                registerListenerForInstalledFd(fd, ready)
            }
            synchronized(lifecycleLock) {
                check(!closed.get()) { "Profiler session closed during installation" }
                appliedThreads.add(thread)
                installed = true
            }
        } finally {
            finishThreadInstall(tid, installed)
        }
    }

    private fun registerListenerForInstalledFd(
        fd: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
        ready: ListenerStartupReporter,
    ) {
        val dispose = synchronized(lifecycleLock) {
            val late = closed.get()
            // A late socket still needs the ACK/pass-through protocol, but cannot publish
            // observations or resolve TIDs through an already closed session.
            val listener = ProfilerTraceListener(
                fd,
                CopyOnWriteArrayList(),
                null,
                if (late) ConcurrentHashMap() else pathCache,
                if (late) ({ null }) else state::threadFor,
                runtime.native,
                evidence = if (late) BoundedSessionEvidence(runtime.retentionLimits, captureStackTraces = false) else evidence,
                maxDedupEntries = runtime.retentionLimits.maxDedupEntries,
            )
            listeners.add(listener)
            // start only launches the uncontained reader/collector; it does not await I/O.
            listener.start(ready)
            late
        }
        if (dispose) {
            closeWithResult()
            error("Profiler session closed during installation")
        }
    }

    private fun finishThreadInstall(
        tid: Tid,
        installed: Boolean,
    ) {
        val dispose = synchronized(lifecycleLock) {
            if (!installed) state.remove(tid)
            updateInstallations(-1)
            closed.get()
        }
        if (dispose) closeWithResult()
    }

    private fun closeSessionPhase() {
        synchronized(lifecycleLock) {
            if (closed.getAndSet(true)) return
            val nextScope =
                executorScope?.let { scope ->
                    scope.copy(evidence = if (scope.executor.isTerminated) ExecutorEvidence.WorkEnded else ExecutorEvidence.CutOff)
                }
            if (sessionPhase is SessionPhase.Active) {
                sessionPhase = SessionPhase.Closing(sessionPhase.installations, sessionPhase.collectorRequested, nextScope)
            }
        }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record aborted cleanup before propagating the original fatal error.
    @Suppress("TooGenericExceptionCaught")
    @IgnorableReturnValue
    fun closeWithResult(): SeccompCleanupOutcome {
        closeSessionPhase()
        val snapshot = listeners.toList()
        var drainFailure: Throwable? = null
        var fatalFailure: Error? = null
        try {
            // Broadcast pass-through and join reader/collector threads concurrently so drain timeouts overlap,
            // then close descriptors sequentially so a fatal Error preserves unattempted listener ownership.
            snapshot.forEach { it.requestPassThrough() }
            drainListenersConcurrently(snapshot)
            snapshot.forEach { it.finishClose() }
        } catch (failure: Exception) {
            drainFailure = failure
        } catch (failure: Error) {
            fatalFailure = failure
            synchronized(cleanupLock) {
                cleanupOutcome = currentCleanupOutcome(failure)
            }
            throw failure
        }
        val (outcome, completedNormal) = synchronized(cleanupLock) {
            if (fatalFailure != null) {
                cleanupOutcome = currentCleanupOutcome(fatalFailure)
                throw fatalFailure
            }
            cleanupOutcome = currentCleanupOutcome(drainFailure)
            cleanupOutcome to (drainFailure == null)
        }
        return if (completedNormal) settleAfterClose(outcome) else outcome
    }

    private fun drainListenersConcurrently(snapshot: List<ProfilerTraceListener>) {
        if (snapshot.isEmpty()) return
        if (snapshot.size == 1) {
            snapshot.single().joinThreadsForDrain()
            return
        }
        val firstFailure = AtomicReference<Throwable?>(null)
        val threads =
            snapshot.mapIndexed { index, listener ->
                Thread
                    .ofPlatform()
                    .daemon(true)
                    .name("profiler-listener-drain-$index")
                    .start { drainSingleListener(listener, firstFailure) }
            }
        joinAllUninterruptibly(threads)
        firstFailure.get()?.let { throw it }
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Propagate the first listener drain failure after every concurrent drain thread finishes.
    @Suppress("TooGenericExceptionCaught")
    private fun drainSingleListener(
        listener: ProfilerTraceListener,
        firstFailure: AtomicReference<Throwable?>,
    ) {
        try {
            listener.joinThreadsForDrain()
        } catch (failure: Exception) {
            recordDrainFailure(firstFailure, failure)
        } catch (failure: Error) {
            recordDrainFailure(firstFailure, failure)
            throw failure
        }
    }

    private fun recordDrainFailure(
        firstFailure: AtomicReference<Throwable?>,
        failure: Throwable,
    ) {
        while (true) {
            val current = firstFailure.get()
            if (current == null) {
                if (firstFailure.compareAndSet(null, failure)) return
            } else if (failure is Error && current !is Error) {
                // Promote a fatal Error above an earlier non-fatal Exception while preserving it as suppressed.
                if (firstFailure.compareAndSet(current, failure)) {
                    failure.addSuppressed(current)
                    return
                }
            } else {
                if (current !== failure) current.addSuppressed(failure)
                return
            }
        }
    }

    private fun joinAllUninterruptibly(threads: List<Thread>) {
        var interrupted = false
        for (thread in threads) {
            while (true) {
                try {
                    thread.join()
                    break
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    // SUPPRESSION-RATIONALE: [cleanup-boundary] Record aborted callback failure before propagating the original fatal error.
    @Suppress("TooGenericExceptionCaught")
    private fun settleAfterClose(outcome: SeccompCleanupOutcome): SeccompCleanupOutcome {
        val shouldNotify = synchronized(lifecycleLock) {
            state.clear()
            appliedThreads.clear()
            installations == 0 && outcome == SeccompCleanupOutcome.Complete && !closureNotified
        }
        // Aborted folds and late installations retain their service owner and TID resolver.
        if (!shouldNotify) return outcome
        return try {
            onClosed(this)
            synchronized(lifecycleLock) {
                sessionPhase = SessionPhase.Closed(sessionPhase.collectorRequested, sessionPhase.executorScope)
            }
            outcome
        } catch (failure: Exception) {
            synchronized(cleanupLock) {
                currentCleanupOutcome(failure).also { cleanupOutcome = it }
            }
        } catch (failure: Error) {
            synchronized(cleanupLock) {
                cleanupOutcome = currentCleanupOutcome(failure)
            }
            throw failure
        }
    }

    fun retryableOwnership(): List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>> = listeners.flatMap { it.retryableOwnership() }

    private fun currentCleanupOutcome(failure: Throwable? = null): SeccompCleanupOutcome = profilerCleanupOutcome(listeners.map { it.cleanupOutcome }, retryableOwnership(), failure)

    override fun retire() {
        closeWithResult().throwIfIncomplete("Profiler session cleanup failed")
    }

    fun compileBillOfBehavior(): BillOfBehavior = BobCompiler.compile(logs)

    fun <T> result(value: T): ProfilingResult<T> {
        val (executorEvidence, drained) = synchronized(lifecycleLock) {
            val evidence = executorScope?.evidence
            evidence to (
                closed.get() &&
                    installations == 0 &&
                    cleanupOutcome == SeccompCleanupOutcome.Complete &&
                    (evidence == null || evidence == ExecutorEvidence.WorkEnded) &&
                    (listeners.isNotEmpty() || !collectorRequested) &&
                    listeners.all { it.drainComplete }
            )
        }
        // Freeze the immutable producer snapshot before acquiring runtime.environment()
        // so mutating suppliers cannot mix history A observations with history B grants.
        val events = evidence.snapshotLogs()
        val stacks = evidence.snapshotStackProfiles()
        val totalDropped =
            (
                listeners.sumOf { it.droppedEvents.toLong() } +
                    evidence.droppedEvents +
                    evidence.droppedStackSamples
            ).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val environment = runtime.environment()
        return assembleResult(
            value = value,
            events = events,
            stacks = stacks,
            processWide = processWide,
            captureStackTraces = captureStackTraces,
            totalDropped = totalDropped,
            drained = drained,
            executorCutoff = executorEvidence == ExecutorEvidence.CutOff,
            environment = environment,
        )
    }
}

private fun <T> assembleResult(
    value: T,
    events: List<TraceEvent>,
    stacks: Map<TraceEvent, List<Array<StackTraceElement>>>,
    processWide: Boolean,
    captureStackTraces: Boolean,
    totalDropped: Int,
    drained: Boolean,
    executorCutoff: Boolean,
    environment: ProfileEnvironment,
): ProfilingResult<T> {
    val observations = events.map(ProfileObservation::fromTraceEvent)
    val inferred = ProfilingCoverage.infer(
        strategy = ProfileStrategy.USER_NOTIF,
        strategyReason = "Profiler.profile USER_NOTIF session",
        processWide = processWide,
        observations = observations,
        stacks = if (captureStackTraces) StackAttribution.CAPTURED else StackAttribution.SKIPPED,
        droppedEvents = totalDropped,
        drainComplete = drained,
        environment = environment,
    )
    val failedConnections =
        events
            .filter { it.syscallName.equals("CONNECT", ignoreCase = true) }
            .mapNotNull { (it.connectResolution as? ConnectResolution.Failed)?.detail }
            .distinct()
    val cutoff = if (executorCutoff) listOf("Profiler collection stopped before accepted executor work ended") else emptyList()
    val coverage = inferred.withWarnings(inferred.warnings + failedConnections + cutoff)
    return ProfilingResult(value, BobCompiler.compileObservations(observations, allowIncompleteOpenFlags = true).withStackProfile(stacks), stacks, coverage, observations)
}

/** Include unattempted owners when an earlier close aborted the fold. Fatal errors remain causes. */
internal fun profilerCleanupOutcome(
    outcomes: List<SeccompCleanupOutcome>,
    retryableOwnership: List<FileDescriptor<*, FdState.Open, FdOwnership.Owned>>,
    failure: Throwable? = null,
): SeccompCleanupOutcome {
    val failures = outcomes.filterIsInstance<SeccompCleanupOutcome.Incomplete>().flatMap { it.failures }.toMutableList()
    if (failure != null && failures.none { it === failure || it.cause === failure }) {
        failures += if (failure is Exception) failure else IllegalStateException("Profiler cleanup aborted", failure)
    }
    return if (failures.isEmpty() && retryableOwnership.isEmpty()) {
        SeccompCleanupOutcome.Complete
    } else {
        SeccompCleanupOutcome.Incomplete(failures.toList(), retryableOwnership)
    }
}

/** Cleanup owners publish the typed result before adapting it to the compatible throwing close API. */
internal fun SeccompCleanupOutcome.throwIfIncomplete(message: String) {
    when (this) {
        SeccompCleanupOutcome.Complete -> Unit
        is SeccompCleanupOutcome.Incomplete -> {
            if (failures.any { it is InterruptedException || it is ClosedByInterruptException }) Thread.currentThread().interrupt()
            failures.filterIsInstance<CancellationException>().firstOrNull()?.let { cancellation ->
                failures.filter { it !== cancellation && it !in cancellation.suppressed }.forEach(cancellation::addSuppressed)
                throw cancellation
            }
            val failure = IllegalStateException(message)
            failures.forEach(failure::addSuppressed)
            throw failure
        }
    }
}
