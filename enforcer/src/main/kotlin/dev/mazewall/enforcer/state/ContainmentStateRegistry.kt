package dev.mazewall.enforcer.state

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.platform.lifecycle.threadLocal
import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.seccomp.SeccompInstallationState
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.Lock
import java.util.concurrent.locks.ReentrantReadWriteLock

/**
 * Internal registry for tracking seccomp and Landlock state applied globally to the process
 * and locally to individual threads.
 */
@MazewallInternal
public object ContainmentStateRegistry {
    // -------------------------------------------------------------------------
    // Process-wide global state
    // -------------------------------------------------------------------------

    private val processStateRef = AtomicReference(ContainerState())

    private const val PROCESS_LOCK_TIMEOUT_SECONDS = 30L
    private val processLock = ReentrantReadWriteLock()

    internal fun acquireProcessLock(write: Boolean): Lock {
        val lock = if (write) processLock.writeLock() else processLock.readLock()
        val label = if (write) "write" else "read"
        val acquired =
            try {
                lock.tryLock(PROCESS_LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            } catch (interrupted: InterruptedException) {
                Thread.currentThread().interrupt()
                error("Interrupted acquiring process installation $label lock (${interrupted.message ?: interrupted.javaClass.simpleName})")
            }
        check(acquired) { "Timed out acquiring process installation $label lock after ${PROCESS_LOCK_TIMEOUT_SECONDS}s" }
        return lock
    }

    internal inline fun <T> withProcessWriteLock(block: () -> T): T {
        val lock = acquireProcessLock(write = true)
        return try {
            block()
        } finally {
            lock.unlock()
        }
    }

    internal inline fun <T> withProcessReadLock(block: () -> T): T {
        val lock = acquireProcessLock(write = false)
        return try {
            block()
        } finally {
            lock.unlock()
        }
    }

    /**
     * The current global security state of the process.
     */
    public var processState: ContainerState
        get() = processStateRef.get()
        internal set(value) = processStateRef.set(value)

    /**
     * Atomically updates the global security state.
     */
    public fun updateProcessState(block: (ContainerState) -> ContainerState) {
        processStateRef.updateAndGet { block(it) }
    }

    /** Applies a [ContainmentRegistryEffect] monotonically to process or thread state. */
    internal fun apply(effect: ContainmentRegistryEffect) {
        ContainmentRegistryEffectInterpreter.apply(effect)
    }

    /** Resets process and calling-thread registry state for test isolation only. */
    @MazewallInternal
    public fun resetForTesting() {
        processState = ContainerState()
        threadState = ContainerState()
    }

    // -------------------------------------------------------------------------
    // Thread-local state
    // -------------------------------------------------------------------------

    // INVARIANT: ThreadLocals are INTENTIONALLY not cleared between tasks.
    // Seccomp filters are permanent for the OS thread lifetime.
    // Do NOT add cleanup in task wrappers; it would give a false sense of
    // isolation between tasks on the same thread. See docs/internals/backlog/
    // issue-102-permanent-thread-pool-contamination-classloader-leaks-and-st.md
    // for the known limitation and correct fix strategy (scope checks, not cleanup).

    private class ThreadStateHolder {
        var state: ContainerState = ContainerState()
        var cachedProcessState: ContainerState? = null
        var cachedMergedState: ContainerState? = null
    }

    private val threadHolder by threadLocal { ThreadStateHolder() }

    /**
     * The current security state of the active thread.
     */
    public var threadState: ContainerState
        get() = threadHolder.state
        internal set(value) {
            val h = threadHolder
            h.state = value
            h.cachedMergedState = null
            h.cachedProcessState = null
        }

    /** Captures the installing thread's holder before a coordinator is started. */
    public fun captureThreadPublication(next: ContainerState): () -> Unit {
        val holder = threadHolder
        return {
            holder.state = next.withRetainedInstallationEvidence(holder.state.installationEvidence)
            holder.cachedMergedState = null
            holder.cachedProcessState = null
        }
    }

    // -------------------------------------------------------------------------
    // State Resolution
    // -------------------------------------------------------------------------

    /**
     * Fast path to resolve the current merged security state of the active thread.
     */
    public fun resolveCurrentState(): ContainerState {
        val h = threadHolder
        val ts = h.state
        val ps = processState

        if (h.cachedProcessState === ps && h.cachedMergedState != null) {
            return checkNotNull(h.cachedMergedState) { "cached process state requires a cached merged state" }
        }

        val merged = mergeStates(ts, ps)
        h.cachedProcessState = ps
        h.cachedMergedState = merged
        return merged
    }

    internal fun mergeStates(
        threadState: ContainerState,
        processState: ContainerState,
    ): ContainerState {
        val mergedActions = LinkedHashMap<Syscall, SeccompAction>()
        for (sys in threadState.syscallActions.keys + processState.syscallActions.keys) {
            mergedActions[sys] = threadState.effectiveAction(sys).stricter(processState.effectiveAction(sys))
        }

        val mergedDefault =
            if (threadState.defaultAction.restrictivenessRank() > processState.defaultAction.restrictivenessRank()) {
                threadState.defaultAction
            } else {
                processState.defaultAction
            }

        val mergedEngineState = mergeEngineStates(threadState.engineState, processState.engineState)

        return ContainerState(
            filterDepth = threadState.filterDepth + processState.filterDepth,
            syscallActions = mergedActions.toMap(),
            defaultAction = mergedDefault,
            allowsMmapExec = threadState.allowsMmapExec && processState.allowsMmapExec,
            allowsNonThreadClone = threadState.allowsNonThreadClone && processState.allowsNonThreadClone,
            allowsUnsafePrctl = threadState.allowsUnsafePrctl && processState.allowsUnsafePrctl,
            landlockPolicy = threadState.landlockPolicy ?: processState.landlockPolicy,
            engineState = mergedEngineState,
            installationEvidence =
                InstallationEvidence(
                    threadState.installationFailure ?: processState.installationFailure,
                    threadState.installationEvidence.cet,
                ),
        )
    }

    private fun mergeEngineStates(
        ts: SeccompInstallationState,
        ps: SeccompInstallationState,
    ): SeccompInstallationState = listOf(ts, ps).maxBy(SeccompInstallationState::rank)

    /**
     * Explicitly disables state sanitization.
     * Thread-local states reflect the immutable OS-level restrictions applied
     * to the OS thread (LWP). Clearing them would cause synchronization loss
     * between JVM state and kernel state, leading to redundant filter installations.
     */
    public fun sanitizeThreadState(): Nothing {
        throw UnsupportedOperationException(
            "Sanitization of thread state is intentionally disabled. " +
                "OS-level sandbox restrictions are permanent for the thread's lifetime.",
        )
    }
}
