package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.platform.fd.FailureBoundary
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

internal class ScopeToken internal constructor(
    internal val frameId: Long,
    internal val openerThread: Thread,
)

/** Captures the owning session callbacks at open time so close/verify never re-read mutable sessionRef. */
internal class ActiveRuntimeScopeHandle internal constructor(
    val token: ScopeToken,
    private val verifyTop: (ScopeToken) -> Unit,
    private val closeScope: (ScopeToken, Throwable?, Boolean) -> Unit,
) {
    fun verifyTopOfStack() {
        verifyTop(token)
    }

    fun close(
        primaryFailure: Throwable? = null,
        skipIpcIfStopped: Boolean = false,
    ) {
        closeScope(token, primaryFailure, skipIpcIfStopped)
    }
}

internal class RuntimeLifecycleGate {
    private val shutdownAfterInstall = AtomicBoolean(false)

    fun isShutdown(): Boolean = shutdownAfterInstall.get()

    fun markShutdown(hadSession: Boolean) {
        if (hadSession) {
            shutdownAfterInstall.set(true)
        }
    }

    fun ensureUsable() {
        check(!shutdownAfterInstall.get()) {
            "KernelHound.shutdown() has already transitioned the process-wide seccomp supervisor into pass-through mode; " +
                "use KernelHound.resetToIdle() between test classes in the same JVM fork and rely on automatic " +
                "test-plan or JVM shutdown-hook teardown (or call KernelHound.shutdown() at most once per JVM)."
        }
    }
}

/**
 * Coordinates cross-thread serialization, reentrant scope composition, and interrupt-safe teardown
 * for the singleton `TestProfilerRuntime` supervisor session.
 *
 * Preserves the 2-roundtrip commit drain (`applyMode` + `drainSync`) on scope exit so trailing
 * `EVENT_NOTIF` frames in the read buffer complete their `onCommit` callbacks before handlers pop.
 */
internal class RuntimeScopeCoordinator {
    private val monitor = Any()
    private val nextFrameId = AtomicLong(1L)
    private val stack = ArrayDeque<ScopeFrame>()
    private val waiters = ArrayDeque<OwnerWaiter>()
    private var ownerThread: Thread? = null

    // SUPPRESSION-RATIONALE: [cleanup-safety] Preserve primary block exception while guaranteeing handler and mode restoration.
    @Suppress("TooGenericExceptionCaught")
    fun <T> withActiveScope(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
        handler: InspectedNotifHandler,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        block: () -> T,
    ): T {
        val current = Thread.currentThread()
        acquireOwnership(current)
        var pushed = false
        var primaryFailure: Throwable? = null
        try {
            val frame = ScopeFrame(nextFrameId.getAndIncrement(), current, handler, ruleMask, forwardFutex)
            val composed =
                synchronized(monitor) {
                    stack.addLast(frame)
                    pushed = true
                    composeLocked()
                }
            setActiveHandler(composed.handler)
            applyMode(composed.ruleMask, composed.forwardFutex, resetFutexCounts)
            return block()
        } catch (t: Throwable) {
            primaryFailure = t
            throw t
        } finally {
            try {
                if (pushed) {
                    restoreParentScope(applyMode, drainSync, setActiveHandler, primaryFailure)
                }
            } finally {
                releaseOwnership(current)
            }
        }
    }

    /**
     * Acquires ownership and pushes a non-lexical scope frame, returning its [ScopeToken].
     * On any setup failure, rolls back the frame and releases ownership before rethrowing.
     *
     * SUPPRESSION-RATIONALE: [cleanup-safety] Preserve setup failure while guaranteeing handler, mode, and ownership rollback.
     */
    @Suppress("TooGenericExceptionCaught")
    fun openActiveScope(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
        handler: InspectedNotifHandler,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
    ): ScopeToken {
        val current = Thread.currentThread()
        acquireOwnership(current)
        var pushedFrame: ScopeFrame? = null
        var primaryFailure: Throwable? = null
        try {
            val frame = ScopeFrame(nextFrameId.getAndIncrement(), current, handler, ruleMask, forwardFutex)
            val composed =
                synchronized(monitor) {
                    stack.addLast(frame)
                    pushedFrame = frame
                    composeLocked()
                }
            setActiveHandler(composed.handler)
            applyMode(composed.ruleMask, composed.forwardFutex, resetFutexCounts)
            return ScopeToken(frame.id, current)
        } catch (t: Throwable) {
            primaryFailure = t
            throw t
        } finally {
            if (primaryFailure != null) {
                try {
                    val frameToPop = pushedFrame
                    if (frameToPop != null) {
                        popMatchingAndRestore(frameToPop.id, current, applyMode, drainSync, setActiveHandler, primaryFailure)
                    }
                } finally {
                    releaseOwnership(current)
                }
            }
        }
    }

    /** Opens a non-lexical scope and binds verify/close callbacks to the caller-supplied session instance. */
    fun openActiveScopeHandle(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean = false,
        handler: InspectedNotifHandler,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        isSessionStopped: () -> Boolean = { false },
    ): ActiveRuntimeScopeHandle {
        val token = openActiveScope(ruleMask, forwardFutex, resetFutexCounts, handler, applyMode, drainSync, setActiveHandler)
        return ActiveRuntimeScopeHandle(
            token = token,
            verifyTop = ::verifyTopOfStack,
            closeScope = { tok, primaryFailure, skipIpcIfStopped ->
                closeActiveScope(
                    tok,
                    applyMode,
                    drainSync,
                    setActiveHandler,
                    primaryFailure,
                    skipIpc = skipIpcIfStopped && isSessionStopped(),
                )
            },
        )
    }

    /** Verifies opener thread and strict LIFO top-of-stack match without mutating coordinator state. */
    fun verifyTopOfStack(token: ScopeToken) {
        val current = Thread.currentThread()
        synchronized(monitor) {
            verifyTokenTopLocked(token, current)
        }
    }

    /**
     * Validates opener thread and strict LIFO match atomically before popping [token], restoring
     * parent mode/handler with 2-roundtrip `drainSync()`, and releasing ownership.
     * Throws [IllegalStateException] without mutating the stack if out-of-order or off-thread.
     */
    fun closeActiveScope(
        token: ScopeToken,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        primaryFailure: Throwable? = null,
        skipIpc: Boolean = false,
    ) {
        val current = Thread.currentThread()
        val parent =
            synchronized(monitor) {
                verifyTokenTopLocked(token, current)
                stack.removeLast()
                composeLocked()
            }
        try {
            restoreParent(parent, applyMode, drainSync, setActiveHandler, primaryFailure, skipIpc = skipIpc)
        } finally {
            releaseOwnership(current)
        }
    }

    fun updateCurrentScopeMode(
        ruleMask: Int,
        forwardFutex: Boolean,
        resetFutexCounts: Boolean,
        applyMode: (Int, Boolean, Boolean) -> Unit,
    ) {
        val current = Thread.currentThread()
        val composed =
            synchronized(monitor) {
                val top = stack.lastOrNull()
                when (
                    val decision =
                        ScopeCoordinatorMachine.evaluateUpdateMode(
                            ownerThreadName = ownerThread?.name,
                            ownerMatchesCurrent = ownerThread === current,
                            currentThreadName = current.name,
                            hasTopFrame = top != null,
                        )
                ) {
                    ScopeModeUpdateDecision.UpdateTopFrame -> {
                        val frame = requireNotNull(top)
                        frame.ruleMask = ruleMask
                        frame.forwardFutex = forwardFutex
                        composeLocked()
                    }
                    is ScopeModeUpdateDecision.Rejected -> error(decision.reason)
                }
            }
        applyMode(composed.ruleMask, composed.forwardFutex, resetFutexCounts)
    }

    fun resetToIdle(
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        clearFdTable: () -> Unit,
    ) {
        val current = Thread.currentThread()
        synchronized(monitor) {
            check(stack.isEmpty() && ownerThread == null) {
                "Cannot call KernelHound.resetToIdle() while a KernelHound scope is active " +
                    "(activeDepth=${stack.size}, ownerThread=${ownerThread?.name ?: "none"})."
            }
            ownerThread = current
        }
        val wasInterrupted = Thread.interrupted()
        try {
            try {
                applyMode(0, false, true)
                drainSync()
            } finally {
                setActiveHandler(null)
                clearFdTable()
            }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
            releaseOwnership(current)
        }
    }

    private fun verifyTokenTopLocked(
        token: ScopeToken,
        current: Thread,
    ) {
        check(token.openerThread === current) {
            "IoBoundaryHandle must be closed on its opener thread '${token.openerThread.name}', " +
                "not '${current.name}'."
        }
        check(ownerThread === current) {
            "RuntimeScopeCoordinator ownership mismatch: expected '${current.name}', " +
                "found '${ownerThread?.name ?: "none"}'."
        }
        val top = stack.lastOrNull()
        check(top != null && top.id == token.frameId) {
            "IoBoundaryHandle scopes must be closed in strict LIFO order " +
                "(expected frameId=${token.frameId}, topFrameId=${top?.id?.toString() ?: "none"}, depth=${stack.size})."
        }
    }

    private fun restoreParentScope(
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        primaryFailure: Throwable?,
    ) {
        val parent =
            synchronized(monitor) {
                stack.removeLast()
                composeLocked()
            }
        restoreParent(parent, applyMode, drainSync, setActiveHandler, primaryFailure)
    }

    private fun popMatchingAndRestore(
        frameId: Long,
        current: Thread,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        primaryFailure: Throwable?,
    ) {
        val parent =
            synchronized(monitor) {
                val top = stack.lastOrNull()
                if (ownerThread === current && top != null && top.id == frameId) {
                    stack.removeLast()
                }
                composeLocked()
            }
        restoreParent(parent, applyMode, drainSync, setActiveHandler, primaryFailure)
    }

    private fun restoreParent(
        parent: ComposedScope,
        applyMode: (Int, Boolean, Boolean) -> Unit,
        drainSync: () -> Unit,
        setActiveHandler: (InspectedNotifHandler?) -> Unit,
        primaryFailure: Throwable?,
        skipIpc: Boolean = false,
    ) {
        val wasInterrupted = Thread.interrupted()
        var mergedFailure: Throwable? = primaryFailure
        try {
            if (!skipIpc) {
                mergedFailure =
                    FailureBoundary.foldFailure(mergedFailure) {
                        applyMode(parent.ruleMask, parent.forwardFutex, false)
                        drainSync()
                    }
            }
            mergedFailure =
                FailureBoundary.foldFailure(mergedFailure) {
                    setActiveHandler(parent.handler)
                }
        } finally {
            if (wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }
        if (mergedFailure != null && mergedFailure !== primaryFailure) {
            throw mergedFailure
        }
    }

    private fun composeLocked(): ComposedScope {
        if (stack.isEmpty()) {
            return ComposedScope(handler = null, ruleMask = 0, forwardFutex = false)
        }
        var mask = 0
        var futex = false
        for (frame in stack) {
            mask = mask or frame.ruleMask
            futex = futex || frame.forwardFutex
        }
        val activeHandler =
            if (stack.size == 1) {
                stack[0].handler
            } else {
                CompositeInspectedNotifHandler(stack.map { it.handler })
            }
        return ComposedScope(handler = activeHandler, ruleMask = mask, forwardFutex = futex)
    }

    private fun acquireOwnership(current: Thread) {
        var interrupted = false
        val waiter: OwnerWaiter? =
            synchronized(monitor) {
                when (
                    ScopeCoordinatorMachine.evaluateAcquire(
                        ownerThreadId = ownerThread?.threadId(),
                        currentThreadId = current.threadId(),
                        hasWaiters = waiters.isNotEmpty(),
                    )
                ) {
                    ScopeAcquireDecision.Granted -> {
                        ownerThread = current
                        null
                    }
                    ScopeAcquireDecision.Reentrant -> null
                    ScopeAcquireDecision.EnqueueWaiter -> OwnerWaiter(current, CountDownLatch(1)).also { waiters.addLast(it) }
                }
            }
        if (waiter != null) {
            while (true) {
                try {
                    waiter.latch.await()
                    break
                } catch (_: InterruptedException) {
                    interrupted = true
                }
            }
        }
        if (interrupted) current.interrupt()
    }

    private fun releaseOwnership(current: Thread) {
        val toWake: OwnerWaiter? =
            synchronized(monitor) {
                when (
                    ScopeCoordinatorMachine.evaluateRelease(
                        stackEmpty = stack.isEmpty(),
                        ownerMatchesCurrent = ownerThread === current,
                        hasWaiters = waiters.isNotEmpty(),
                    )
                ) {
                    ScopeReleaseDecision.KeptOwned -> null
                    ScopeReleaseDecision.ReleasedIdle -> {
                        ownerThread = null
                        null
                    }
                    ScopeReleaseDecision.HandoffToHeadWaiter -> {
                        val next = waiters.removeFirst()
                        ownerThread = next.thread
                        next
                    }
                }
            }
        toWake?.latch?.countDown()
    }

    private class OwnerWaiter(
        val thread: Thread,
        val latch: CountDownLatch,
    )

    private class ScopeFrame(
        val id: Long,
        val openerThread: Thread,
        val handler: InspectedNotifHandler,
        var ruleMask: Int,
        var forwardFutex: Boolean,
    )

    private class ComposedScope(
        val handler: InspectedNotifHandler?,
        val ruleMask: Int,
        val forwardFutex: Boolean,
    )
}

private class CompositeInspectedNotifHandler(
    private val handlers: List<InspectedNotifHandler>,
) : InspectedNotifHandler {
    override fun handle(ctx: InspectedNotifContext): NotifDecision {
        var failDecision: NotifDecision.FailWithErrno? = null
        var losingFaultHandlers: List<InspectedNotifHandler> = emptyList()
        var holdTimeoutMs = 0
        var anyContinue = false
        for (handler in handlers) {
            when (val decision = handler.handle(ctx)) {
                NotifDecision.ContinueUnstaged -> Unit
                NotifDecision.Continue -> anyContinue = true
                is NotifDecision.HoldBarrier -> {
                    if (decision.timeoutMs > holdTimeoutMs) {
                        holdTimeoutMs = decision.timeoutMs
                    }
                }
                is NotifDecision.FailWithErrno -> {
                    if (failDecision == null) {
                        failDecision = decision
                    } else {
                        losingFaultHandlers = losingFaultHandlers + handler
                    }
                }
            }
        }
        losingFaultHandlers.forEach { loser ->
            // Release preempted nested fault reservations immediately so only the winning fault records an arrival.
            loser.onCommit(ctx.notifId, valid = true, abortedByFault = false)
        }
        return when {
            failDecision != null -> failDecision
            holdTimeoutMs > 0 -> NotifDecision.HoldBarrier(holdTimeoutMs)
            anyContinue -> NotifDecision.Continue
            else -> NotifDecision.ContinueUnstaged
        }
    }

    override fun onCommit(
        notifId: Long,
        valid: Boolean,
    ) {
        onCommit(notifId, valid, abortedByFault = false)
    }

    override fun onCommit(
        notifId: Long,
        valid: Boolean,
        abortedByFault: Boolean,
    ) {
        for (handler in handlers) {
            handler.onCommit(notifId, valid, abortedByFault)
        }
    }

    override fun onInspectionExpired(notifId: Long) {
        for (handler in handlers) {
            handler.onInspectionExpired(notifId)
        }
    }

    override fun onInspectionExpired(
        notifId: Long,
        tid: Int,
        syscallNr: Int,
        syscallName: String?,
    ) {
        for (handler in handlers) {
            handler.onInspectionExpired(notifId, tid, syscallNr, syscallName)
        }
    }
}
