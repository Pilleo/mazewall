package io.mazewall.sbob.runtime

import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Thread-safe pre-ratchet HTTP and messaging traffic gate holding incoming traffic between port
 * bind and Stage K1 steady-state kernel lockdown completion.
 */
public class PreRatchetGateController {
    private val latch: CountDownLatch = CountDownLatch(1)
    private val completion: CompletableFuture<Unit> = CompletableFuture()
    private val deferredLock: Any = Any()
    private val deferredActions: MutableList<Runnable> = mutableListOf()
    private val terminalFailure: AtomicReference<Throwable?> = AtomicReference(null)

    @Volatile
    private var released: Boolean = false

    /** Blocks the calling Servlet thread until Stage K1 completes; rethrows if Stage K1 failed. */
    public fun awaitRelease(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean {
        val acquired = latch.await(timeout, unit)
        terminalFailure.get()?.let { throw IllegalStateException("Stage K1 ratchet failed before traffic release", it) }
        return acquired
    }

    /** Returns a non-blocking completion future suitable for WebFlux reactive `WebFilter` chains. */
    public fun completionFuture(): CompletableFuture<Unit> = completion

    /** Defers starting MQ/messaging listener containers until Stage K1 succeeds. */
    public fun deferUntilReleased(action: Runnable) {
        val immediateFailure = terminalFailure.get()
        if (immediateFailure != null) {
            throw IllegalStateException("Cannot enqueue action after Stage K1 failure", immediateFailure)
        }
        val runNow: Boolean
        synchronized(deferredLock) {
            terminalFailure.get()?.let { throw IllegalStateException("Cannot enqueue action after Stage K1 failure", it) }
            runNow = released
            if (!runNow) {
                deferredActions.add(action)
            }
        }
        if (runNow) {
            action.run()
        }
    }

    /** Opens all HTTP gates and dispatches deferred MQ listener startups in FIFO order. */
    public fun release() {
        val snapshot: List<Runnable>
        synchronized(deferredLock) {
            if (released || terminalFailure.get() != null) {
                return
            }
            released = true
            snapshot = deferredActions.toList()
            deferredActions.clear()
        }
        latch.countDown()
        completion.complete(Unit)
        for (action in snapshot) {
            action.run()
        }
    }

    /** Fails closed, propagating [cause] to waiters and reactive subscribers. */
    public fun fail(cause: Throwable) {
        synchronized(deferredLock) {
            if (released || !terminalFailure.compareAndSet(null, cause)) {
                return
            }
            deferredActions.clear()
        }
        latch.countDown()
        completion.completeExceptionally(cause)
    }

    /** Returns whether Stage K1 has released traffic. */
    public fun isReleased(): Boolean = released

    /** Returns any recorded Stage K1 terminal failure. */
    public fun failure(): Throwable? = terminalFailure.get()
}
