package io.mazewall.enforcer.api

import org.jetbrains.annotations.ApiStatus
import java.time.Duration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Handle to a running sandboxed OS process launched by [MazewallProcess].
 *
 * Uses event-driven `pidfd`/`epoll` waiting rather than polling, keeps all stream I/O
 * carrier-pinning-free on Virtual Threads, and executes [onExit] continuations on an
 * unrestricted executor.
 */
@ApiStatus.Experimental
@MazewallExperimental
public abstract class SandboxedProcess internal constructor() : Process() {
    /**
     * Host endpoint for [ProcessNetworkPolicy.PreConnectedProxy.SocketPair], or `null` for all
     * other network policies (including [ProcessNetworkPolicy.PreConnectedProxy.UnixSocket]).
     */
    public abstract val proxyChannel: SubprocessChannel?

    /** Waits up to [timeout]; on expiry, terminates the process group/subtree and throws [TimeoutException]. */
    @Throws(TimeoutException::class, InterruptedException::class)
    public abstract fun runAndWait(timeout: Duration): Int

    /** Zero-polling wait backed by [CompletableFuture]; JDK 24+ `Process.waitFor(Duration)` delegates here. */
    @Throws(InterruptedException::class)
    abstract override fun waitFor(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean

    /** Completes on an unrestricted executor, never on the internal `epoll` poller thread. */
    abstract override fun onExit(): CompletableFuture<Process>
}
