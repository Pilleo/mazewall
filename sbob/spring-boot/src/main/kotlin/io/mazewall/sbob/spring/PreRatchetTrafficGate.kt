package io.mazewall.sbob.spring

import io.mazewall.sbob.runtime.PreRatchetGateController
import org.springframework.core.Ordered
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Highest-precedence blocking gate for Servlet worker threads between Phase-0 web-server port
 * bind and Stage K1 steady-state ratchet release.
 */
public class PreRatchetServletFilter(
    private val gateController: PreRatchetGateController,
    private val timeoutMillis: Long = DEFAULT_GATE_TIMEOUT_MS,
) : Ordered {
    override fun getOrder(): Int = Ordered.HIGHEST_PRECEDENCE

    /** Blocks the Servlet worker thread until Stage K1 completes, then runs [chain]. */
    public fun filterRequest(chain: Runnable) {
        val released = gateController.awaitRelease(timeoutMillis, TimeUnit.MILLISECONDS)
        check(released) { "Timed out waiting for Stage K1 steady-state ratchet release" }
        chain.run()
    }

    public companion object {
        private const val DEFAULT_GATE_TIMEOUT_MS = 30_000L
    }
}

/**
 * Highest-precedence non-blocking reactive gate for Reactor Netty / WebFlux chains (BlockHound-safe:
 * composes onto [PreRatchetGateController.completionFuture] without blocking event-loop threads).
 */
public class PreRatchetWebFilter(
    private val gateController: PreRatchetGateController,
) : Ordered {
    override fun getOrder(): Int = Ordered.HIGHEST_PRECEDENCE

    /** Defers reactive downstream [chain] execution asynchronously until Stage K1 completes. */
    public fun <T> filterReactive(chain: () -> CompletableFuture<T>): CompletableFuture<T> = gateController.completionFuture().thenCompose { chain() }
}

/**
 * Holds [PreRatchetServletFilter] and [PreRatchetWebFilter] instances wired to the root context's
 * [PreRatchetGateController] for child Actuator `management.server.port` contexts.
 */
public class ManagementChildTrafficGate(
    public val rootGateController: PreRatchetGateController,
) {
    public val servletFilter: PreRatchetServletFilter = PreRatchetServletFilter(rootGateController)
    public val webFilter: PreRatchetWebFilter = PreRatchetWebFilter(rootGateController)
}
