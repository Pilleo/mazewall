package io.mazewall.portal

import io.mazewall.platform.process.destroyForciblyWithDescendants
import java.io.InputStream
import java.time.Instant
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Owns one worker launch until termination is confirmed. */
internal interface PortalWorkerLaunchHandle {
    /** PID used by the broker for host observations and resource accounting. */
    val brokerPid: Long

    /** PID reported by the JVM in the worker's own namespace. */
    val workerPid: Long
    val isolatedIdentity: PortalIsolatedLaunchIdentity?

    val isAlive: Boolean
    val output: InputStream

    fun terminate()

    fun awaitExit(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean
}

internal class DirectPortalWorkerLaunch(
    private val child: Process,
) : PortalWorkerLaunchHandle {
    override val brokerPid: Long get() = child.pid()
    override val workerPid: Long get() = brokerPid
    override val isolatedIdentity: PortalIsolatedLaunchIdentity? get() = null
    override val isAlive: Boolean get() = child.isAlive
    override val output: InputStream get() = child.inputStream

    override fun terminate() = child.destroyForciblyWithDescendants()

    override fun awaitExit(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean = child.waitFor(timeout, unit)
}

internal class IsolatedPortalWorkerLaunch(
    val receipt: PortalIsolatedLaunchReceipt,
    private val service: PortalChannel,
) : PortalWorkerLaunchHandle {
    private val process =
        ProcessHandle
            .of(receipt.brokerVisiblePid)
            .orElseThrow { IllegalArgumentException("isolated launcher returned an absent worker PID") }
    private val start: Instant =
        process.info().startInstant().orElseThrow {
            IllegalArgumentException("isolated worker has no start identity")
        }
    private val terminationRequested = java.util.concurrent.atomic
        .AtomicBoolean()

    override val brokerPid: Long get() = receipt.brokerVisiblePid
    override val workerPid: Long get() = receipt.workerPid
    override val isolatedIdentity: PortalIsolatedLaunchIdentity get() = receipt.identity
    override val isAlive: Boolean
        get() = process.isAlive && process.info().startInstant().orElse(null) == start
    override val output: InputStream = InputStream.nullInputStream()

    override fun terminate() {
        if (terminationRequested.compareAndSet(false, true)) service.close()
    }

    override fun awaitExit(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean =
        try {
            process.onExit().get(timeout, unit)
            !isAlive
        } catch (_: TimeoutException) {
            false
        }
}
