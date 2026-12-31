package dev.mazewall.portal.internal
import dev.mazewall.platform.lifecycle.Deadline
import dev.mazewall.platform.process.destroyForciblyWithDescendants
import dev.mazewall.portal.spi.PortalChannel
import dev.mazewall.portal.spi.PortalIsolatedLaunchIdentity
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

    /** Returns the process exit code if the worker has already terminated, or `null` otherwise. */
    fun exitCodeOrNull(): Int?

    fun closeStreams() {}

    fun terminate(deadline: Deadline? = null)

    fun awaitExit(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean

    /** Registers a best-effort asynchronous callback invoked when the worker OS process exits. */
    fun onExit(callback: (Int?) -> Unit) {}
}

internal class DirectPortalWorkerLaunch(
    private val child: Process,
) : PortalWorkerLaunchHandle {
    override val brokerPid: Long get() = child.pid()
    override val workerPid: Long get() = brokerPid
    override val isolatedIdentity: PortalIsolatedLaunchIdentity? get() = null
    override val isAlive: Boolean get() = child.isAlive
    override val output: InputStream get() = child.inputStream

    override fun exitCodeOrNull(): Int? =
        if (!child.isAlive) {
            try {
                child.exitValue()
            } catch (_: IllegalThreadStateException) {
                null
            }
        } else {
            null
        }

    override fun closeStreams() {
        try {
            child.outputStream.close()
        } catch (_: java.io.IOException) {
            // Best-effort cleanup if the child already closed stdin.
        }
        try {
            child.errorStream.close()
        } catch (_: java.io.IOException) {
            // Best-effort cleanup; redirectErrorStream merges stderr into stdout when configured.
        }
    }

    override fun terminate(deadline: Deadline?) {
        child.destroyForciblyWithDescendants()
        closeStreams()
    }

    override fun awaitExit(
        timeout: Long,
        unit: TimeUnit,
    ): Boolean = child.waitFor(timeout, unit)

    override fun onExit(callback: (Int?) -> Unit) {
        val _ = child.onExit().thenAcceptAsync { proc ->
            val code =
                try {
                    proc.exitValue()
                } catch (_: IllegalThreadStateException) {
                    null
                }
            callback(code)
        }
    }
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
    override val brokerPid: Long get() = receipt.brokerVisiblePid
    override val workerPid: Long get() = receipt.workerPid
    override val isolatedIdentity: PortalIsolatedLaunchIdentity get() = receipt.identity
    override val isAlive: Boolean
        get() = process.isAlive && process.info().startInstant().orElse(null) == start
    override val output: InputStream = InputStream.nullInputStream()

    override fun exitCodeOrNull(): Int? = null

    override fun terminate(deadline: Deadline?) = service.retire(deadline)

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

    override fun onExit(callback: (Int?) -> Unit) {
        val _ = process.onExit().thenAcceptAsync { _ -> callback(null) }
    }
}
